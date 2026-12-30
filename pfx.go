package jose

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bowerbird-si/laravel-go-jose/internal/pfx"
)

var errUnsupportedPBE = errors.New("jose: unsupported PKCS#12 protection algorithm")

type algorithm = pkix.AlgorithmIdentifier
type contentInfo struct {
	OID   asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"tag:0"`
}

const dataOID = "1.2.840.113549.1.7.1"

type storeReader struct {
	password string
	bmp      []byte
	budget   int
}

func (r *storeReader) charge(n int) error {
	if n < 1 || n > 100000 || n > r.budget {
		return ErrIterations
	}
	r.budget -= n
	return nil
}

func (r *storeReader) authenticate(data []byte, der []byte) error {
	var m struct {
		Digest struct {
			Algorithm algorithm
			Value     []byte
		}
		Salt  []byte
		Count int `asn1:"optional,default:1"`
	}
	if !exactDER(der, &m) {
		return ErrKey
	}
	h := sha256.New
	switch m.Digest.Algorithm.Algorithm.String() {
	case "1.3.14.3.2.26":
		h = sha1.New
	case "2.16.840.1.101.3.4.2.1":
	default:
		return errUnsupportedPBE
	}
	if e := r.charge(m.Count); e != nil {
		return e
	}
	key := pfx.Derive(h(), m.Salt, r.bmp, m.Count, 3, h().Size())
	defer clear(key)
	mac := hmac.New(h, key)
	mac.Write(data)
	if !hmac.Equal(mac.Sum(nil), m.Digest.Value) {
		return ErrKey
	}
	return nil
}

func (r *storeReader) aesParams(params []byte) (cipher.Block, []byte, error) {
	var p struct{ KDF, Encryption algorithm }
	var k struct {
		Salt   []byte
		Count  int
		Length int       `asn1:"optional"`
		PRF    algorithm `asn1:"optional"`
	}
	var iv []byte
	if !exactDER(params, &p) || p.KDF.Algorithm.String() != "1.2.840.113549.1.5.12" || !exactDER(p.KDF.Parameters.FullBytes, &k) || !exactDER(p.Encryption.Parameters.FullBytes, &iv) {
		return nil, nil, errUnsupportedPBE
	}
	n := map[string]int{"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}[p.Encryption.Algorithm.String()]
	if n == 0 || k.Length != 0 && k.Length != n {
		return nil, nil, errUnsupportedPBE
	}
	h := sha256.New
	switch k.PRF.Algorithm.String() {
	case "", "1.2.840.113549.2.7":
		h = sha1.New
	case "1.2.840.113549.2.9":
	default:
		return nil, nil, errUnsupportedPBE
	}
	if e := r.charge(k.Count); e != nil {
		return nil, nil, e
	}
	key, e := pbkdf2.Key(h, r.password, k.Salt, k.Count, n)
	if e != nil {
		return nil, nil, ErrKey
	}
	defer clear(key)
	b, e := aes.NewCipher(key)
	return b, iv, e
}

func (r *storeReader) parameters(a algorithm) (cipher.Block, []byte, error) {
	oid := a.Algorithm.String()
	n := 24
	switch oid {
	case "1.2.840.113549.1.5.13":
		return r.aesParams(a.Parameters.FullBytes)
	case "1.2.840.113549.1.12.1.3":
	case "1.2.840.113549.1.12.1.6":
		n = 5
	case "1.2.840.113549.1.12.1.5":
		n = 16
	default:
		return nil, nil, errUnsupportedPBE
	}
	var p struct {
		Salt  []byte
		Count int
	}
	if !exactDER(a.Parameters.FullBytes, &p) {
		return nil, nil, ErrKey
	}
	if e := r.charge(p.Count); e != nil {
		return nil, nil, e
	}
	key := pfx.Derive(sha1.New(), p.Salt, r.bmp, p.Count, 1, n)
	defer clear(key)
	iv := pfx.Derive(sha1.New(), p.Salt, r.bmp, p.Count, 2, 8)
	if n == 24 {
		b, e := des.NewTripleDESCipher(key)
		return b, iv, e
	}
	b, e := pfx.NewRC2(key, 8*n)
	return b, iv, e
}

func (r *storeReader) open(a algorithm, data []byte) ([]byte, error) {
	b, iv, e := r.parameters(a)
	if e != nil {
		return nil, e
	}
	if len(iv) != b.BlockSize() || len(data) == 0 || len(data)%len(iv) != 0 {
		return nil, ErrKey
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, data)
	plain, ok := pfx.Unpad(out, len(iv))
	if !ok {
		return nil, ErrKey
	}
	return plain, nil
}

func (r *storeReader) contents(s contentInfo) ([]byte, error) {
	switch s.OID.String() {
	case dataOID:
		var b []byte
		if exactDER(s.Value.Bytes, &b) {
			return b, nil
		}
	case "1.2.840.113549.1.7.6":
		var v struct {
			Version int
			Content struct {
				Type asn1.ObjectIdentifier
				Alg  algorithm
				Data []byte `asn1:"tag:0"`
			}
		}
		if exactDER(s.Value.Bytes, &v) && v.Version == 0 && v.Content.Type.String() == dataOID {
			return r.open(v.Content.Alg, v.Content.Data)
		}
	default:
		return nil, errUnsupportedPBE
	}
	return nil, ErrKey
}

// ParsePKCS12 authenticates a key store and returns its single private key and optional matching leaf.
func ParsePKCS12(data []byte, password, kid, alg string) (Key, *x509.Certificate, error) {
	if len(data) > 65536 || len(password) > 1024 || strings.ContainsRune(password, 0) {
		return Key{}, nil, ErrKey
	}
	var doc struct {
		Version int
		Safe    contentInfo
		MAC     asn1.RawValue
	}
	var auth []byte
	if !exactDER(data, &doc) || doc.Version != 3 || doc.Safe.OID.String() != dataOID || !exactDER(doc.Safe.Value.Bytes, &auth) {
		return Key{}, nil, ErrKey
	}
	r := storeReader{password: password, budget: 300000}
	for _, u := range utf16.Encode([]rune(password + "\x00")) {
		r.bmp = binary.BigEndian.AppendUint16(r.bmp, u)
	}
	defer clear(r.bmp)
	if e := r.authenticate(auth, doc.MAC.FullBytes); e != nil {
		return Key{}, nil, e
	}
	var safes []contentInfo
	if !exactDER(auth, &safes) {
		return Key{}, nil, ErrKey
	}
	var key []byte
	var certs []*x509.Certificate
	for _, s := range safes {
		b, e := r.contents(s)
		if e != nil {
			return Key{}, nil, e
		}
		var bags []contentInfo
		if !exactDER(b, &bags) {
			return Key{}, nil, ErrKey
		}
		for _, bag := range bags {
			value := bag.Value.Bytes
			switch bag.OID.String() {
			case "1.2.840.113549.1.12.10.1.3":
				var c contentInfo
				var der []byte
				if !exactDER(value, &c) || c.OID.String() != "1.2.840.113549.1.9.22.1" || !exactDER(c.Value.Bytes, &der) {
					return Key{}, nil, ErrKey
				}
				cert, e := storeCertificate(der, alg)
				if e != nil {
					return Key{}, nil, ErrKey
				}
				certs = append(certs, cert)
			case "1.2.840.113549.1.12.10.1.1", "1.2.840.113549.1.12.10.1.2":
				if key != nil {
					return Key{}, nil, ErrKey
				}
				if bag.OID[len(bag.OID)-1] == 1 {
					key = value
					continue
				}
				var enc struct {
					Alg  algorithm
					Data []byte
				}
				if !exactDER(value, &enc) {
					return Key{}, nil, ErrKey
				}
				key, e = r.open(enc.Alg, enc.Data)
				if e != nil {
					return Key{}, nil, e
				}
				defer clear(key)
			default:
				return Key{}, nil, ErrKey
			}
		}
	}

	var info struct {
		Version   int
		Algorithm algorithm
		Secret    []byte
	}
	if !exactDER(key, &info) || info.Version != 0 {
		return Key{}, nil, ErrKey
	}
	k, e := ParseKey(key, kid, alg)
	if e != nil || len(certs) == 0 {
		return k, nil, e
	}
	expected, e := k.Thumbprint()
	if e != nil {
		return Key{}, nil, e
	}
	for _, cert := range certs {
		public, e := ParseKey(cert.RawSubjectPublicKeyInfo, kid, alg)
		if e != nil {
			continue
		}
		actual, e := public.Thumbprint()
		if e == nil && subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1 {
			if alg == "ES256K" || alg == "Ed448" {
				cert.PublicKey = public.jwk().Key
			}
			return k, cert, nil
		}
	}
	return Key{}, nil, ErrKey
}

// crypto/x509 does not parse secp256k1. Preserve the signed bytes and
// leaf metadata for callers who validate trust separately.
func storeCertificate(der []byte, alg string) (*x509.Certificate, error) {
	cert, e := x509.ParseCertificate(der)
	if e == nil || alg != "ES256K" {
		return cert, e
	}
	var doc struct {
		TBS struct {
			Raw       asn1.RawContent
			Version   int `asn1:"optional,explicit,tag:0"`
			Serial    *big.Int
			Signature algorithm
			Issuer    pkix.RDNSequence
			Validity  struct{ Start, End time.Time }
			Subject   pkix.RDNSequence
			SPKI      asn1.RawValue
		}
		Algorithm algorithm
		Signature asn1.BitString
	}
	if !exactDER(der, &doc) {
		return nil, ErrKey
	}
	t := doc.TBS
	if _, e := parseExtended(t.SPKI.FullBytes, "", alg); e != nil {
		return nil, ErrKey
	}
	c := &x509.Certificate{Raw: der, RawTBSCertificate: t.Raw, RawSubjectPublicKeyInfo: t.SPKI.FullBytes, Version: t.Version + 1, SerialNumber: t.Serial, NotBefore: t.Validity.Start, NotAfter: t.Validity.End, Signature: doc.Signature.Bytes}
	c.Subject.FillFromRDNSequence(&t.Subject)
	c.Issuer.FillFromRDNSequence(&t.Issuer)
	return c, nil
}
