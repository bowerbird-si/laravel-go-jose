package jose

import (
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	j "github.com/go-jose/go-jose/v4"
	p12 "software.sslmate.com/src/go-pkcs12"
	"strings"
)

// ParsePKCS12 reads a password-protected key and leaf certificate as in JWKFactory.
// Use DER with a visible certificate bag and a shrouded private key.
func ParsePKCS12(data []byte, password, kid, alg string) (Key, *x509.Certificate, error) {
	if len(data) > 65536 || len(password) > 1024 || password == "" || strings.ContainsRune(password, 0) {
		return Key{}, nil, ErrKey
	}
	var doc struct {
		Version int
		Safe    contentInfo
		MAC     asn1.RawValue
	}
	if !exactDER(data, &doc) || doc.Version != 3 || !doc.Safe.valid() || doc.MAC.Tag != 16 {
		return Key{}, nil, ErrKey
	}
	var safes []contentInfo
	if !exactDER(doc.Safe.Data, &safes) || len(safes) == 0 || len(safes) > 2 {
		return Key{}, nil, ErrKey
	}
	budget := 300000
	if !boundedDER(doc.MAC.FullBytes, 0, &budget) {
		return Key{}, nil, ErrIterations
	}
	for _, s := range safes {
		if !s.valid() || !boundedDER(s.Data, 0, &budget) {
			return Key{}, nil, ErrIterations
		}
	}
	v, cert, _, err := p12.DecodeChain(data, password)
	if err != nil || cert == nil {
		return Key{}, nil, ErrKey
	}
	signer, ok := v.(crypto.Signer)
	if !ok {
		return Key{}, nil, ErrKey
	}
	pub, e := x509.MarshalPKIXPublicKey(signer.Public())
	if e != nil || subtle.ConstantTimeCompare(pub, cert.RawSubjectPublicKeyInfo) != 1 {
		return Key{}, nil, ErrKey
	}
	k, e := Bind(j.JSONWebKey{Key: v, KeyID: kid}, alg)
	if e != nil {
		return Key{}, nil, ErrKey
	}
	return k, cert, nil
}

type contentInfo struct {
	OID  asn1.ObjectIdentifier
	Data []byte `asn1:"explicit,tag:0"`
}

func (s contentInfo) valid() bool {
	return s.OID.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
}

// Inspect the MAC and every visible bag before starting password derivation.
func boundedDER(b []byte, depth int, budget *int) bool {
	if depth > 20 {
		return false
	}
	for len(b) > 0 {
		var v asn1.RawValue
		rest, e := asn1.Unmarshal(b, &v)
		if e != nil {
			return false
		}
		b = rest
		if v.IsCompound {
			if !boundedDER(v.Bytes, depth+1, budget) {
				return false
			}
		} else if v.Class == 0 && v.Tag == 2 {
			var n int
			if !exactDER(v.FullBytes, &n) || n < 0 || n > 100000 {
				return false
			}
			*budget -= n
			if *budget < 0 {
				return false
			}
		}
	}
	return true
}
