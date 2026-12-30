package jose

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/json"
	"strings"

	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/sign/ed448"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	j "github.com/go-jose/go-jose/v4"
)

func extendedPublic(v any) any {
	switch p := v.(type) {
	case *secp.PrivateKey:
		if p == nil {
			return nil
		}
		return p.PubKey()
	case ed448.PrivateKey:
		if len(p) != ed448.PrivateKeySize {
			return nil
		}
		return p.Public()
	case *ecdh.PrivateKey:
		if p == nil {
			return nil
		}
		return p.PublicKey()
	case *secp.PublicKey:
		if p == nil {
			return nil
		}
		return p
	case *ecdh.PublicKey:
		if p == nil {
			return nil
		}
		return p
	case ed448.PublicKey:
		return p
	}
	return nil
}
func extendedFields(v any) object {
	switch p := extendedPublic(v).(type) {
	case *secp.PublicKey:
		b := p.SerializeUncompressed()
		return object{"kty": "EC", "crv": "secp256k1", "x": raw.EncodeToString(b[1:33]), "y": raw.EncodeToString(b[33:])}
	case ed448.PublicKey:
		return object{"kty": "OKP", "crv": "Ed448", "x": raw.EncodeToString(p)}
	case *ecdh.PublicKey:
		return object{"kty": "OKP", "crv": "X25519", "x": raw.EncodeToString(p.Bytes())}
	}
	return nil
}
func bindExtended(k j.JSONWebKey, alg string) (Key, error) {
	use := "sig"
	switch p := extendedPublic(k.Key).(type) {
	case *secp.PublicKey:
		if alg != "ES256K" || !p.IsOnCurve() {
			return Key{}, ErrKey
		}
	case ed448.PublicKey:
		if alg != "Ed448" || len(p) != 57 || p[56]&127 != 0 || smallEd448(p) {
			return Key{}, ErrKey
		}
		if _, e := goldilocks.FromBytes(p); e != nil {
			return Key{}, ErrKey
		}
	case *ecdh.PublicKey:
		if p == nil {
			return Key{}, ErrKey
		}
		if !strings.HasPrefix(alg, "ECDH-ES") || p.Curve() != ecdh.X25519() {
			return Key{}, ErrKey
		}
		// X25519 only reports low-order inputs during agreement.
		probe, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			return Key{}, ErrKey
		}
		shared, e := probe.ECDH(p)
		clear(shared)
		if e != nil {
			return Key{}, ErrKey
		}
		use = "enc"
	default:
		return Key{}, ErrKey
	}
	if k.Use != "" && k.Use != use {
		return Key{}, ErrKey
	}
	if key, ok := k.Key.(ed448.PrivateKey); ok {
		if !key.Equal(ed448.NewKeyFromSeed(key.Seed())) {
			return Key{}, ErrKey
		}
		k.Key = append(ed448.PrivateKey(nil), key...)
	}
	if key, ok := k.Key.(ed448.PublicKey); ok {
		k.Key = append(ed448.PublicKey(nil), key...)
	}
	k.Use = use
	k.Algorithm = alg
	return newKey(k), nil
}
func extendedPrivate(alg string, d []byte) (any, error) {
	switch alg {
	case "ES256K":
		var n secp.ModNScalar
		if len(d) != 32 || n.SetByteSlice(d) || n.IsZero() {
			return nil, ErrKey
		}
		return secp.NewPrivateKey(&n), nil
	case "Ed448":
		if len(d) != 57 {
			return nil, ErrKey
		}
		return ed448.NewKeyFromSeed(d), nil
	default:
		return ecdh.X25519().NewPrivateKey(d)
	}
}
func importExtended(b []byte, alg string) (Key, error) {
	var m object
	if json.Unmarshal(b, &m) != nil {
		return Key{}, ErrKey
	}
	for _, name := range []string{"alg", "kid", "use", "d"} {
		if v, ok := m[name]; ok {
			if _, ok := v.(string); !ok {
				return Key{}, ErrKey
			}
		}
	}
	if has(m, "alg") && m["alg"] != alg {
		return Key{}, ErrKey
	}
	kid, _ := m["kid"].(string)
	x, _ := m["x"].(string)
	pub, e := raw.DecodeString(x)
	if e != nil {
		return Key{}, ErrKey
	}
	var v any
	if d, ok := m["d"].(string); ok {
		seed, err := raw.DecodeString(d)
		if err != nil || raw.EncodeToString(seed) != d {
			return Key{}, ErrKey
		}
		v, e = extendedPrivate(alg, seed)
	} else {
		switch alg {
		case "ES256K":
			y, _ := m["y"].(string)
			b, err := raw.DecodeString(y)
			if err != nil || len(pub) != 32 || len(b) != 32 {
				return Key{}, ErrKey
			}
			v, e = secp.ParsePubKey(append(append([]byte{4}, pub...), b...))
		case "Ed448":
			v = ed448.PublicKey(pub)
		default:
			v, e = ecdh.X25519().NewPublicKey(pub)
		}
	}
	if e != nil {
		return Key{}, ErrKey
	}
	k, e := Bind(j.JSONWebKey{Key: v, KeyID: kid}, alg)
	if e != nil || has(m, "use") && m["use"] != k.jwk().Use {
		return Key{}, ErrKey
	}
	for n, val := range extendedFields(v) {
		if m[n] != val {
			return Key{}, ErrKey
		}
	}
	if has(m, "key_ops") && (json.Unmarshal([]byte(encode(m["key_ops"])), &k.ops) != nil || len(k.ops) == 0) {
		return Key{}, ErrKey
	}
	return k, nil
}
func generateExtended(kid, alg string) (Key, error) {
	var v any
	var e error
	switch alg {
	case "ES256K":
		v, e = secp.GeneratePrivateKey()
	case "Ed448":
		_, v, e = ed448.GenerateKey(rand.Reader)
	default:
		v, e = ecdh.X25519().GenerateKey(rand.Reader)
	}
	if e != nil {
		return Key{}, ErrKey
	}
	return Bind(j.JSONWebKey{Key: v, KeyID: kid}, alg)
}
func extraSign(k Key, b []byte) ([]byte, error) {
	switch p := k.jwk().Key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(p, b), nil
	case ed448.PrivateKey:
		return ed448.Sign(p, b, ""), nil
	case *secp.PrivateKey:
		h := sha256.Sum256(b)
		sig := ecdsa.Sign(p, h[:])
		r, s := sig.R(), sig.S()
		rb, sb := r.Bytes(), s.Bytes()
		return append(rb[:], sb[:]...), nil
	}
	return nil, ErrKey
}
func extraVerify(k Key, b, sig []byte) bool {
	switch p := k.verification().(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(p, b, sig)
	case ed448.PublicKey:
		return len(sig) == 114 && ed448.Verify(p, b, sig, "")
	case *secp.PublicKey:
		var r, s secp.ModNScalar
		if len(sig) != 64 || r.SetByteSlice(sig[:32]) || s.SetByteSlice(sig[32:]) {
			return false
		}
		h := sha256.Sum256(b)
		return ecdsa.NewSignature(&r, &s).Verify(h[:], p)
	}
	return false
}

type ecPrivate struct {
	Version int
	D       []byte
	Curve   asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	Public  asn1.BitString        `asn1:"optional,explicit,tag:1"`
}
type algorithmID struct {
	Algorithm asn1.ObjectIdentifier
	Curve     asn1.ObjectIdentifier `asn1:"optional"`
}

func exactDER(data []byte, v any) bool {
	rest, e := asn1.Unmarshal(data, v)
	return e == nil && len(rest) == 0
}
func parseExtended(data []byte, kid, alg string) (Key, error) {
	var spki struct {
		ID     algorithmID
		Public asn1.BitString
	}
	var pk struct {
		Version int
		ID      algorithmID
		Private []byte
	}
	curve := asn1.ObjectIdentifier{1, 3, 132, 0, 10}
	valid := func(id algorithmID) bool {
		if alg == "Ed448" {
			return id.Algorithm.Equal(asn1.ObjectIdentifier{1, 3, 101, 113}) && len(id.Curve) == 0
		}
		return id.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}) && id.Curve.Equal(curve)
	}
	var v any
	var e error
	if exactDER(data, &spki) && valid(spki.ID) && spki.Public.BitLength == 8*len(spki.Public.Bytes) {
		if alg == "Ed448" {
			v = ed448.PublicKey(spki.Public.Bytes)
		} else {
			v, e = secp.ParsePubKey(spki.Public.Bytes)
		}
	} else {
		wrapped := exactDER(data, &pk)
		if wrapped {
			if !valid(pk.ID) || pk.Version != 0 {
				return Key{}, ErrKey
			}
			data = pk.Private
		}
		if alg == "Ed448" {
			var seed []byte
			if !wrapped || !exactDER(data, &seed) {
				return Key{}, ErrKey
			}
			v, e = extendedPrivate(alg, seed)
		} else {
			var ec ecPrivate
			if !exactDER(data, &ec) || ec.Version != 1 || (!wrapped || len(ec.Curve) > 0) && !ec.Curve.Equal(curve) {
				return Key{}, ErrKey
			}
			v, e = extendedPrivate(alg, ec.D)
			if e == nil && len(ec.Public.Bytes) > 0 && subtle.ConstantTimeCompare(v.(*secp.PrivateKey).PubKey().SerializeUncompressed(), ec.Public.Bytes) != 1 {
				return Key{}, ErrKey
			}
		}
	}
	if e != nil {
		return Key{}, ErrKey
	}
	return Bind(j.JSONWebKey{Key: v, KeyID: kid}, alg)
}
