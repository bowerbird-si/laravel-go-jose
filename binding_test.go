package jose_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"math/big"
	"testing"

	jose "github.com/bowerbird-si/laravel-go-jose"
	"github.com/cloudflare/circl/sign/ed448"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	j "github.com/go-jose/go-jose/v4"
)

func TestBindingPolicy(t *testing.T) {
	var one secp.FieldVal
	one.SetInt(1)
	for _, tc := range []struct {
		alg string
		key any
	}{
		{"ES256K", new(secp.PrivateKey)}, {"ES256K", new(secp.PublicKey)}, {"ES256K", secp.NewPublicKey(&one, &one)},
		{"ES256", new(ecdsa.PrivateKey)}, {"ES256", &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}},
		{"RS256", new(rsa.PublicKey)}, {"RS256", (*rsa.PrivateKey)(nil)},
		{"Ed448", make(ed448.PublicKey, 57)}, {"Ed448", make(ed448.PrivateKey, 114)},
		{"Ed25519", make(ed25519.PublicKey, 32)}, {"Ed25519", make(ed25519.PrivateKey, 64)},
		{"ECDH-ES", new(ecdh.PublicKey)}, {"ECDH-ES", new(ecdh.PrivateKey)},
		{"ML-DSA-44", new(mldsa.PrivateKey)}, {"ML-DSA-44", new(mldsa.PublicKey)}, {"HS256", []byte(nil)},
	} {
		if _, e := jose.Bind(j.JSONWebKey{Key: tc.key}, tc.alg); e == nil {
			t.Errorf("%s %T", tc.alg, tc.key)
		}
	}
}

func TestExternalDataPolicy(t *testing.T) {
	k, e := jose.Generate("a", "dir", 256)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = (jose.Limits{}).Encrypt(nil, jose.Set{k}, jose.Encryption{Content: "A256GCM", Format: jose.Flattened, AAD: []byte{}}); e == nil {
		t.Fatal("empty external data")
	}
}

func TestRecipientSelection(t *testing.T) {
	a, e := jose.Generate("one", "RSA-OAEP-256", 2048)
	if e != nil {
		t.Fatal(e)
	}
	b, e := jose.Generate("one", "RSA-OAEP-256", 2048)
	if e != nil {
		t.Fatal(e)
	}
	other, e := jose.Generate("two", "A256KW", 256)
	if e != nil {
		t.Fatal(e)
	}
	l := jose.Limits{}
	token, e := l.Encrypt([]byte("pair"), jose.Set{a, other}, jose.Encryption{Content: "A128GCM", Format: jose.General})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = l.Decrypt(token, b, 0, "A128GCM"); e != jose.ErrToken {
		t.Fatal("recipient")
	}
	if data, e := l.Decrypt(token, a, 0, "A128GCM"); e != nil || string(data) != "pair" {
		t.Fatal(e)
	}
}
