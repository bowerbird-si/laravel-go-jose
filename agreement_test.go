package jose_test

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	j "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cipher"
	"os"
	"testing"
)

// RFC 7518 Appendix C uses the same provider as the ECDH-ES envelope.
func TestAgreement(t *testing.T) {
	b, e := os.ReadFile("conformance/agreement.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Local, Peer j.JSONWebKey
		Expected    string
	}
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	out := josecipher.DeriveECDHES("A128GCM", []byte("Alice"), []byte("Bob"), v.Local.Key.(*ecdsa.PrivateKey), v.Peer.Key.(*ecdsa.PublicKey), 16)
	if base64.RawURLEncoding.EncodeToString(out) != v.Expected {
		t.Fatal("RFC 7518 Appendix C")
	}
}
