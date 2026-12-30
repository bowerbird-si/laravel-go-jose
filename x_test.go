package jose

import (
	"crypto/ecdh"
	"encoding/hex"
	"testing"
)

func TestRFC8037Agreement(t *testing.T) {
	seed, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	priv, e := ecdh.X25519().NewPrivateKey(seed)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := raw.DecodeString("3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08")
	pub, e := ecdh.X25519().NewPublicKey(b)
	if e != nil {
		t.Fatal(e)
	}
	z, e := priv.ECDH(pub)
	if e != nil || hex.EncodeToString(z) != "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" {
		t.Fatal("RFC 8037 A.6")
	}
	kek, e := agreement(priv, pub, object{"alg": "ECDH-ES+A128KW"})
	if e != nil || len(kek) != 16 {
		t.Fatal("agreement")
	}
}
