package jose_test

import (
	"encoding/json"
	jose "github.com/bowerbird-si/laravel-go-jose"
	"os"
	"path/filepath"
	"testing"
)

func TestNewCurves(t *testing.T) {
	for _, alg := range []string{"ES256K", "Ed448", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"} {
		t.Run(alg, func(t *testing.T) {
			k, e := jose.Generate("test", alg, 255)
			if e != nil {
				t.Fatal(e)
			}
			set, e := (jose.Set{k}).PublicJSON()
			if e != nil {
				t.Fatal(e)
			}
			var doc struct{ Keys []json.RawMessage }
			if json.Unmarshal(set, &doc) != nil || len(doc.Keys) != 1 {
				t.Fatal("public")
			}
			p, e := jose.Import(doc.Keys[0], alg)
			if e != nil {
				t.Fatal(e)
			}
			a, e := p.ThumbprintURI()
			b, err := k.ThumbprintURI()
			if e != nil || err != nil || a != b {
				t.Fatal("thumbprint")
			}
			l := jose.Limits{}
			for _, f := range []jose.Format{jose.Compact, jose.Flattened, jose.General} {
				var msg []byte
				if alg == "ES256K" || alg == "Ed448" {
					s, err := l.Sign([]byte("test"), jose.Set{k}, jose.Signing{Format: f})
					if err != nil {
						t.Fatal(err)
					}
					msg, e = l.Verify(s, p, 0, nil, "")
				} else {
					s, err := l.Encrypt([]byte("test"), jose.Set{p}, jose.Encryption{Content: "A256GCM", Format: f})
					if err != nil {
						t.Fatalf("encrypt %d: %v", f, err)
					}
					msg, e = l.Decrypt(s, k, 0, "A256GCM")
				}
				if e != nil || string(msg) != "test" {
					t.Fatalf("format %d: %v", f, e)
				}
			}
		})
	}
}
func TestMixedRecipients(t *testing.T) {
	var set jose.Set
	for _, alg := range []string{"A256KW", "A256GCMKW", "ECDH-ES+A256KW", "PBES2-HS512+A256KW"} {
		k, e := jose.Generate(alg, alg, 256)
		if e != nil {
			t.Fatal(e)
		}
		set = append(set, k)
	}
	l := jose.Limits{}
	s, e := l.Encrypt([]byte("test"), set, jose.Encryption{Content: "A256GCM", Format: jose.General})
	if e != nil {
		t.Fatal(e)
	}
	for i, k := range set {
		if b, e := l.Decrypt(s, k, i, "A256GCM"); e != nil || string(b) != "test" {
			t.Fatal(i, e)
		}
	}
}
func TestKeyCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	run := func(force bool) error {
		_, e := jose.KeyCommand("generate-set", nil, "k", "ES256K", 256, 2, path, force)
		return e
	}
	if run(false) != nil || run(false) == nil || run(true) != nil {
		t.Fatal("output")
	}
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("mode")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = jose.KeyCommand("rotate", b, "next", "ES256K", 256, 2, path, true); e != nil {
		t.Fatal(e)
	}
	if _, e = jose.KeyCommand("public", b, "", "ES256K", 256, 1, "", false); e != nil {
		t.Fatal(e)
	}
	f, e := jose.AnalyzeJSON([]byte(`{"kty":"oct","k":"AQ","alg":"HS256","use":"sig","kid":"k"}`))
	if e != nil || len(f) != 2 || f[0].Severity != "high" {
		t.Fatal("analysis")
	}
}

func TestKeyFiles(t *testing.T) {
	dir := os.Getenv("JOSE_FILES")
	if dir == "" {
		t.Skip("requires temporary OpenSSL files")
	}
	read := func(name string) []byte {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	for curve, alg := range map[string]string{"secp256k1": "ES256K", "Ed448": "Ed448", "X25519": "ECDH-ES"} {
		a, e := jose.ParseKey(read(curve+".pem"), "k", alg)
		if e != nil {
			t.Fatal(curve, e)
		}
		p, e := jose.ParseKey(read(curve+".pub"), "k", alg)
		if e != nil {
			t.Fatal(curve, e)
		}
		x, e := a.Thumbprint()
		y, err := p.Thumbprint()
		if e != nil || err != nil || x != y {
			t.Fatal(curve)
		}
	}
	if _, _, e := jose.ParsePKCS12(read("test.p12"), "example", "k", "RS256"); e != nil {
		t.Fatal(e)
	}
	if _, _, e := jose.ParsePKCS12(read("test.p12"), "wrong", "k", "RS256"); e == nil {
		t.Fatal("password")
	}
	if _, _, e := jose.ParsePKCS12(read("limit.p12"), "example", "k", "RS256"); e == nil {
		t.Fatal("iterations")
	}
}

// RFC 8037 Appendix A.6 gives the public JWK for the recipient.
func TestX25519Public(t *testing.T) {
	b := []byte(`{"kty":"OKP","crv":"X25519","kid":"Bob","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}`)
	k, e := jose.Import(b, "ECDH-ES+A128KW")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = (jose.Limits{}).Encrypt([]byte("test"), jose.Set{k}, jose.Encryption{Content: "A128GCM"}); e != nil {
		t.Fatal(e)
	}
}
func TestCurveOperations(t *testing.T) {
	for _, alg := range []string{"ES256K", "Ed448"} {
		k, e := jose.Generate("a", alg, 256)
		if e != nil {
			t.Fatal(e)
		}
		set, e := (jose.Set{k}).PublicJSON()
		if e != nil {
			t.Fatal(e)
		}
		var v struct{ Keys []map[string]any }
		if json.Unmarshal(set, &v) != nil {
			t.Fatal("set")
		}
		v.Keys[0]["key_ops"] = []string{"sign"}
		b, _ := json.Marshal(v.Keys[0])
		p, e := jose.Import(b, alg)
		if e != nil {
			t.Fatal(e)
		}
		l := jose.Limits{}
		msg, e := l.Sign([]byte("abc"), jose.Set{k}, jose.Signing{Detached: true, Unencoded: true})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = l.Verify(msg, p, 0, []byte("abc"), ""); e == nil {
			t.Fatal("operation")
		}
		if _, e = l.Verify(msg, k, 0, []byte("abc"), ""); e != nil {
			t.Fatal(e)
		}
	}
}
