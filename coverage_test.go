package jose_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	jose "github.com/bowerbird-si/laravel-go-jose"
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

func TestAnalysisFindings(t *testing.T) {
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
	for name, pw := range map[string]string{
		"legacy": "example", "empty": "", "nocerts": "example", "rc128": "example",
		"short": "x", "blank": "", "unicode": "café雪", "long": strings.Repeat("0", 80),
	} {
		_, cert, e := jose.ParsePKCS12(read(name+".p12"), pw, "k", "RS256")
		if e != nil || (cert == nil) != (name == "nocerts") {
			t.Fatal(name, e)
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

func TestX25519Content(t *testing.T) {
	l := jose.Limits{}
	other, e := jose.Generate("kw", "A256KW", 256)
	if e != nil {
		t.Fatal(e)
	}
	for _, alg := range []string{"ECDH-ES", "ECDH-ES+A256KW"} {
		k, e := jose.Generate("x", alg, 255)
		if e != nil {
			t.Fatal(e)
		}
		for _, enc := range []string{"A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"} {
			sets := []jose.Set{{k}}
			if alg != "ECDH-ES" {
				sets = append(sets, jose.Set{other, k})
			}
			for _, keys := range sets {
				aad := []byte("orders")
				token, e := l.Encrypt([]byte("test"), keys, jose.Encryption{Content: enc, Format: jose.General, AAD: aad})
				if e != nil {
					t.Fatal(alg, enc, e)
				}
				for i, key := range keys {
					data, e := l.DecryptWithAAD(token, key, i, enc, aad)
					if e != nil || string(data) != "test" {
						t.Fatal(alg, enc, i, e)
					}
					if _, e = l.DecryptWithAAD(token, key, i, enc, []byte("other")); e == nil {
						t.Fatal("AAD")
					}
				}
			}
		}
	}
}
