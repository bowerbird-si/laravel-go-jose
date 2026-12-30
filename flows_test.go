package jose_test

import (
	"bytes"
	"encoding/json"
	jose "github.com/bowerbird-si/laravel-go-jose"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSignatures(t *testing.T) {
	for alg, bits := range map[string]int{"HS256": 256, "HS384": 384, "HS512": 512, "RS256": 2048, "PS384": 2048, "ES256": 256, "ES384": 384, "ES512": 521, "Ed25519": 256} {
		t.Run(alg, func(t *testing.T) {
			k, e := jose.Generate("a", alg, bits)
			if e != nil {
				t.Fatal(e)
			}
			for _, f := range []jose.Format{jose.Compact, jose.Flattened, jose.General} {
				for _, detach := range []bool{false, true} {
					for _, unencoded := range []bool{false, true} {
						p := []byte("é")
						if f == jose.Compact && unencoded && !detach {
							p = []byte("paid")
						}
						keys := jose.Set{k}
						if f == jose.General {
							keys = append(keys, k)
						}
						l := jose.Limits{}
						s, e := l.Sign(p, keys, jose.Signing{Format: f, Detached: detach, Unencoded: unencoded})
						if e != nil {
							t.Fatal(e)
						}
						var external []byte
						if detach {
							external = p
						}
						v, e := l.Verify(s, k, len(keys)-1, external, "")
						if e != nil || !bytes.Equal(p, v) {
							t.Fatalf("%v %v %v: %v", f, detach, unencoded, e)
						}
						if _, e = l.Verify(s+"!", k, 0, external, ""); e == nil {
							t.Fatal("trailing data accepted")
						}
					}
				}
			}
		})
	}
}
func TestEncryption(t *testing.T) {
	for alg, bits := range map[string]int{"dir": 256, "A128KW": 128, "A256GCMKW": 256, "PBES2-HS256+A128KW": 256, "ECDH-ES": 256, "ECDH-ES+A256KW": 256, "RSA-OAEP-256": 2048} {
		t.Run(alg, func(t *testing.T) {
			k, e := jose.Generate("a", alg, bits)
			if e != nil {
				t.Fatal(e)
			}
			for _, f := range []jose.Format{jose.Compact, jose.Flattened, jose.General} {
				for _, enc := range []string{"A256GCM", "A128CBC-HS256"} {
					keys := jose.Set{k}
					if f == jose.General && alg == "A128KW" {
						keys = append(keys, k)
					}
					l := jose.Limits{}
					s, e := l.Encrypt([]byte("test"), keys, jose.Encryption{Content: enc, Format: f})
					if e != nil {
						t.Fatal(e)
					}
					v, e := l.Decrypt(s, k, len(keys)-1, enc)
					if e != nil || string(v) != "test" {
						t.Fatalf("%v %s: %v", f, enc, e)
					}
				}
			}
		})
	}
}
func TestPolicy(t *testing.T) {
	k, e := jose.Secret([]byte(strings.Repeat("x", 32)), "one", "HS256")
	if e != nil {
		t.Fatal(e)
	}
	s, e := jose.Set{}.Rotate(k, 1)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Select("one", "sig", "HS256"); e != nil {
		t.Fatal(e)
	}
	b, e := s.PublicJSON()
	if e != nil || string(b) != `{"keys":[]}` {
		t.Fatal("shared key published")
	}
	issuer, audience := "i", "a"
	c := jose.Claims{Issuer: &issuer, Audience: &audience, Required: []string{"exp"}}
	for _, v := range []string{`{}`, `{"iss":"i","aud":"a","exp":1}`, `{"iss":"i","aud":"a","exp":"3"}`} {
		if _, e = c.Validate([]byte(v), time.Unix(1, 0)); e == nil {
			t.Fatal(v)
		}
	}
	if _, e = c.Validate([]byte(`{"iss":"i","aud":["a"],"exp":2}`), time.Unix(1, 0)); e != nil {
		t.Fatal(e)
	}
}
func TestOracle(t *testing.T) {
	var doc struct {
		Cases []struct {
			Out struct{ Token, Alg, Payload, Thumbprint string }
		}
	}
	data, e := os.ReadFile("conformance/fixtures/jose.json")
	if e != nil {
		t.Fatal(e)
	}
	if json.Unmarshal(data, &doc) != nil || len(doc.Cases) != 9 {
		t.Fatal("fixtures")
	}
	for _, row := range doc.Cases {
		o := row.Out
		k, e := jose.Secret(bytes.Repeat([]byte("x"), 64), "", o.Alg)
		if e != nil {
			t.Fatal(e)
		}
		h, e := k.Thumbprint()
		if e != nil || h != o.Thumbprint {
			t.Fatal("thumbprint")
		}
		p, e := (jose.Limits{}).Verify(o.Token, k, 0, nil, "")
		if e != nil || string(p) != o.Payload {
			t.Fatal(e)
		}
		s, e := (jose.Limits{}).Sign(p, jose.Set{k}, jose.Signing{})
		if e != nil || s != o.Token {
			t.Fatal("signature")
		}
	}
}
func FuzzVerify(f *testing.F) {
	k, _ := jose.Generate("", "HS256", 256)
	f.Add("a.b.c")
	f.Fuzz(func(_ *testing.T, s string) { _, _ = (jose.Limits{}).Verify(s, k, 0, nil, "") })
}
func FuzzDecrypt(f *testing.F) {
	k, _ := jose.Generate("", "dir", 256)
	f.Add("a.b.c.d.e")
	f.Fuzz(func(_ *testing.T, s string) { _, _ = (jose.Limits{}).Decrypt(s, k, 0, "A256GCM") })
}

func TestRFC(t *testing.T) {
	b, e := os.ReadFile("conformance/rfc.json")
	if e != nil {
		t.Fatal(e)
	}
	var rows []struct {
		RFC                 int
		Key                 json.RawMessage
		Alg, Token, Payload string
	}
	if json.Unmarshal(b, &rows) != nil || len(rows) != 6 {
		t.Fatal("RFC data")
	}
	for _, row := range rows {
		k, e := jose.Import(row.Key, row.Alg)
		if e != nil {
			t.Errorf("%d: %v", row.RFC, e)
			continue
		}
		l := jose.Limits{}
		var p []byte
		switch row.RFC {
		case 7638:
			h, err := k.Thumbprint()
			p, e = []byte(h), err
		case 7516:
			p, e = l.Decrypt(row.Token, k, 0, "A128CBC-HS256")
		case 7797:
			p, e = l.Verify(row.Token, k, 0, []byte(row.Payload), "")
		default:
			p, e = l.Verify(row.Token, k, 0, nil, "")
		}
		if e != nil || string(p) != row.Payload {
			t.Errorf("%d: %v", row.RFC, e)
		}
	}
}

func TestLimits(t *testing.T) {
	k, e := jose.Generate("one", "HS256", 256)
	if e != nil {
		t.Fatal(e)
	}
	p := []byte("token")
	for _, l := range []jose.Limits{{Bytes: 1}, {Plaintext: 1}, {Signatures: 1}} {
		if _, e := l.Sign(p, jose.Set{k, k}, jose.Signing{Format: jose.General}); e == nil {
			t.Fatal("limit")
		}
	}
	if _, e := (jose.Claims{}).Validate([]byte(`{"exp":0,"exp":100}`), time.Unix(1, 0)); e == nil {
		t.Fatal("duplicate claims")
	}
	if _, e := (jose.Limits{Iterations: 100}).Encrypt(p, jose.Set{mustPassword(t)}, jose.Encryption{Content: "A256GCM"}); e != jose.ErrIterations {
		t.Fatal(e)
	}
}
func mustPassword(t *testing.T) jose.Key {
	t.Helper()
	k, e := jose.Generate("one", "PBES2-HS256+A128KW", 256)
	if e != nil {
		t.Fatal(e)
	}
	return k
}

func TestAAD(t *testing.T) {
	k, e := jose.Generate("one", "dir", 256)
	if e != nil {
		t.Fatal(e)
	}
	aad := []byte("orders")
	l := jose.Limits{}
	s, e := l.Encrypt([]byte("paid"), jose.Set{k}, jose.Encryption{Content: "A256GCM", Format: jose.Flattened, AAD: aad})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = l.DecryptWithAAD(s, k, 0, "A256GCM", aad); e != nil {
		t.Fatal(e)
	}
	if _, e = l.Decrypt(s, k, 0, "A256GCM"); e == nil {
		t.Fatal("missing AAD")
	}
}

func TestRecipients(t *testing.T) {
	first, e := jose.Generate("one", "A256KW", 256)
	if e != nil {
		t.Fatal(e)
	}
	second, e := jose.Generate("two", "A256KW", 256)
	if e != nil {
		t.Fatal(e)
	}
	l := jose.Limits{}
	aad := []byte("orders")
	token, e := l.Encrypt([]byte("paid"), jose.Set{first, second}, jose.Encryption{Content: "A256GCM", Format: jose.General, AAD: aad})
	if e != nil {
		t.Fatal(e)
	}
	p, e := l.DecryptWithAAD(token, second, 1, "A256GCM", aad)
	if e != nil || string(p) != "paid" {
		t.Fatal(e)
	}
	if _, e = l.DecryptWithAAD(token, second, 0, "A256GCM", aad); e == nil {
		t.Fatal("wrong recipient")
	}
	if _, e = l.DecryptWithAAD(token, second, 1, "A256GCM", []byte("other")); e == nil {
		t.Fatal("wrong AAD")
	}
	if _, e = (jose.Limits{Recipients: 1}).DecryptWithAAD(token, first, 0, "A256GCM", aad); e != jose.ErrCount {
		t.Fatal(e)
	}
}
