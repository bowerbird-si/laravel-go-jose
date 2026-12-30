package laraveljose_test

import (
	"bytes"
	"fmt"
	jose "github.com/bowerbird-si/laravel-go-jose"
	adapter "github.com/bowerbird-si/laravel-go-jose/laraveljose"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNested(t *testing.T) {
	a, e := jose.Generate("issuer", "HS256", 256)
	if e != nil {
		t.Fatal(e)
	}
	b, e := jose.Generate("recipient", "dir", 256)
	if e != nil {
		t.Fatal(e)
	}
	s := adapter.Service{Profiles: adapter.Config{"orders": {Keys: jose.Set{a, b}, Signature: "HS256", Management: "dir", Content: "A256GCM", Claims: jose.Claims{Required: []string{"exp"}}}}}
	signed, e := s.Sign("orders", "issuer", []byte(`{"exp":2}`))
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.Encrypt("orders", "recipient", []byte(signed))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.OpenNested("orders", "recipient", "issuer", token, time.Unix(1, 0)); e != nil {
		t.Fatal(e)
	}
	if _, e = s.OpenNested("orders", "recipient", "issuer", token, time.Unix(2, 0)); e == nil {
		t.Fatal("expired")
	}
	w := httptest.NewRecorder()
	s.JWKS("orders")(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 || w.Body.String() != `{"keys":[]}` {
		t.Fatal("public set")
	}
}

func TestProfileDefaults(t *testing.T) {
	key, e := jose.Secret(bytes.Repeat([]byte{73}, 32), "a", "HS256")
	if e != nil {
		t.Fatal(e)
	}
	p := adapter.Profile{Keys: jose.Set{key}, Signature: "HS256"}
	s := adapter.Service{Profiles: adapter.Config{"a": p}}
	for _, v := range []any{key, p.Keys, p, s.Profiles, s, &s} {
		for _, verb := range []string{"%v", "%s", "%#v", "%+v"} {
			text := fmt.Sprintf(verb, v)
			if strings.Contains(text, "IIIIIIII") || strings.Contains(text, "73 73") || strings.Contains(text, "0x49, 0x49") {
				t.Fatal("key formatting")
			}
		}
		var b bytes.Buffer
		for _, h := range []slog.Handler{slog.NewTextHandler(&b, nil), slog.NewJSONHandler(&b, nil)} {
			slog.New(h).Info("profile", "value", v)
		}
		if strings.Contains(b.String(), "IIIIIIII") || strings.Contains(b.String(), "73 73") {
			t.Fatal("key logging")
		}
	}
	token, e := s.Sign("a", "a", []byte("{}"))
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1, 0)
	if _, e = s.Verify("a", "a", token, now); e == nil {
		t.Fatal("expected exp")
	}
	p.AllowMissingExpiration = true
	s.Profiles["a"] = p
	if _, e = s.Verify("a", "a", token, now); e != nil {
		t.Fatal(e)
	}
	flat, e := p.Limits.Sign([]byte("{}"), p.Keys, jose.Signing{Format: jose.Flattened, Type: "JWT"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Verify("a", "a", flat, now); e == nil {
		t.Fatal("expected compact")
	}
}
