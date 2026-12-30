package laraveljose_test

import (
	jose "github.com/bowerbird-si/laravel-go-jose"
	adapter "github.com/bowerbird-si/laravel-go-jose/laraveljose"
	"net/http/httptest"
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
