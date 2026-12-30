package jose_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	jose "github.com/bowerbird-si/laravel-go-jose"
)

func TestClaimNumbersAndPresence(t *testing.T) {
	now := time.Unix(1000, 0)
	m, e := (jose.Claims{}).Validate([]byte(`{"exp":1000.5,"nbf":1e3,"iat":-0,"amount":12.5,"id":18446744073709551617}`), now)
	if e != nil || m["amount"] != json.Number("12.5") || m["id"] != json.Number("18446744073709551617") {
		t.Fatal("numeric claims")
	}
	empty := ""
	for _, c := range []jose.Claims{{Issuer: &empty}, {Subject: &empty}, {Audience: &empty}} {
		if _, e := c.Validate([]byte("{}"), now); e == nil {
			t.Fatal("missing claim")
		}
		if _, e := c.Validate([]byte(`{"iss":"","aud":"","sub":""}`), now); e != nil {
			t.Fatal(e)
		}
	}
	for _, s := range []string{`{"x":"\ud800"}`, `{"$serde_json::private::Number":"1"}`, `{"\u0024serde_json::private::RawValue":"1"}`, `{"a":[` + strings.Repeat("0,", 4094) + "0]}"} {
		if _, e := (jose.Claims{}).Validate([]byte(s), now); e == nil {
			t.Fatal("invalid claims")
		}
	}
}
func TestDirectContent(t *testing.T) {
	k, e := jose.Import([]byte(`{"alg":"A256GCM","kty":"oct","k":"`+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+`"}`), "dir")
	if e != nil {
		t.Fatal(e)
	}
	l := jose.Limits{}
	if _, e = l.Encrypt(nil, jose.Set{k}, jose.Encryption{Content: "A128CBC-HS256"}); e == nil {
		t.Fatal("content pin")
	}
	for _, format := range []jose.Format{jose.Compact, jose.Flattened, jose.General} {
		token, e := l.Encrypt([]byte("ok"), jose.Set{k}, jose.Encryption{Content: "A256GCM", Format: format})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = l.Decrypt(token, k, 0, "A256GCM"); e != nil {
			t.Fatal(e)
		}
		if format == jose.Compact {
			token = strings.Replace(token, "..", ".AQ.", 1)
		} else {
			var d map[string]any
			if json.Unmarshal([]byte(token), &d) != nil {
				t.Fatal("json")
			}
			r := d
			if format == jose.General {
				r = d["recipients"].([]any)[0].(map[string]any)
			}
			r["encrypted_key"] = "AQ"
			b, _ := json.Marshal(d)
			token = string(b)
		}
		if _, e = l.Decrypt(token, k, 0, "A256GCM"); e == nil {
			t.Fatal("direct encrypted_key must be empty")
		}
	}
}
func TestJSONBudget(t *testing.T) {
	k, e := jose.Generate("a", "dir", 256)
	if e != nil {
		t.Fatal(e)
	}
	token := `{"protected":"e30","header":{"names":[` + strings.Repeat("0,", 520000) + "0]}}"
	token += strings.Repeat(" ", (1<<20)-len(token))
	start := time.Now()
	if _, e = (jose.Limits{}).Decrypt(token, k, 0, "A256GCM"); e == nil || time.Since(start) > 10*time.Second {
		t.Fatal("JSON budget")
	}
}
