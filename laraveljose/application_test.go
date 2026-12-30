package laraveljose_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/bowerbird-si/laravel-go-jose"
	"github.com/bowerbird-si/laravel-go-jose/laraveljose"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestApplicationVerifiesTokens(t *testing.T) {
	key, err := jose.Generate("2026-12", "ES256", 256)
	if err != nil {
		t.Fatal(err)
	}
	issuer, audience := "https://orders.example", "billing"
	app, err := laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Packages: []laravel.Package{laraveljose.Config{
			"orders": {
				Keys:      jose.Set{key},
				Signature: "ES256",
				Claims:    jose.Claims{Issuer: &issuer, Audience: &audience},
			},
		}},
		Routes: laravel.Routes{
			Bare: func(router *routing.Router, _ *config.Config) {
				router.Get("/orders", func(r *web.Request) *web.Response {
					claims, err := laraveljose.From(r.Context()).Verify("orders", "2026-12", r.BearerToken(), time.Unix(100, 0))
					if err != nil {
						return web.Abort(http.StatusUnauthorized)
					}
					return web.Text(claims["order"].(string))
				})
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	limits := jose.Limits{}
	sign := func(claims string) string {
		token, err := limits.Sign([]byte(claims), jose.Set{key}, jose.Signing{Type: "JWT"})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	for name, test := range map[string]struct {
		token  string
		status int
		body   string
	}{
		"valid":          {sign(`{"iss":"https://orders.example","aud":"billing","exp":200,"order":"A-1"}`), 200, "A-1"},
		"expired":        {sign(`{"iss":"https://orders.example","aud":"billing","exp":100,"order":"A-1"}`), 401, ""},
		"other audience": {sign(`{"iss":"https://orders.example","aud":"shop","exp":200,"order":"A-1"}`), 401, ""},
		"no expiration":  {sign(`{"iss":"https://orders.example","aud":"billing","order":"A-1"}`), 401, ""},
		"missing":        {"", 401, ""},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/orders", nil)
			request.Header.Set("Authorization", "Bearer "+test.token)
			response := httptest.NewRecorder()
			app.ServeHTTP(response, request)
			if response.Code != test.status || test.status == http.StatusOK && response.Body.String() != test.body {
				t.Fatalf("got %d %q", response.Code, response.Body.String())
			}
		})
	}
}
