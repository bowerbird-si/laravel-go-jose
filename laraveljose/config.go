// Package laraveljose registers named JOSE profiles with Laravel for Go.
package laraveljose

import (
	"context"
	"net/http"
	"strings"
	"time"

	jose "github.com/bowerbird-si/laravel-go-jose"
	laravel "go.laravel.com"
)

// Profile binds application policy to a named key set.
type Profile struct {
	// AllowMissingExpiration keeps exp optional while still checking it when present.
	AllowMissingExpiration         bool
	Keys                           jose.Set
	Signature, Management, Content string
	Claims                         jose.Claims
	Limits                         jose.Limits
}

// Config maps application names to profiles. Register it as a Laravel package.
type Config map[string]Profile

// Register installs a snapshot of named profiles.
func (c Config) Register(app *laravel.Registrar) error {
	profiles := make(Config, len(c))
	for name, p := range c {
		if name == "" || len(p.Keys) == 0 {
			return jose.ErrKey
		}
		p.Keys = append(jose.Set(nil), p.Keys...)
		for _, field := range []**string{&p.Claims.Issuer, &p.Claims.Audience, &p.Claims.Subject} {
			if *field != nil {
				value := **field
				*field = &value
			}
		}
		p.Claims.Required = append([]string(nil), p.Claims.Required...)
		profiles[name] = p
	}
	app.Commands(&keyCommand{action: "generate", operation: (*keyCommand).generate})
	app.Commands(&keyCommand{action: "generate-set", operation: (*keyCommand).generateSet})
	app.Commands(&keyCommand{action: "load", operation: (*keyCommand).load})
	app.Commands(&keyCommand{action: "public", operation: (*keyCommand).public})
	app.Commands(&keyCommand{action: "rotate", operation: (*keyCommand).rotate})
	app.Commands(&keyCommand{action: "analyze", operation: (*keyCommand).analyze})
	app.Commands(&keyCommand{action: "thumbprint", operation: (*keyCommand).thumbprint})
	app.Services(&Service{Profiles: profiles})
	return nil
}

// Service signs and verifies JWTs and encrypts application messages.
type Service struct{ Profiles Config }

// From returns the [Service] registered with the application of ctx.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// Sign issues a compact JWT with a protected type.
func (s Service) Sign(name, kid string, payload []byte) (string, error) {
	p := s.Profiles[name]
	k, e := p.Keys.Select(kid, "sig", p.Signature)
	if e != nil {
		return "", e
	}
	return p.Limits.Sign(payload, jose.Set{k}, jose.Signing{Type: "JWT"})
}

// Verify checks the signature and claim policy before returning any claims.
func (s Service) Verify(name, kid, token string, now time.Time) (map[string]any, error) {
	p := s.Profiles[name]
	k, e := p.Keys.Select(kid, "sig", p.Signature)
	if e != nil {
		return nil, e
	}
	if strings.HasPrefix(strings.TrimSpace(token), "{") {
		return nil, jose.ErrToken
	}
	b, e := p.Limits.Verify(token, k, 0, nil, "JWT")
	if e != nil {
		return nil, e
	}
	if !p.AllowMissingExpiration {
		p.Claims.Required = append([]string{"exp"}, p.Claims.Required...)
	}
	return p.Claims.Validate(b, now)
}

// Encrypt creates a compact JWE.
func (s Service) Encrypt(name, kid string, data []byte) (string, error) {
	p := s.Profiles[name]
	k, e := p.Keys.Select(kid, "enc", p.Management)
	if e != nil {
		return "", e
	}
	return p.Limits.Encrypt(data, jose.Set{k}, jose.Encryption{Content: p.Content})
}

// Decrypt authenticates a compact JWE.
func (s Service) Decrypt(name, kid, token string) ([]byte, error) {
	p := s.Profiles[name]
	k, e := p.Keys.Select(kid, "enc", p.Management)
	if e != nil {
		return nil, e
	}
	if strings.HasPrefix(strings.TrimSpace(token), "{") {
		return nil, jose.ErrToken
	}
	return p.Limits.Decrypt(token, k, 0, p.Content)
}

// OpenNested decrypts a signed JWT and verifies its claims.
func (s Service) OpenNested(name, recipient, signer, token string, now time.Time) (map[string]any, error) {
	data, e := s.Decrypt(name, recipient, token)
	if e != nil {
		return nil, e
	}
	return s.Verify(name, signer, string(data), now)
}

// JWKS returns a route handler for the public portion of a configured set.
func (s Service) JWKS(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.Profiles[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		b, e := p.Keys.PublicJSON()
		if e != nil {
			http.Error(w, "unavailable", 500)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(b)
	}
}
