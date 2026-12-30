package jose

import (
	"encoding/json"
	"errors"
	"math"
	"time"
)

// Claims configures mandatory fields, clock skew and application checks.
type Claims struct {
	Issuer, Audience, Subject string
	Required                  []string
	Leeway                    time.Duration
	Check                     func(map[string]any) error
}

// ErrClaims reports a missing, invalid or expired claim.
var ErrClaims = errors.New("jose: invalid JWT claims")

// Validate checks authenticated JSON claims against the supplied clock.
func (c Claims) Validate(data []byte, now time.Time) (map[string]any, error) {
	var m map[string]any
	if !uniqueJSON(data) || json.Unmarshal(data, &m) != nil || m == nil || c.Leeway < 0 {
		return nil, ErrClaims
	}
	for _, name := range c.Required {
		if m[name] == nil {
			return nil, ErrClaims
		}
	}
	for name, want := range map[string]string{"iss": c.Issuer, "sub": c.Subject} {
		if v, ok := m[name]; ok {
			if _, ok := v.(string); !ok {
				return nil, ErrClaims
			}
		}
		if want != "" && m[name] != want {
			return nil, ErrClaims
		}
	}
	if aud, ok := m["aud"]; ok || c.Audience != "" {
		found := false
		switch a := aud.(type) {
		case string:
			found = a == c.Audience
		case []any:
			for _, v := range a {
				s, ok := v.(string)
				if !ok {
					return nil, ErrClaims
				}
				found = found || s == c.Audience
			}
		default:
			return nil, ErrClaims
		}
		if c.Audience != "" && !found {
			return nil, ErrClaims
		}
	}
	for _, name := range []string{"exp", "nbf", "iat"} {
		if value, ok := m[name]; ok {
			n, ok := value.(float64)
			if !ok || math.Abs(n) > 9007199254740991 {
				return nil, ErrClaims
			}
			t := float64(now.Unix()) + float64(now.Nanosecond())/1e9
			if name == "exp" && t-c.Leeway.Seconds() >= n || name != "exp" && t+c.Leeway.Seconds() < n {
				return nil, ErrClaims
			}
		}
	}
	if c.Check != nil {
		if e := c.Check(m); e != nil {
			return nil, e
		}
	}
	return m, nil
}
