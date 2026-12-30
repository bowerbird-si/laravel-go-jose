package jose

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"time"
)

// Claims configures mandatory fields, clock skew and application checks.
type Claims struct {
	// Nil leaves a field unchecked. A pointer to an empty string requires an empty value.
	Issuer, Audience, Subject *string
	Required                  []string
	Leeway                    time.Duration
	Check                     func(map[string]any) error
}

// ErrClaims reports a missing, invalid or expired claim.
var ErrClaims = errors.New("jose: invalid JWT claims")

// Validate checks authenticated JSON claims against the supplied clock.
func (c Claims) Validate(data []byte, now time.Time) (map[string]any, error) {
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if !uniqueJSON(data) || d.Decode(&m) != nil || m == nil || c.Leeway < 0 {
		return nil, ErrClaims
	}
	for _, name := range c.Required {
		if m[name] == nil {
			return nil, ErrClaims
		}
	}
	for name, want := range map[string]*string{"iss": c.Issuer, "sub": c.Subject} {
		if v, ok := m[name]; ok {
			if _, ok := v.(string); !ok {
				return nil, ErrClaims
			}
		}
		if want != nil && m[name] != *want {
			return nil, ErrClaims
		}
	}
	if aud, ok := m["aud"]; ok || c.Audience != nil {
		found := false
		switch a := aud.(type) {
		case string:
			found = c.Audience != nil && a == *c.Audience
		case []any:
			for _, v := range a {
				s, ok := v.(string)
				if !ok {
					return nil, ErrClaims
				}
				found = found || c.Audience != nil && s == *c.Audience
			}
		default:
			return nil, ErrClaims
		}
		if c.Audience != nil && !found {
			return nil, ErrClaims
		}
	}
	for _, name := range []string{"exp", "nbf", "iat"} {
		if value, ok := m[name]; ok {
			num, ok := value.(json.Number)
			n, err := num.Float64()
			if !ok || err != nil || math.Abs(n) > 9007199254740991 {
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
