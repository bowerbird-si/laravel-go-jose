package jose

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"filippo.io/edwards25519"
	"fmt"
	j "github.com/go-jose/go-jose/v4"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
)

var raw = base64.RawURLEncoding.Strict()

// ErrKey reports an absent, ambiguous or unsuitable key.
var ErrKey = errors.New("jose: provide one key pinned to the requested algorithm and use")

// Key binds a JWK to one application-approved algorithm, for example HS256.
type Key struct {
	// fmt prints unexported fields of a caller's struct without calling Format, so the
	// key material stays behind a function.
	material func() *j.JSONWebKey
	ops      []string
	content  string
}

func newKey(k j.JSONWebKey) Key {
	return Key{material: func() *j.JSONWebKey { return &k }}
}

func (k Key) jwk() *j.JSONWebKey {
	if k.material == nil {
		return &j.JSONWebKey{}
	}
	return k.material()
}

// Format prints only the public key identifier and algorithm.
func (k Key) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprintf(state, "Key(%q, %q)", k.jwk().KeyID, k.jwk().Algorithm)
}

// LogValue returns only public metadata for structured logging.
func (k Key) LogValue() slog.Value {
	return slog.GroupValue(slog.String("kid", k.jwk().KeyID), slog.String("alg", k.jwk().Algorithm))
}

// Bind accepts trusted material. go-jose does not retain key_ops. Use Import for JSON.
// Existing restrictions must agree with the requested policy.
func Bind(k j.JSONWebKey, alg string) (Key, error) {
	v := reflect.ValueOf(k.Key)
	if !v.IsValid() || v.Kind() == reflect.Pointer && (v.IsNil() || v.Elem().IsZero()) {
		return Key{}, ErrKey
	}
	content := ""
	if alg == "dir" && k.Algorithm != "" && k.Algorithm != "dir" {
		if !validContent(k.Algorithm) {
			return Key{}, ErrKey
		}
		content = k.Algorithm
		k.Algorithm = "dir"
	}
	if k.Algorithm != "" && k.Algorithm != alg {
		return Key{}, ErrKey
	}
	use := "sig"
	switch alg {
	case "ES256K", "Ed448":
		return bindExtended(k, alg)
	case "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
	case "dir", "RSA-OAEP", "RSA-OAEP-256", "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW", "PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW":
		use = "enc"
	default:
		return Key{}, ErrKey
	}
	if extendedPublic(k.Key) != nil {
		return bindExtended(k, alg)
	}
	if k.Use != "" && k.Use != use {
		return Key{}, ErrKey
	}
	if b, ok := k.Key.([]byte); ok {
		minSize := map[string]int{"HS256": 32, "HS384": 48, "HS512": 64}[alg]
		if len(b) < max(minSize, 16) || !(minSize > 0 || alg == "dir" || strings.HasPrefix(alg, "A") || strings.HasPrefix(alg, "PBES2")) {
			return Key{}, ErrKey
		}
		if strings.HasPrefix(alg, "A") && alg[1:4] != fmt.Sprintf("%d", len(b)*8) {
			return Key{}, ErrKey
		}
		if alg == "dir" && len(b) != 16 && len(b) != 24 && len(b) != 32 && len(b) != 48 && len(b) != 64 {
			return Key{}, ErrKey
		}
		k.Key = append([]byte(nil), b...)
	} else {
		if !k.Valid() {
			return Key{}, ErrKey
		}
		switch key := k.Key.(type) {
		case *rsa.PrivateKey:
			if key.N.BitLen() > 4096 {
				return Key{}, ErrKey
			}
			for _, prime := range key.Primes {
				if prime == nil || prime.Sign() <= 0 {
					return Key{}, ErrKey
				}
			}
			if key.Validate() != nil {
				return Key{}, ErrKey
			}
		case ed25519.PrivateKey:
			if !key.Equal(ed25519.NewKeyFromSeed(key.Seed())) {
				return Key{}, ErrKey
			}
			k.Key = ed25519.PrivateKey(bytes.Clone(key))
		case ed25519.PublicKey:
			k.Key = ed25519.PublicKey(bytes.Clone(key))
		case *ecdsa.PrivateKey:
			private, e := key.ECDH()
			if e != nil {
				return Key{}, ErrKey
			}
			public, e := key.PublicKey.ECDH()
			if e != nil || !private.PublicKey().Equal(public) {
				return Key{}, ErrKey
			}
		}
		switch p := k.Public().Key.(type) {
		case *rsa.PublicKey:
			if p.N.Sign() <= 0 || p.N.Bit(0) == 0 || p.E > 2147483647 || p.E < 3 || p.E%2 == 0 || p.N.BitLen() < 2048 || p.N.BitLen() > 4096 || !strings.HasPrefix(alg, "RS") && !strings.HasPrefix(alg, "PS") {
				return Key{}, ErrKey
			}
		case *ecdsa.PublicKey:
			if _, err := p.ECDH(); err != nil {
				return Key{}, ErrKey
			}
			if !strings.HasPrefix(alg, "ECDH-") && map[int]string{256: "ES256", 384: "ES384", 521: "ES512"}[p.Curve.Params().BitSize] != alg {
				return Key{}, ErrKey
			}
		case ed25519.PublicKey:
			point, e := new(edwards25519.Point).SetBytes(p)
			if e != nil || !bytes.Equal(point.Bytes(), p) || new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
				return Key{}, ErrKey
			}
			if alg != "EdDSA" && alg != "Ed25519" {
				return Key{}, ErrKey
			}
		case *mldsa.PublicKey:
			if params, ok := mlParams(alg); !ok || p.Parameters() != params {
				return Key{}, ErrKey
			}
		default:
			return Key{}, ErrKey
		}
	}
	k.Algorithm = alg
	k.Use = use
	key := newKey(k)
	key.content = content
	return key, nil
}

// Secret copies a shared secret into an oct JWK.
func Secret(b []byte, kid, alg string) (Key, error) {
	return Bind(j.JSONWebKey{Key: b, KeyID: kid}, alg)
}

// Import reads a JSON Web Key and preserves its key_ops restrictions.
func Import(data []byte, alg string) (Key, error) {
	var k j.JSONWebKey
	var meta struct {
		Ops json.RawMessage `json:"key_ops"`
	}
	if len(data) > 1<<20 || !uniqueJSON(data) {
		return Key{}, ErrKey
	}
	var curve struct{ Crv string }
	if json.Unmarshal(data, &curve) != nil {
		return Key{}, ErrKey
	}
	if alg == "ES256K" || alg == "Ed448" || curve.Crv == "X25519" && strings.HasPrefix(alg, "ECDH-ES") {
		return importExtended(data, alg)
	}
	if json.Unmarshal(data, &k) != nil || json.Unmarshal(data, &meta) != nil {
		return Key{}, ErrKey
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return Key{}, ErrKey
	}
	for _, name := range []string{"alg", "use", "kid"} {
		if v, ok := fields[name]; ok {
			var s *string
			if json.Unmarshal(v, &s) != nil || s == nil || name != "kid" && *s == "" {
				return Key{}, ErrKey
			}
		}
	}
	key, err := Bind(k, alg)
	if meta.Ops != nil && (json.Unmarshal(meta.Ops, &key.ops) != nil || len(key.ops) == 0) {
		return Key{}, ErrKey
	}
	return key, err
}

// Generate creates an RSA, EC, Ed25519 or shared key. Size counts bits.
func Generate(kid, alg string, bits int) (Key, error) {
	if alg == "ES256K" || alg == "Ed448" || strings.HasPrefix(alg, "ECDH-ES") && bits == 255 {
		return generateExtended(kid, alg)
	}
	var material any
	var err error
	switch {
	case strings.HasPrefix(alg, "RS"), strings.HasPrefix(alg, "PS"):
		if bits != 2048 && bits != 3072 && bits != 4096 {
			return Key{}, ErrKey
		}
		material, err = rsa.GenerateKey(rand.Reader, bits)
	case strings.HasPrefix(alg, "ES"), strings.HasPrefix(alg, "ECDH-"):
		curve := map[int]elliptic.Curve{256: elliptic.P256(), 384: elliptic.P384(), 521: elliptic.P521()}[bits]
		if curve == nil {
			return Key{}, ErrKey
		}
		material, err = ecdsa.GenerateKey(curve, rand.Reader)
	case strings.HasPrefix(alg, "ML-DSA-"):
		params, ok := mlParams(alg)
		if !ok {
			return Key{}, ErrKey
		}
		material, err = mldsa.GenerateKey(params)
	case alg == "EdDSA" || alg == "Ed25519":
		_, material, err = ed25519.GenerateKey(rand.Reader)
	default:
		if bits < 128 || bits > 4096 || bits%8 != 0 {
			return Key{}, ErrKey
		}
		b := make([]byte, bits/8)
		_, err = rand.Read(b)
		material = b
	}
	if err != nil {
		return Key{}, err
	}
	return Bind(j.JSONWebKey{Key: material, KeyID: kid}, alg)
}

// ParseKey accepts PEM or DER for PKCS#1, SEC1, PKCS#8, SPKI or a certificate.
// Certificate trust and hostname checks belong to the caller.
func ParseKey(data []byte, kid, alg string) (Key, error) {
	if len(data) > 64<<10 {
		return Key{}, ErrKey
	}
	if bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		b, rest := pem.Decode(data)
		if b == nil || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
			return Key{}, ErrKey
		}
		data = b.Bytes
	}
	var sequence asn1.RawValue
	if !exactDER(data, &sequence) || sequence.Tag != asn1.TagSequence {
		return Key{}, ErrKey
	}
	if alg == "ES256K" || alg == "Ed448" {
		return parseExtended(data, kid, alg)
	}
	k := j.JSONWebKey{KeyID: kid}
	if c, e := x509.ParseCertificate(data); e == nil {
		k.Key = c.PublicKey
		k.Certificates = []*x509.Certificate{c}
	} else if v, e := x509.ParsePKIXPublicKey(data); e == nil {
		k.Key = v
	} else if v, e := x509.ParsePKCS8PrivateKey(data); e == nil {
		k.Key = v
	} else if v, e := x509.ParsePKCS1PrivateKey(data); e == nil {
		k.Key = v
	} else if v, e := x509.ParsePKCS1PublicKey(data); e == nil {
		k.Key = v
	} else if v, e := x509.ParseECPrivateKey(data); e == nil {
		k.Key = v
	} else {
		return Key{}, ErrKey
	}
	return Bind(k, alg)
}

// Thumbprint returns the RFC 7638 SHA-256 digest in base64url.
func (k Key) Thumbprint() (string, error) {
	if b, ok := k.jwk().Key.([]byte); ok {
		h := sha256.Sum256([]byte(`{"k":"` + raw.EncodeToString(b) + `","kty":"oct"}`))
		return raw.EncodeToString(h[:]), nil
	}
	if k.jwk().Key == nil {
		return "", ErrKey
	}
	if m := extendedFields(k.jwk().Key); m != nil {
		h := sha256.Sum256([]byte(encode(m)))
		return raw.EncodeToString(h[:]), nil
	}
	h, e := k.jwk().Thumbprint(crypto.SHA256)
	return raw.EncodeToString(h), e
}

// ThumbprintURI returns the RFC 9278 identifier.
func (k Key) ThumbprintURI() (string, error) {
	s, e := k.Thumbprint()
	if e != nil {
		return "", e
	}
	return "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + s, nil
}

// Public removes private material. Shared secrets have no public form.
func (k Key) Public() (Key, error) {
	if k.jwk().Key == nil {
		return Key{}, ErrKey
	}
	if p := extendedPublic(k.jwk().Key); p != nil {
		v := *k.jwk()
		v.Key = p
		out := newKey(v)
		out.ops = k.ops
		return out, nil
	}
	v := k.jwk().Public()
	if !v.IsPublic() {
		return Key{}, ErrKey
	}
	key := newKey(v)
	key.ops = k.ops
	return key, nil
}

// Set is a JWKSet in rotation order, newest key first.
type Set []Key

// Rotate adds a new key and retains at most keep keys with distinct IDs.
func (s Set) Rotate(k Key, keep int) (Set, error) {
	if keep < 1 || k.jwk().KeyID == "" {
		return nil, ErrKey
	}
	out := Set{k}
	for _, old := range s {
		if old.jwk().KeyID == k.jwk().KeyID {
			return nil, ErrKey
		}
		if len(out) < keep {
			out = append(out, old)
		}
	}
	return out, nil
}

// Select refuses ambiguous matches. An empty kid matches any identifier.
func (s Set) Select(kid, use, alg string) (Key, error) {
	var found Key
	for _, k := range s {
		if (kid == "" || k.jwk().KeyID == kid) && k.jwk().Algorithm == alg && k.jwk().Use == use {
			if found.jwk().Key != nil {
				return Key{}, ErrKey
			}
			found = k
		}
	}
	if found.jwk().Key == nil {
		return Key{}, ErrKey
	}
	return found, nil
}

// PublicJSON serializes only asymmetric public keys.
func (s Set) PublicJSON() ([]byte, error) {
	keys := []any{}
	for _, k := range s {
		if p, e := k.Public(); e == nil {
			if m := extendedFields(p.jwk().Key); m != nil {
				m["alg"] = p.jwk().Algorithm
				m["use"] = p.jwk().Use
				if p.jwk().KeyID != "" {
					m["kid"] = p.jwk().KeyID
				}
				keys = append(keys, m)
			} else {
				keys = append(keys, *p.jwk())
			}
		}
	}
	return json.Marshal(object{"keys": keys})
}

// Fetch loads a public JKU set or X5U certificate from a configured HTTPS endpoint.
// Use a dedicated client with a timeout. Redirects are disabled.
func Fetch(ctx context.Context, client *http.Client, endpoint, alg string, certificate bool) (Set, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || client == nil {
		return nil, ErrKey
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if e != nil {
		return nil, e
	}
	resp, e := c.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("jose: key endpoint returned %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if e != nil {
		return nil, e
	}
	if len(b) > 1<<20 {
		return nil, ErrKey
	}
	if certificate {
		if block, _ := pem.Decode(b); block != nil {
			b = block.Bytes
		}
		cert, e := x509.ParseCertificate(b)
		if e != nil {
			return nil, ErrKey
		}
		k, e := Bind(j.JSONWebKey{Key: cert.PublicKey}, alg)
		if e != nil {
			return nil, e
		}
		return Set{k}, nil
	}
	var doc struct{ Keys []json.RawMessage }
	if !uniqueJSON(b) || json.Unmarshal(b, &doc) != nil || len(doc.Keys) == 0 || len(doc.Keys) > 128 {
		return nil, ErrKey
	}
	var set Set
	for _, v := range doc.Keys {
		var fields object
		if json.Unmarshal(v, &fields) != nil {
			continue
		}
		if has(fields, "k", "d", "p", "q", "dp", "dq", "qi", "oth", "priv") {
			return nil, ErrKey
		}
		k, e := Import(v, alg)
		if e != nil {
			continue
		}
		if extendedPublic(k.jwk().Key) == nil && !k.jwk().IsPublic() {
			return nil, ErrKey
		}
		set = append(set, k)
	}
	if len(set) == 0 {
		return nil, ErrKey
	}
	return set, nil
}

// Analyze returns positions with absent or repeated IDs, like KeyIdentifierAnalyzer.
func (s Set) Analyze() []int {
	seen := make(map[string]bool, len(s))
	var positions []int
	for i, k := range s {
		if k.jwk().KeyID == "" || seen[k.jwk().KeyID] {
			positions = append(positions, i)
		}
		seen[k.jwk().KeyID] = true
	}
	return positions
}

func mlParams(alg string) (mldsa.Parameters, bool) {
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), true
	case "ML-DSA-65":
		return mldsa.MLDSA65(), true
	case "ML-DSA-87":
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}
