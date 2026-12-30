package jose

import (
	"crypto"

	"crypto/rsa"
	"encoding/json"
	"errors"
	j "github.com/go-jose/go-jose/v4"
	"slices"
	"strings"
	"unicode/utf8"
)

// Format selects a JOSE serialization.
type Format uint8

const (
	// Compact uses dot-separated segments.
	Compact Format = iota
	// Flattened uses one JSON signature or recipient.
	Flattened
	// General supports several signatures or recipients.
	General
)

// Limits bounds work before verification. Zero and negative fields use defaults.
type Limits struct{ Bytes, Signatures, Recipients, Iterations, Plaintext int }

func (l Limits) defaults() Limits {
	if l.Bytes <= 0 {
		l.Bytes = 1 << 20
	}
	if l.Signatures <= 0 {
		l.Signatures = 8
	}
	if l.Recipients <= 0 {
		l.Recipients = 8
	}
	if l.Iterations <= 0 {
		l.Iterations = 100000
	}
	if l.Plaintext <= 0 {
		l.Plaintext = 1 << 20
	}
	return l
}

var (
	// ErrToken reports an invalid message without exposing key material.
	ErrToken = errors.New("jose: invalid token or protected header")
	// ErrSize reports a token or plaintext size limit.
	ErrSize = errors.New("jose: token or plaintext exceeds byte limit")
	// ErrCount reports a signature or recipient limit.
	ErrCount = errors.New("jose: signature or recipient count outside limits")
	// ErrIterations reports a PBES2 work limit.
	ErrIterations = errors.New("jose: PBES2 iterations outside limits")
)

func (k Key) allows(op string) bool { return len(k.ops) == 0 || slices.Contains(k.ops, op) }
func (k Key) verification() any {
	if p, e := k.Public(); e == nil {
		return p.jwk().Key
	}
	return k.jwk().Key
}

type object = map[string]any

func encode(v any) string { b, _ := json.Marshal(v); return string(b) }
func header(s string) (object, error) {
	b, e := raw.DecodeString(s)
	var h object
	if e != nil || raw.EncodeToString(b) != s || !uniqueJSON(b) || json.Unmarshal(b, &h) != nil || h == nil || len(h) > 64 {
		return nil, ErrToken
	}
	for _, name := range []string{"zip", "jku", "jwk", "x5u", "x5c"} {
		if _, ok := h[name]; ok {
			return nil, ErrToken
		}
	}
	if kid, ok := h["kid"]; ok {
		if _, ok := kid.(string); !ok {
			return nil, ErrToken
		}
	}
	return h, nil
}
func output(s string, l Limits) (string, error) {
	if len(s) > l.Bytes {
		return "", ErrSize
	}
	if s == "" {
		return "", ErrToken
	}
	return s, nil
}

// Signing selects the JWS serializer and RFC 7797 payload representation.
type Signing struct {
	Format              Format
	Detached, Unencoded bool
	Type                string
}

// Sign creates a JWS. General serialization signs the same payload with each key.
func (l Limits) Sign(payload []byte, keys Set, o Signing) (string, error) {
	l = l.defaults()
	if len(payload) > l.Plaintext {
		return "", ErrSize
	}
	if len(keys) == 0 || len(keys) > l.Signatures || o.Format > General || o.Format != General && len(keys) != 1 {
		return "", ErrCount
	}
	part := raw.EncodeToString(payload)
	if o.Unencoded && !o.Detached {
		if !utf8.Valid(payload) || o.Format == Compact && !compactPayload(string(payload)) {
			return "", ErrToken
		}
		part = string(payload)
	}
	var sigs []object
	for _, k := range keys {
		if k.jwk().Use != "sig" || !k.allows("sign") {
			return "", ErrKey
		}
		var h, sig string
		if k.jwk().Algorithm == "EdDSA" {
			return "", ErrKey
		}
		if k.jwk().Algorithm == "Ed25519" || k.jwk().Algorithm == "Ed448" || k.jwk().Algorithm == "ES256K" {
			m := object{"alg": k.jwk().Algorithm}
			if o.Type != "" {
				m["typ"] = o.Type
			}
			if k.jwk().KeyID != "" {
				m["kid"] = k.jwk().KeyID
			}
			if o.Unencoded {
				m["b64"] = false
				m["crit"] = []string{"b64"}
			}
			h = raw.EncodeToString([]byte(encode(m)))
			signature, e := extraSign(k, signingInput(h, payload, !o.Unencoded))
			if e != nil {
				return "", e
			}
			sig = raw.EncodeToString(signature)
		} else {
			opts := new(j.SignerOptions).WithBase64(!o.Unencoded)
			if k.jwk().KeyID != "" {
				opts.WithHeader("kid", k.jwk().KeyID)
			}
			if o.Type != "" {
				opts.WithType(j.ContentType(o.Type))
			}
			signer, e := j.NewSigner(j.SigningKey{Algorithm: j.SignatureAlgorithm(k.jwk().Algorithm), Key: k.jwk().Key}, opts)
			if e != nil {
				return "", e
			}
			msg, e := signer.Sign(payload)
			if e != nil {
				return "", e
			}
			s, e := msg.DetachedCompactSerialize()
			if e != nil {
				return "", e
			}
			var ok bool
			h, sig, ok = strings.Cut(s, "..")
			if !ok {
				return "", ErrToken
			}
		}
		if o.Format == Compact {
			if o.Detached {
				part = ""
			}
			return output(h+"."+part+"."+sig, l)
		}
		sigs = append(sigs, object{"protected": h, "signature": sig})
	}
	doc := sigs[0]
	if o.Format == General {
		doc = object{"signatures": sigs}
	}
	if !o.Detached {
		doc["payload"] = part
	}
	return output(encode(doc), l)
}

// Verify authenticates the selected signature. Pass nil for an attached payload.
func (l Limits) Verify(token string, k Key, index int, detached []byte, typ string) ([]byte, error) {
	l = l.defaults()
	if len(token) > l.Bytes || len(detached) > l.Plaintext {
		return nil, ErrSize
	}
	if k.jwk().Use != "sig" || !k.allows("verify") {
		return nil, ErrKey
	}
	var h, s, p string
	if strings.HasPrefix(strings.TrimSpace(token), "{") {
		var d object
		if !uniqueJSON([]byte(token)) || json.Unmarshal([]byte(token), &d) != nil {
			return nil, ErrToken
		}
		var ok bool
		if detached == nil {
			p, ok = d["payload"].(string)
			if !ok {
				return nil, ErrToken
			}
		} else if _, exists := d["payload"]; exists {
			return nil, ErrToken
		}
		if v, exists := d["signatures"]; exists {
			a, ok := v.([]any)
			if !ok || len(a) > l.Signatures || index < 0 || index >= len(a) {
				return nil, ErrCount
			}
			if has(d, "signature", "protected", "header") {
				return nil, ErrToken
			}
			d, ok = a[index].(object)
			if !ok || has(d, "payload") {
				return nil, ErrToken
			}
		} else if index != 0 {
			return nil, ErrCount
		}
		if has(d, "header") {
			return nil, ErrToken
		}
		h, _ = d["protected"].(string)
		s, _ = d["signature"].(string)
	} else {
		parts := strings.SplitN(token, ".", 4)
		if len(parts) != 3 || index != 0 {
			return nil, ErrToken
		}
		h, p, s = parts[0], parts[1], parts[2]
		if detached != nil && p != "" {
			return nil, ErrToken
		}
	}
	meta, e := header(h)
	if e != nil || meta["alg"] != k.jwk().Algorithm || typ != "" && meta["typ"] != typ || meta["kid"] != nil && meta["kid"] != k.jwk().KeyID {
		return nil, ErrToken
	}
	b64 := true
	if v, exists := meta["b64"]; exists {
		var ok bool
		b64, ok = v.(bool)
		if !ok {
			return nil, ErrToken
		}
	}
	if v, exists := meta["crit"]; exists || has(meta, "b64") {
		if encode(v) != `["b64"]` || meta["b64"] == nil {
			return nil, ErrToken
		}
	}
	if detached == nil {
		if !b64 && !strings.HasPrefix(strings.TrimSpace(token), "{") && !compactPayload(p) {
			return nil, ErrToken
		}
		if b64 {
			detached, e = raw.DecodeString(p)
			if e != nil || raw.EncodeToString(detached) != p {
				return nil, ErrToken
			}
		} else {
			detached = []byte(p)
		}
	}
	if len(detached) > l.Plaintext {
		return nil, ErrSize
	}
	signature, err := raw.DecodeString(s)
	if err != nil || raw.EncodeToString(signature) != s {
		return nil, ErrToken
	}
	if k.jwk().Algorithm == "Ed25519" || k.jwk().Algorithm == "Ed448" || k.jwk().Algorithm == "ES256K" {
		if !extraVerify(k, signingInput(h, detached, b64), signature) {
			return nil, ErrToken
		}
		return detached, nil
	}
	if hash, ok := map[string]crypto.Hash{"PS256": crypto.SHA256, "PS384": crypto.SHA384, "PS512": crypto.SHA512}[k.jwk().Algorithm]; ok {
		pub, ok := k.verification().(*rsa.PublicKey)
		if !ok {
			return nil, ErrKey
		}
		digest := hash.New()
		_, _ = digest.Write(signingInput(h, detached, b64))
		if rsa.VerifyPSS(pub, hash, digest.Sum(nil), signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return nil, ErrToken
		}
		return detached, nil
	}
	msg, e := j.ParseDetached(h+".."+s, detached, []j.SignatureAlgorithm{j.SignatureAlgorithm(k.jwk().Algorithm)})
	if e != nil {
		return nil, ErrToken
	}
	if e = msg.DetachedVerify(detached, k.verification()); e != nil {
		return nil, ErrToken
	}
	return detached, nil
}

func signingInput(h string, p []byte, b64 bool) []byte {
	input := []byte(h + ".")
	if b64 {
		return raw.AppendEncode(input, p)
	}
	return append(input, p...)
}

func compactPayload(p string) bool {
	for _, r := range p {
		if r < 0x20 || r > 0x7e || r == '.' {
			return false
		}
	}
	return true
}
