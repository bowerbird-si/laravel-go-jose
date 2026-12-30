package jose

import (
	"crypto/ecdh"
	"crypto/subtle"
	"encoding/json"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"strings"
)

func (k Key) isX() bool { _, ok := extendedPublic(k.jwk().Key).(*ecdh.PublicKey); return ok }
func (l Limits) encryptX(payload []byte, keys Set, o Encryption) (string, error) {
	enc, ok := jwa.LookupContentEncryptionAlgorithm(o.Content)
	if !ok || !validContent(o.Content) {
		return "", ErrToken
	}
	opts := []jwe.EncryptOption{jwe.WithContentEncryption(enc)}
	if o.Format != Compact {
		opts = append(opts, jwe.WithJSON(), jwe.WithLegacyHeaderMerging(false))
	}
	if o.AAD != nil {
		opts = append(opts, jwe.WithAuthenticateData(o.AAD))
	}
	for _, k := range keys {
		a := k.jwk().Algorithm
		alg, ok := jwa.LookupKeyEncryptionAlgorithm(a)
		if !ok || len(keys) > 1 && (a == "dir" || a == "ECDH-ES") {
			return "", ErrKey
		}
		if strings.HasPrefix(a, "PBES2") {
			count := o.Iterations
			if count == 0 {
				count = 8192
			}
			opts = append(opts, jwe.WithPBES2Count(count))
		}
		h := jwe.NewHeaders()
		if id := k.jwk().KeyID; id != "" {
			if e := h.Set("kid", id); e != nil {
				return "", ErrToken
			}
		}
		opts = append(opts, jwe.WithKey(alg, k.verification(), jwe.WithPerRecipientHeaders(h)))
	}
	b, e := jwe.Encrypt(payload, opts...)
	if e != nil {
		return "", ErrToken
	}
	if o.Format == Compact {
		return output(string(b), l)
	}
	var d object
	if json.Unmarshal(b, &d) != nil {
		return "", ErrToken
	}
	if r, ok := d["recipients"].([]any); ok && o.Format == Flattened && len(r) == 1 {
		one, ok := r[0].(object)
		if !ok {
			return "", ErrToken
		}
		delete(d, "recipients")
		for name, v := range one {
			d[name] = v
		}
	} else if !ok && o.Format == General {
		one := object{}
		for _, name := range []string{"header", "encrypted_key"} {
			if v, ok := d[name]; ok {
				one[name] = v
				delete(d, name)
			}
		}
		d["recipients"] = []object{one}
	}
	return output(encode(d), l)
}
func (l Limits) decryptX(token string, k Key, aad []byte) ([]byte, error) {
	alg, ok := jwa.LookupKeyEncryptionAlgorithm(k.jwk().Algorithm)
	if !ok {
		return nil, ErrKey
	}
	var d object
	if strings.HasPrefix(strings.TrimSpace(token), "{") {
		if json.Unmarshal([]byte(token), &d) != nil {
			return nil, ErrToken
		}
	}
	if has(d, "aad") != (aad != nil) || aad != nil && subtle.ConstantTimeCompare([]byte(d["aad"].(string)), []byte(raw.EncodeToString(aad))) != 1 {
		return nil, ErrToken
	}
	b, e := jwe.Decrypt([]byte(token), jwe.WithKey(alg, k.jwk().Key))
	if e != nil {
		return nil, ErrToken
	}
	if len(b) > l.Plaintext {
		return nil, ErrSize
	}
	return b, nil
}
