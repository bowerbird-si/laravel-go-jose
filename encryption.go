package jose

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	j "github.com/go-jose/go-jose/v4"
	"strings"
)

// Encryption selects a content algorithm, format and optional authenticated data.
type Encryption struct {
	Content    string
	Format     Format
	AAD        []byte
	Iterations int
}

func (k Key) permitsEncryption(write bool) bool {
	op := "wrapKey"
	if !write {
		op = "unwrapKey"
	}
	switch {
	case k.jwk().Algorithm == "dir" || strings.HasPrefix(k.jwk().Algorithm, "RSA"):
		if strings.HasPrefix(k.jwk().Algorithm, "RSA") && k.allows(op) {
			return true
		}
		op = "encrypt"
		if !write {
			op = "decrypt"
		}
	case strings.HasPrefix(k.jwk().Algorithm, "ECDH"):
		return k.allows("deriveKey")
	}
	return k.allows(op)
}

// Encrypt authenticates the payload for one or more recipients.
func (l Limits) Encrypt(payload []byte, keys Set, o Encryption) (string, error) {
	l = l.defaults()
	if len(payload) > l.Plaintext || len(o.AAD) > l.Bytes {
		return "", ErrSize
	}
	if len(keys) == 0 || len(keys) > l.Recipients || o.Format > General || o.Format != General && len(keys) != 1 {
		return "", ErrCount
	}
	if o.AAD != nil && (o.Format == Compact || len(o.AAD) == 0) {
		return "", ErrToken
	}
	var rs []j.Recipient
	for _, k := range keys {
		if k.jwk().Use != "enc" || !k.permitsEncryption(true) || k.content != "" && k.content != o.Content {
			return "", ErrKey
		}
		r := j.Recipient{Algorithm: j.KeyAlgorithm(k.jwk().Algorithm), Key: k.verification(), KeyID: k.jwk().KeyID}
		if strings.HasPrefix(k.jwk().Algorithm, "PBES2") {
			r.PBES2Count = o.Iterations
			if r.PBES2Count == 0 {
				r.PBES2Count = 8192
			}
			if r.PBES2Count < 1000 || r.PBES2Count > l.Iterations {
				return "", ErrIterations
			}
		}
		rs = append(rs, r)
	}
	headers := map[int]object{}
	for i, k := range keys {
		if k.isX() {
			if !validContent(o.Content) {
				return "", ErrToken
			}
			if len(keys) == 1 {
				return l.encryptX(payload, k, o)
			}
			if k.jwk().Algorithm == "ECDH-ES" {
				return "", ErrKey
			}
			h, kek, e := ephemeral(k, o.Content)
			if e != nil {
				return "", e
			}
			defer clear(kek)
			delete(h, "enc")
			headers[i] = h
			rs[i] = j.Recipient{Algorithm: j.KeyAlgorithm(strings.TrimPrefix(k.jwk().Algorithm, "ECDH-ES+")), Key: kek}
		}
	}
	var enc j.Encrypter
	var e error
	if len(rs) == 1 {
		enc, e = j.NewEncrypter(j.ContentEncryption(o.Content), rs[0], nil)
	} else {
		enc, e = j.NewMultiEncrypter(j.ContentEncryption(o.Content), rs, nil)
	}
	if e != nil {
		return "", e
	}
	msg, e := enc.EncryptWithAuthData(payload, o.AAD)
	if e != nil {
		return "", e
	}
	if o.Format == Compact {
		s, e := msg.CompactSerialize()
		if e != nil {
			return "", e
		}
		return output(s, l)
	}
	var doc object
	if json.Unmarshal([]byte(msg.FullSerialize()), &doc) != nil {
		return "", ErrToken
	}
	if o.Format == General {
		if len(rs) == 1 {
			r := object{}
			for _, name := range []string{"header", "encrypted_key"} {
				if v, ok := doc[name]; ok {
					r[name] = v
					delete(doc, name)
				}
			}
			doc["recipients"] = []object{r}
		} else {
			delete(doc, "encrypted_key")
			for i, h := range headers {
				doc["recipients"].([]any)[i].(object)["header"] = h
			}
		}
	}
	return output(encode(doc), l)
}

// Decrypt authenticates one recipient using a caller-selected content algorithm.
func (l Limits) Decrypt(token string, k Key, index int, content string) ([]byte, error) {
	return l.DecryptWithAAD(token, k, index, content, nil)
}

// DecryptWithAAD requires the authenticated external data to match the supplied bytes.
func (l Limits) DecryptWithAAD(token string, k Key, index int, content string, aad []byte) ([]byte, error) {
	l = l.defaults()
	if len(token) > l.Bytes {
		return nil, ErrSize
	}
	if k.jwk().Use != "enc" || !k.permitsEncryption(false) || k.content != "" && k.content != content {
		return nil, ErrKey
	}
	var h string
	var parts []string
	var extra object
	var present bool
	parse := j.ParseEncryptedCompact
	if strings.HasPrefix(strings.TrimSpace(token), "{") {
		parse = j.ParseEncryptedJSON
		var d object
		if !uniqueJSON([]byte(token)) || json.Unmarshal([]byte(token), &d) != nil || has(d, "unprotected", "payload", "signature", "signatures") {
			return nil, ErrToken
		}
		if v, ok := d["recipients"]; ok {
			r, ok := v.([]any)
			if !ok || len(r) > l.Recipients || index < 0 || index >= len(r) {
				return nil, ErrCount
			}
			one, ok := r[index].(object)
			// PHP encodes an empty recipient object as an empty array.
			if a, isArray := r[index].([]any); isArray && len(a) == 0 {
				one = object{}
				ok = true
			}
			if !ok || has(d, "header", "encrypted_key") {
				return nil, ErrToken
			}
			delete(d, "recipients")
			for _, name := range []string{"header", "encrypted_key"} {
				if val, ok := one[name]; ok {
					d[name] = val
				}
			}
		} else if index != 0 {
			return nil, ErrCount
		}
		h, _ = d["protected"].(string)
		extra, _ = d["header"].(object)
		if has(d, "header") && len(extra) == 0 {
			return nil, ErrToken
		}
		for _, name := range []string{"protected", "encrypted_key", "iv", "ciphertext", "tag", "aad"} {
			v, ok := d[name].(string)
			if !ok && (has(d, name) || name != "encrypted_key" && name != "aad") {
				return nil, ErrToken
			}
			parts = append(parts, v)
		}
		present = has(d, "aad")
		token = encode(d)
	} else {
		if index != 0 {
			return nil, ErrCount
		}
		parts = strings.SplitN(token, ".", 6)
		if len(parts) != 5 {
			return nil, ErrToken
		}
		h = parts[0]
	}
	meta, e := header(h)
	if e != nil || meta["enc"] != content || len(meta)+len(extra) > 64 {
		return nil, ErrToken
	}
	for name, v := range extra {
		if _, ok := meta[name]; ok {
			return nil, ErrToken
		}
		switch name {
		case "alg", "kid", "iv", "tag", "epk", "apu", "apv", "p2c", "p2s":
			meta[name] = v
		default:
			return nil, ErrToken
		}
	}
	if epk, ok := meta["epk"].(object); ok && has(epk, "d") {
		return nil, ErrToken
	}
	if meta["alg"] != k.jwk().Algorithm || has(meta, "crit") || has(meta, "kid") && meta["kid"] != k.jwk().KeyID {
		return nil, ErrToken
	}
	if !validParts(parts, meta, k.jwk().Algorithm, content) {
		return nil, ErrToken
	}
	if strings.HasPrefix(k.jwk().Algorithm, "PBES2") {
		if decodedSize(meta["p2s"]) < 8 {
			return nil, ErrToken
		}
		n, ok := meta["p2c"].(float64)
		if !ok || n < 1000 || n > float64(l.Iterations) {
			return nil, ErrIterations
		}
	}
	if k.isX() {
		return l.decryptX(parts, meta, k, aad, present)
	}
	msg, e := parse(token, []j.KeyAlgorithm{j.KeyAlgorithm(k.jwk().Algorithm)}, []j.ContentEncryption{j.ContentEncryption(content)})
	if e != nil {
		return nil, ErrToken
	}
	auth := msg.GetAuthData()
	if (auth == nil) != (aad == nil) || subtle.ConstantTimeCompare(auth, aad) != 1 {
		return nil, ErrToken
	}
	material := k.jwk().Key
	var oaep *rsaRecipient
	if priv, ok := material.(*rsa.PrivateKey); ok {
		oaep = &rsaRecipient{key: priv, algorithm: k.jwk().Algorithm, size: keyBytes(content)}
		material = oaep
	}
	p, e := msg.Decrypt(material)
	if e != nil || oaep != nil && !oaep.valid {
		return nil, ErrToken
	}
	if len(p) > l.Plaintext {
		return nil, ErrSize
	}
	return p, nil
}

func validContent(name string) bool {
	switch name {
	case "A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512":
		return true
	}
	return false
}

func decodedSize(value any) int {
	s, ok := value.(string)
	if !ok {
		return -1
	}
	b, e := raw.DecodeString(s)
	if e != nil || raw.EncodeToString(b) != s {
		return -1
	}
	return len(b)
}

func validParts(parts []string, h object, alg, content string) bool {
	if (alg == "dir" || alg == "ECDH-ES") && parts[1] != "" {
		return false
	}
	if strings.HasSuffix(alg, "GCMKW") && (decodedSize(h["iv"]) != 12 || decodedSize(h["tag"]) != 16) {
		return false
	}
	size := 16
	switch content {
	case "A192CBC-HS384":
		size = 24
	case "A256CBC-HS512":
		size = 32
	}
	for i, s := range parts {
		if n := decodedSize(s); n < 0 || i == 4 && n != size {
			return false
		}
	}
	return true
}

// rsaRecipient keeps content authentication on the same path for both
// OAEP outcomes (RFC 7516 section 11.5).
type rsaRecipient struct {
	key       *rsa.PrivateKey
	algorithm string
	size      int
	valid     bool
}

func (r *rsaRecipient) DecryptKey(wrapped []byte, _ j.Header) ([]byte, error) {
	fallback := make([]byte, r.size)
	rand.Read(fallback)
	h := sha256.New()
	if r.algorithm == "RSA-OAEP" {
		h = sha1.New()
	}
	key, e := rsa.DecryptOAEP(h, rand.Reader, r.key, wrapped, nil)
	r.valid = e == nil && len(key) == r.size
	if !r.valid {
		return fallback, nil
	}
	clear(fallback)
	return key, nil
}
