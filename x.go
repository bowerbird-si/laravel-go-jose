package jose

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"strings"

	jc "github.com/go-jose/go-jose/v4/cipher"
)

func (k Key) isX() bool { _, ok := extendedPublic(k.jwk().Key).(*ecdh.PublicKey); return ok }

func keyBytes(a string) int {
	switch a {
	case "A128GCM", "ECDH-ES+A128KW":
		return 16
	case "A192GCM", "ECDH-ES+A192KW":
		return 24
	case "A256GCM", "ECDH-ES+A256KW", "A128CBC-HS256":
		return 32
	case "A192CBC-HS384":
		return 48
	case "A256CBC-HS512":
		return 64
	}
	return 0
}

// RFC 7518 section 4.6.2 uses enc for direct agreement and alg for key wrapping.
func agreement(priv *ecdh.PrivateKey, pub *ecdh.PublicKey, h object) ([]byte, error) {
	z, e := priv.ECDH(pub)
	if e != nil {
		return nil, ErrKey
	}
	defer clear(z)
	a, _ := h["alg"].(string)
	if a == "ECDH-ES" {
		a, _ = h["enc"].(string)
	}
	n := keyBytes(a)
	if n == 0 {
		return nil, ErrKey
	}
	field := func(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }
	var info [2][]byte
	for i, name := range []string{"apu", "apv"} {
		if v, ok := h[name]; ok {
			if decodedSize(v) < 0 {
				return nil, ErrToken
			}
			info[i], _ = raw.DecodeString(v.(string))
		}
	}
	reader := jc.NewConcatKDF(crypto.SHA256, z, field([]byte(a)), field(info[0]), field(info[1]), binary.BigEndian.AppendUint32(nil, uint32(n*8)), nil)
	key := make([]byte, n)
	_, e = io.ReadFull(reader, key)
	return key, e
}

func ephemeral(k Key, content string) (object, []byte, error) {
	priv, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	h := object{"alg": k.jwk().Algorithm, "enc": content, "epk": extendedFields(priv.PublicKey())}
	if id := k.jwk().KeyID; id != "" {
		h["kid"] = id
	}
	key, e := agreement(priv, extendedPublic(k.jwk().Key).(*ecdh.PublicKey), h)
	return h, key, e
}

func contentCipher(name string, key []byte) (cipher.AEAD, error) {
	if !validContent(name) || len(key) != keyBytes(name) {
		return nil, ErrKey
	}
	if strings.HasSuffix(name, "GCM") {
		b, e := aes.NewCipher(key)
		if e != nil {
			return nil, e
		}
		return cipher.NewGCM(b)
	}
	return jc.NewCBCHMAC(key, aes.NewCipher)
}

func (l Limits) encryptX(payload []byte, k Key, o Encryption) (string, error) {
	h, key, e := ephemeral(k, o.Content)
	if e != nil {
		return "", e
	}
	defer clear(key)
	cek := key
	var wrapped []byte
	if h["alg"] != "ECDH-ES" {
		b, e := aes.NewCipher(key)
		if e != nil {
			return "", e
		}
		cek = make([]byte, keyBytes(o.Content))
		defer clear(cek)
		rand.Read(cek)
		wrapped, e = jc.KeyWrap(b, cek)
		if e != nil {
			return "", e
		}
	}
	c, e := contentCipher(o.Content, cek)
	if e != nil {
		return "", e
	}
	iv := make([]byte, c.NonceSize())
	rand.Read(iv)
	enc := raw.EncodeToString
	p := enc([]byte(encode(h)))
	auth := p
	d := object{"protected": p, "iv": enc(iv)}
	if o.AAD != nil {
		d["aad"] = enc(o.AAD)
		auth += "." + enc(o.AAD)
	}
	sealed := c.Seal(nil, iv, payload, []byte(auth))
	cut := len(sealed) - c.Overhead()
	if strings.Contains(o.Content, "CBC") {
		cut = len(sealed) - len(cek)/2
	}
	body, tag := enc(sealed[:cut]), enc(sealed[cut:])
	if o.Format == Compact {
		return output(strings.Join([]string{p, enc(wrapped), enc(iv), body, tag}, "."), l)
	}
	d["ciphertext"] = body
	d["tag"] = tag
	if o.Format == General {
		d["recipients"] = []object{{"encrypted_key": enc(wrapped)}}
	} else {
		d["encrypted_key"] = enc(wrapped)
	}
	return output(encode(d), l)
}

func (l Limits) decryptX(parts []string, h object, k Key, aad []byte, present bool) ([]byte, error) {
	priv, ok := k.jwk().Key.(*ecdh.PrivateKey)
	epk, _ := h["epk"].(object)
	if !ok || epk["kty"] != "OKP" || epk["crv"] != "X25519" || has(epk, "d") || decodedSize(epk["x"]) != 32 || present != (aad != nil) {
		return nil, ErrToken
	}
	decode := func(s string) []byte { v, _ := raw.DecodeString(s); return v }
	pub, e := ecdh.X25519().NewPublicKey(decode(epk["x"].(string)))
	if e != nil {
		return nil, ErrToken
	}
	auth := parts[0]
	if present {
		if subtle.ConstantTimeCompare(decode(parts[5]), aad) != 1 {
			return nil, ErrToken
		}
		auth += "." + parts[5]
	}
	key, e := agreement(priv, pub, h)
	if e != nil {
		return nil, ErrToken
	}
	defer clear(key)
	name := h["enc"].(string)
	if !validContent(name) || strings.Contains(name, "CBC") && (decodedSize(parts[3]) == 0 || decodedSize(parts[3])%aes.BlockSize != 0) {
		return nil, ErrToken
	}
	valid := true
	if h["alg"] != "ECDH-ES" {
		fallback := make([]byte, keyBytes(name))
		rand.Read(fallback)
		defer clear(fallback)
		b, e := aes.NewCipher(key)
		if e != nil {
			return nil, ErrToken
		}
		valid = decodedSize(parts[1]) == len(fallback)+8
		if valid {
			key, e = jc.KeyUnwrap(b, decode(parts[1]))
			valid = e == nil && len(key) == len(fallback)
		}
		if !valid {
			key = fallback
		}
		defer clear(key)
	}
	c, e := contentCipher(name, key)
	iv := decode(parts[2])
	if e != nil || len(iv) != c.NonceSize() {
		return nil, ErrToken
	}
	p, e := c.Open(nil, iv, append(decode(parts[3]), decode(parts[4])...), []byte(auth))
	if e != nil || !valid {
		return nil, ErrToken
	}
	if len(p) > l.Plaintext {
		return nil, ErrSize
	}
	return p, nil
}
