package jose

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"filippo.io/edwards25519"
	"fmt"
	"math/big"
	"strings"
)

// Finding is one PHP MessageBag entry from AnalyzeJSON.
type Finding struct {
	Message  string `json:"message"`
	Severity string `json:"severity"`
}

// AnalyzeJSON runs the PHP key or keyset analyzers before binding, for example on a downloaded JWKS.
func AnalyzeJSON(data []byte) ([]Finding, error) {
	var m object
	if len(data) > 1<<20 || !uniqueJSON(data) || json.Unmarshal(data, &m) != nil || m == nil {
		return nil, ErrKey
	}
	out := []Finding{}
	add := func(level, msg string, args ...any) { out = append(out, Finding{fmt.Sprintf(msg, args...), level}) }
	high := func(msg string, args ...any) { add("high", msg, args...) }
	if has(m, "keys") {
		keys, ok := m["keys"].([]any)
		if !ok || len(keys) > 128 {
			return nil, ErrKey
		}
		var sym, pub, priv bool
		for _, v := range keys {
			k, ok := v.(object)
			if !ok {
				return nil, ErrKey
			}
			switch k["kty"] {
			case "oct":
				sym = true
			case "EC", "RSA", "OKP":
				if has(k, "d") {
					priv = true
				} else {
					pub = true
				}
			}
		}
		if sym && (pub || priv) {
			add("medium", "This key set mixes symmetric and asymmetric keys.")
		}
		if pub && priv {
			high("This key set mixes public and private keys.")
		}
		return out, nil
	}
	a, _ := m["alg"].(string)
	c, _ := m["crv"].(string)
	for _, n := range []string{"alg", "kid", "use"} {
		if !has(m, n) {
			add("medium", `The parameter "%s" should be added.`, n)
		}
	}
	if a == "EdDSA" {
		r := "Ed25519"
		if c == "Ed448" {
			r = c
		}
		add("medium", `The algorithm "EdDSA" is deprecated. Use the fully-specified "%s" algorithm instead.`, r)
	}
	if u, ok := m["use"]; ok && u != "sig" && u != "enc" {
		value, _ := u.(string)
		high(`The parameter "use" has an unsupported value "%s". Please use "sig" (signature) or "enc" (encryption).`, value)
	}
	if v, ok := m["key_ops"]; ok {
		ops, ok := v.([]any)
		var bad []string
		for _, op := range ops {
			s, is := op.(string)
			if !is {
				ok = false
				break
			}
			switch s {
			case "sign", "verify", "encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits":
			default:
				bad = append(bad, s)
			}
		}
		if !ok {
			high(`The parameter "key_ops" must be an array of key operation values.`)
		} else if len(bad) > 0 {
			high(`The parameter "key_ops" contains unsupported values: "%s". Please use only the following values: sign, verify, encrypt, decrypt, wrapKey, unwrapKey, deriveKey, deriveBits.`, strings.Join(bad, `", "`))
		}
	}
	size := func(n string) int { return decodedSize(m[n]) }
	switch m["kty"] {
	case "none":
		high(`This key is a meant to be used with the algorithm "none". This algorithm is not secured and should be used with care.`)
	case "oct":
		n := size("k") * 8
		minBits := map[string]int{"HS256": 256, "HS384": 384, "HS512": 512}[a]
		if n < 0 {
			high("The key is not valid")
		} else {
			if n < 128 {
				high("The key length is less than 128 bits.")
			}
			if n < minBits {
				high("HS512 algorithm requires at least %d bits key length.", minBits)
			}
		}
	case "RSA":
		bytes := func(n string) *big.Int {
			s, _ := m[n].(string)
			b, _ := raw.DecodeString(s)
			return new(big.Int).SetBytes(b)
		}
		if size("e") < 1 {
			high("The exponent is not valid.")
		} else if bytes("e").Cmp(big.NewInt(65537)) < 0 {
			high("The exponent is too low. It should be at least 65537.")
		}
		if size("n") < 1 {
			high("The modulus is not valid.")
			break
		}
		if bytes("n").BitLen() < 2048 {
			high("The key length is less than 2048 bits.")
		}
		if has(m, "d") {
			for _, n := range []string{"p", "q", "dp", "dq", "qi"} {
				if !has(m, n) {
					add("medium", "The key is a private RSA key, but Chinese Remainder Theorem primes are missing. These primes are not mandatory, but signatures and decryption processes are faster when available.")
					break
				}
			}
		}
	case "AKP":
		n := map[string]int{"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}[a]
		if _, ok := m["alg"].(string); !ok {
			high(`Invalid key. The parameter "alg" is required on an AKP key.`)
			break
		}
		if n == 0 {
			high(`Invalid key. The algorithm "%s" is not an ML-DSA algorithm.`, a)
			break
		}
		if size("pub") < 0 {
			high(`Invalid key. The parameter "pub" is missing or not a string.`)
		} else if size("pub") != n {
			high(`Invalid key. The parameter "pub" of an %s key shall be %d bytes.`, a, n)
		}
		if has(m, "priv") {
			if size("priv") < 0 {
				high(`Invalid key. The parameter "priv" shall be a string.`)
			} else if size("priv") != 32 {
				high(`Invalid key. The parameter "priv" of an ML-DSA key shall be the 32-byte seed.`)
			}
		}
	case "EC":
		n := map[string]int{"P-256": 32, "secp256k1": 32, "P-384": 48, "P-521": 66}[c]
		switch {
		case !has(m, "crv"):
			high(`Invalid key. The components "crv" is missing.`)
		case n == 0:
			break
		case size("x") < 0:
			high(`Invalid key. The components "x" shall be a string.`)
		case size("y") < 0:
			high(`Invalid key. The components "y" shall be a string.`)
		case size("x") == 0 || size("y") == 0:
			high(`Invalid key. The components "x" and "y" shall not be empty.`)
		case size("x") != n || size("y") != n:
			high(`Invalid key. The components "x" and "y" size shall be %d bits.`, n*8)
		default:
			prime, _ := hex.DecodeString(map[string]string{"secp256k1": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", "P-256": "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", "P-384": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF", "P-521": "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"}[c])
			x, _ := raw.DecodeString(m["x"].(string))
			y, _ := raw.DecodeString(m["y"].(string))
			if bytes.Compare(x, prime) >= 0 || bytes.Compare(y, prime) >= 0 {
				high(`Invalid key. The components "x" and "y" shall be lower than the field prime.`)
				break
			}
			alg := map[string]string{"P-256": "ES256", "secp256k1": "ES256K", "P-384": "ES384", "P-521": "ES512"}[c]
			if _, e := Import([]byte(encode(object{"kty": "EC", "crv": c, "x": m["x"], "y": m["y"]})), alg); e != nil {
				high("Invalid key. The point is not on the curve.")
			}
		}
	case "OKP":
		n := map[string]int{"Ed25519": 32, "Ed448": 57, "X25519": 32, "X448": 56}[c]
		if _, ok := m["crv"].(string); !ok {
			high(`Invalid key. The component "crv" is missing.`)
			break
		}
		if n == 0 {
			high(`Invalid key. The curve "%s" is not supported.`, c)
			break
		}
		for _, name := range []string{"x", "d"} {
			if name == "d" && !has(m, name) {
				continue
			}
			if size(name) < 0 {
				high(`Invalid key. The component "%s" shall be a string.`, name)
			} else if size(name) != n {
				high(`Invalid key. The component "%s" size shall be %d bytes.`, name, n)
			} else if name == "x" && c == "Ed25519" {
				b, _ := raw.DecodeString(m[name].(string))
				point, e := new(edwards25519.Point).SetBytes(b)
				if e != nil {
					high("Invalid key. The point is not a valid Ed25519 public key.")
				} else if new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
					high("Invalid key. The point of the Ed25519 public key is of small order.")
				}
			} else if name == "x" && c == "Ed448" {
				b, _ := raw.DecodeString(m[name].(string))
				if smallEd448(b) {
					high("Invalid key. The point of the Ed448 public key is of small order.")
				}
			}
		}
		sig := a == "EdDSA" || a == "Ed448" || a == "Ed25519"
		ed := strings.HasPrefix(c, "Ed")
		if sig && ed && a != c && !(a == "EdDSA" && c == "Ed25519") {
			high(`Invalid key. The algorithm "%s" cannot be used with the curve "%s"; use "%s".`, a, c, c)
		} else if sig && !ed || ed && strings.HasPrefix(a, "ECDH-") {
			high(`Invalid key. The algorithm "%s" cannot be used with the curve "%s".`, a, c)
		}
	default:
		return nil, ErrKey
	}
	return out, nil
}

// Encodings listed by OKPKey in web-token/jwt-library, ignoring the sign bit.
func smallEd448(p []byte) bool {
	if len(p) != 57 {
		return false
	}
	b := bytes.Clone(p)
	b[56] &= 127
	switch raw.EncodeToString(b) {
	case "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"_v____________________________________7___________________________________8A",
		"______________________________________7___________________________________8A",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP____________________________________8A":
		return true
	}
	return false
}
