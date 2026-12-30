package jose

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"crypto/ecdh"
	"github.com/cloudflare/circl/sign/ed448"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func (k Key) document() (object, error) {
	j := k.jwk()
	m := extendedFields(j.Key)
	if m == nil {
		b, e := json.Marshal(j)
		if e != nil || json.Unmarshal(b, &m) != nil {
			return nil, ErrKey
		}
	} else {
		switch v := j.Key.(type) {
		case *secp.PrivateKey:
			m["d"] = raw.EncodeToString(v.Serialize())
		case ed448.PrivateKey:
			m["d"] = raw.EncodeToString(v.Seed())
		case *ecdh.PrivateKey:
			m["d"] = raw.EncodeToString(v.Bytes())
		}
		m["alg"] = j.Algorithm
		m["use"] = j.Use
		if j.KeyID != "" {
			m["kid"] = j.KeyID
		}
	}
	if k.ops != nil {
		m["key_ops"] = k.ops
	}
	return m, nil
}

// KeyCommand runs a JWK console operation, for example public or thumbprint.
// Private results require an output path. Count controls generation and rotation.
func KeyCommand(action string, data []byte, kid, alg string, bits, count int, path string, force bool) (string, error) {
	if count < 1 || count > 128 || len(data) > 1<<20 {
		return "", ErrSize
	}
	var keys Set
	set := action == "generate-set"
	if action == "analyze" {
		m, e := AnalyzeJSON(data)
		if e != nil {
			return "", e
		}
		return writeResult(encode(m), path, force)
	}
	if action == "load" {
		k, e := ParseKey(data, kid, alg)
		if e != nil {
			return "", e
		}
		keys = Set{k}
	} else if action != "generate" && !set {
		var doc object
		if !uniqueJSON(data) || json.Unmarshal(data, &doc) != nil {
			return "", ErrKey
		}
		items := []any{doc}
		if has(doc, "keys") {
			var ok bool
			items, ok = doc["keys"].([]any)
			if !ok || len(items) > 128 {
				return "", ErrKey
			}
			set = true
		}
		for _, item := range items {
			k, e := Import([]byte(encode(item)), alg)
			if e != nil {
				return "", e
			}
			keys = append(keys, k)
		}
	}
	switch action {
	case "generate", "generate-set", "rotate":
		if path == "" || kid == "" || action == "rotate" && !set {
			return "", ErrKey
		}
		n := 1
		if action == "generate-set" {
			n = count
		}
		for i := range n {
			id := kid
			if n > 1 {
				id = fmt.Sprintf("%s-%d", kid, i+1)
			}
			k, e := Generate(id, alg, bits)
			if e != nil {
				return "", e
			}
			if action == "rotate" {
				keys, e = keys.Rotate(k, count)
				if e != nil {
					return "", e
				}
			} else {
				keys = append(keys, k)
			}
		}
	case "load":
		if path == "" {
			return "", ErrKey
		}
	case "thumbprint":
		if set {
			return "", ErrKey
		}
		v, e := keys[0].Thumbprint()
		if e != nil {
			return "", e
		}
		return writeResult(encode(v), path, force)
	case "public":
		if set {
			b, e := keys.PublicJSON()
			if e != nil {
				return "", e
			}
			return writeResult(string(b), path, force)
		}
		k, e := keys[0].Public()
		if e != nil {
			return "", e
		}
		k.ops = nil
		keys = Set{k}
	default:
		return "", ErrKey
	}
	values := []object{}
	for _, k := range keys {
		v, e := k.document()
		if e != nil {
			return "", e
		}
		values = append(values, v)
	}
	if set {
		return writeResult(encode(object{"keys": values}), path, force)
	}
	return writeResult(encode(values[0]), path, force)
}
func writeResult(value, path string, force bool) (string, error) {
	if path == "" {
		return value, nil
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".jose-*")
	if e != nil {
		return "", e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(value + "\n")
	closeErr := f.Close()
	if e != nil {
		return "", e
	}
	if closeErr != nil {
		return "", closeErr
	}
	if force {
		return "", os.Rename(f.Name(), path)
	}
	return "", os.Link(f.Name(), path)
}
