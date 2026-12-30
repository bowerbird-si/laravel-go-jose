package jose

import (
	"crypto/ecdh"
	"encoding/json"

	"github.com/bowerbird-si/laravel-go-jose/internal/keyfile"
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

// Save writes a private JWK to a mode-0600 file.
func (k Key) Save(path string, force bool) error {
	if path == "" {
		return ErrKey
	}
	v, e := k.document()
	if e != nil {
		return e
	}
	_, e = keyfile.Write(encode(v), path, force)
	return e
}

// Save writes a private JWK set to a mode-0600 file.
func (s Set) Save(path string, force bool) error {
	if path == "" {
		return ErrKey
	}
	values := []object{}
	for _, k := range s {
		v, e := k.document()
		if e != nil {
			return e
		}
		values = append(values, v)
	}
	_, e := keyfile.Write(encode(object{"keys": values}), path, force)
	return e
}

// ImportSet reads up to 128 keys under one algorithm policy.
func ImportSet(data []byte, alg string) (Set, error) {
	var d struct{ Keys []json.RawMessage }
	if len(data) > 1<<20 || !uniqueJSON(data) || json.Unmarshal(data, &d) != nil || d.Keys == nil || len(d.Keys) > 128 {
		return nil, ErrKey
	}
	keys := Set{}
	for _, v := range d.Keys {
		k, e := Import(v, alg)
		if e != nil {
			return nil, e
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// PublicJSON exports the public part of one asymmetric key.
func (k Key) PublicJSON() ([]byte, error) {
	p, e := k.Public()
	if e != nil {
		return nil, e
	}
	p.ops = nil
	v, e := p.document()
	if e != nil {
		return nil, e
	}
	return json.Marshal(v)
}
