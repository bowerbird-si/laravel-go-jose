package laraveljose

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	jose "github.com/bowerbird-si/laravel-go-jose"
	"github.com/bowerbird-si/laravel-go-jose/internal/keyfile"
	"go.laravel.com/console"
)

type keyCommand struct {
	action, input, output, kid, alg string
	bits, count                     int
	force, explicit                 bool
	operation                       func(*keyCommand, []byte) (string, error)
}

func (c *keyCommand) Name() string { return "jose:" + c.action }

func (c *keyCommand) Description() string { return "JOSE key management: " + c.action }

func (c *keyCommand) Flags(f *flag.FlagSet) {
	f.StringVar(&c.input, "input", "", "Input file")
	f.StringVar(&c.output, "output", "", "Output file")
	f.StringVar(&c.kid, "kid", "", "Key identifier")
	f.StringVar(&c.alg, "alg", "", "Allowed algorithm")
	f.IntVar(&c.bits, "bits", 256, "Key size")
	c.explicit = false
	count := 1
	if c.action == "rotate" {
		count = 128
	}
	c.count = count
	f.Func("count", "Keys to generate or retain (rotation keeps all by default)", func(s string) error {
		n, e := strconv.Atoi(s)
		c.explicit = true
		c.count = n
		return e
	})
	f.BoolVar(&c.force, "force", false, "Replace an existing output file")
}

func (c *keyCommand) Run(_ context.Context, out *console.Console) error {
	var b []byte
	if c.input != "" {
		f, e := os.Open(c.input)
		if e != nil {
			return e
		}
		defer f.Close()
		b, e = io.ReadAll(io.LimitReader(f, 1<<20+1))
		if e != nil || len(b) > 1<<20 {
			return jose.ErrSize
		}
	}
	if c.count < 1 || c.count > 128 {
		return jose.ErrSize
	}
	result, e := c.operation(c, b)
	if e != nil {
		return e
	}
	if result != "" {
		out.Line(result)
	}
	return nil
}

func (c *keyCommand) generate(_ []byte) (string, error) {
	if c.output == "" || c.kid == "" {
		return "", jose.ErrKey
	}
	k, e := jose.Generate(c.kid, c.alg, c.bits)
	if e != nil {
		return "", e
	}
	return "", k.Save(c.output, c.force)
}

func (c *keyCommand) generateSet(_ []byte) (string, error) {
	if c.output == "" || c.kid == "" {
		return "", jose.ErrKey
	}
	var keys jose.Set
	for i := range c.count {
		id := c.kid
		if c.count > 1 {
			id = fmt.Sprintf("%s-%d", id, i+1)
		}
		k, e := jose.Generate(id, c.alg, c.bits)
		if e != nil {
			return "", e
		}
		keys = append(keys, k)
	}
	return "", keys.Save(c.output, c.force)
}

func (c *keyCommand) rotate(b []byte) (string, error) {
	if c.output == "" || c.kid == "" {
		return "", jose.ErrKey
	}
	keys, e := jose.ImportSet(b, c.alg)
	if e != nil {
		return "", e
	}
	k, e := jose.Generate(c.kid, c.alg, c.bits)
	if e != nil {
		return "", e
	}
	if !c.explicit && len(keys) >= 128 {
		return "", jose.ErrSize
	}
	keys, e = keys.Rotate(k, c.count)
	if e != nil {
		return "", e
	}
	return "", keys.Save(c.output, c.force)
}

func (c *keyCommand) load(b []byte) (string, error) {
	k, e := jose.ParseKey(b, c.kid, c.alg)
	if e != nil {
		return "", e
	}
	return "", k.Save(c.output, c.force)
}

func (c *keyCommand) analyze(b []byte) (string, error) {
	v, e := jose.AnalyzeJSON(b)
	if e != nil {
		return "", e
	}
	data, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	return keyfile.Write(string(data), c.output, c.force)
}

func (c *keyCommand) thumbprint(b []byte) (string, error) {
	k, e := jose.Import(b, c.alg)
	if e != nil {
		return "", e
	}
	v, e := k.Thumbprint()
	if e != nil {
		return "", e
	}
	return keyfile.Write(fmt.Sprintf("%q", v), c.output, c.force)
}

func (c *keyCommand) public(b []byte) (string, error) {
	if keys, e := jose.ImportSet(b, c.alg); e == nil {
		data, e := keys.PublicJSON()
		if e != nil {
			return "", e
		}
		return keyfile.Write(string(data), c.output, c.force)
	}
	k, e := jose.Import(b, c.alg)
	if e != nil {
		return "", e
	}
	data, e := k.PublicJSON()
	if e != nil {
		return "", e
	}
	return keyfile.Write(string(data), c.output, c.force)
}
