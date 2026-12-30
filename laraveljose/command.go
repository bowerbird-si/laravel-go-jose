package laraveljose

import (
	"context"
	"flag"
	jose "github.com/bowerbird-si/laravel-go-jose"
	"go.laravel.com/console"
	"io"
	"os"
)

type keyCommand struct {
	action, input, output, kid, alg string
	bits, count                     int
	force                           bool
}

func (c *keyCommand) Name() string        { return "jose:" + c.action }
func (c *keyCommand) Description() string { return "JOSE key management: " + c.action }
func (c *keyCommand) Flags(f *flag.FlagSet) {
	f.StringVar(&c.input, "input", "", "Input file")
	f.StringVar(&c.output, "output", "", "Output file")
	f.StringVar(&c.kid, "kid", "", "Key identifier")
	f.StringVar(&c.alg, "alg", "", "Allowed algorithm")
	f.IntVar(&c.bits, "bits", 256, "Key size")
	f.IntVar(&c.count, "count", 1, "Keys to generate or retain")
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
	result, e := jose.KeyCommand(c.action, b, c.kid, c.alg, c.bits, c.count, c.output, c.force)
	if e != nil {
		return e
	}
	if result != "" {
		out.Line(result)
	}
	return nil
}
