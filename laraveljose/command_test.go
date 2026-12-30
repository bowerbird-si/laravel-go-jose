package laraveljose_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/bowerbird-si/laravel-go-jose/laraveljose"
	laravel "go.laravel.com"
	"go.laravel.com/console"
	"go.laravel.com/laraveltest"
)

func TestArtisan(t *testing.T) {
	app, e := laravel.New(laravel.Options{Config: laraveltest.Config(), Packages: []laravel.Package{laraveljose.Config{}}})
	if e != nil {
		t.Fatal(e)
	}
	defer app.Close()
	dir := t.TempDir()
	one := filepath.Join(dir, "one")
	set := filepath.Join(dir, "set")
	call := func(fail bool, name string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		e := app.Call(t.Context(), console.New(nil, &out, &out), append([]string{"jose:" + name, "--alg", "Ed25519"}, args...)...)
		if (e != nil) != fail {
			t.Fatal(name, e)
		}
	}
	call(false, "generate", "--kid", "a", "--output", one)
	call(true, "generate", "--kid", "b", "--output", one)
	call(false, "generate", "--kid", "b", "--output", one, "--force")
	call(false, "generate-set", "--kid", "a", "--count", "2", "--output", set)
	read := func() []json.RawMessage {
		data, e := os.ReadFile(set)
		var d struct{ Keys []json.RawMessage }
		if e != nil || json.Unmarshal(data, &d) != nil {
			t.Fatal("read set")
		}
		return d.Keys
	}
	old := read()
	call(false, "rotate", "--input", set, "--kid", "next", "--output", set, "--force")
	next := read()
	if len(next) != 3 || !bytes.Equal(old[0], next[1]) || !bytes.Equal(old[1], next[2]) {
		t.Fatal("rotation order")
	}
	call(false, "rotate", "--input", set, "--kid", "b", "--count", "2", "--output", set, "--force")
	if len(read()) != 2 {
		t.Fatal("count")
	}
	for _, name := range []string{"public", "thumbprint", "analyze"} {
		call(false, name, "--input", one)
	}
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "pub.pem")
	if e = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	call(false, "load", "--input", path, "--kid", "a", "--output", one, "--force")
	for _, path := range []string{one, set} {
		if stat, e := os.Stat(path); e != nil || stat.Mode().Perm() != 0600 {
			t.Fatal("file permissions")
		}
	}
}
