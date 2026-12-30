// Package keyfile writes private files atomically.
package keyfile

import (
	"os"
	"path/filepath"
)

func Write(value, path string, force bool) (string, error) {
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
