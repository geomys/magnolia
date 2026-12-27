package main

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	v, err := generateKey(path, "oid/1.3.6.1.4.1.66252.1", "oid/1.3.6.1.4.1.66252.1.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := generateKey(path, "example.com", "example.com"); !errors.Is(err, fs.ErrExist) {
		t.Errorf("generating a key over another: got %v, want ErrExist", err)
	}
	keys, err := readKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Verifier().String() != v.String() || keys[0].Origin != "oid/1.3.6.1.4.1.66252.1.0.1" {
		t.Errorf("read keys %v, expected %v", keys, v)
	}

	if _, err := generateKey(filepath.Join(dir, "no-origin.pem"), "example.com", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeys(dir); err == nil {
		t.Error("read a key file without an origin")
	}
}
