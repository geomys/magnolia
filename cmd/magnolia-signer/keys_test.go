package main

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"filippo.io/torchwood"
)

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	v, err := generateKey(path, "oid/1.3.6.1.4.1.66252.1", "oid/1.3.6.1.4.1.66252.1.0.1", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := generateKey(path, "example.com", "example.com", false); !errors.Is(err, fs.ErrExist) {
		t.Errorf("generating a key over another: got %v, want ErrExist", err)
	}
	keys, err := readKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Verifier().String() != v.String() || keys[0].Origin != "oid/1.3.6.1.4.1.66252.1.0.1" {
		t.Errorf("read keys %v, expected %v", keys, v)
	}
	if keys[0].CRLSigner != nil {
		t.Error("a key made without -crl can sign CRLs")
	}

	dir = t.TempDir()
	v, err = generateKey(filepath.Join(dir, "crl.pem"), "example.com", "example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	keys, err = readKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].CRLSigner == nil {
		t.Fatalf("read keys %v, expected one that can sign CRLs", keys)
	}
	if crl, err := torchwood.NewCosignatureVerifierFromKey("example.com", keys[0].CRLSigner.Public()); err != nil || crl.String() != v.String() {
		t.Errorf("the key for CRLs is %v (%v), expected %v", crl, err, v)
	}

	if _, err := generateKey(filepath.Join(dir, "no-origin.pem"), "example.com", "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeys(dir); err == nil {
		t.Error("read a key file without an origin")
	}
}
