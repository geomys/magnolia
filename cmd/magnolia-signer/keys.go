package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/durable"
	"geomys.org/magnolia/internal/signer"
)

// A key file is a PKCS #8 private key in PEM format, with a Name header, and an
// Origin header for [signer.Key]. If the key can sign CRLs, the CRL header is yes.

// generateKey creates a key file, and returns the verifier of the key.
func generateKey(path, name, origin string, crl bool) (*torchwood.CosignatureVerifier, error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	v, err := torchwood.NewCosignatureVerifierFromKey(name, k.Public())
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{"Name": name, "Origin": origin}
	if crl {
		headers["CRL"] = "yes"
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der, Headers: headers})
	return v, durable.CreateFile(path, b, 0o600)
}

// readKeys reads all the key files in a directory.
func readKeys(dir string) ([]signer.Key, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.pem"))
	if err != nil {
		return nil, err
	}
	var keys []signer.Key
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("%s: no PEM block", path)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		k, ok := parsed.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("%s: key of type %T can't sign", path, parsed)
		}
		key, err := torchwood.NewCosignatureSigner(block.Headers["Name"], k)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		origin := block.Headers["Origin"]
		if origin == "" {
			return nil, fmt.Errorf("%s: no Origin header", path)
		}
		var crlSigner crypto.Signer
		if block.Headers["CRL"] == "yes" {
			crlSigner = k
		}
		slog.Info("loaded key", "id", signer.KeyID(key.Verifier()), "origin", origin, "crl", crlSigner != nil, "vkey", key.Verifier())
		keys = append(keys, signer.Key{CosignatureSigner: key, Origin: origin, CRLSigner: crlSigner})
	}
	return keys, nil
}
