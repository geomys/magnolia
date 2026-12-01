package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestPublicKey(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &ecdsaKey.PublicKey, ecdsaKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, mldsaKey)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(mldsaKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(ecdsaKey)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(typ string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	}

	for _, tc := range []struct {
		name string
		data []byte
		want interface{ Equal(crypto.PublicKey) bool }
	}{
		{"certificate", encode("CERTIFICATE", cert), &ecdsaKey.PublicKey},
		{"certificate request", encode("CERTIFICATE REQUEST", csr), mldsaKey.PublicKey()},
		{"public key", encode("PUBLIC KEY", spki), mldsaKey.PublicKey()},
		{"trailing space", append(encode("PUBLIC KEY", spki), " \n\n"...), mldsaKey.PublicKey()},
	} {
		got, err := publicKey(tc.data)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		} else if !tc.want.Equal(got) {
			t.Errorf("%s: got another key", tc.name)
		}
	}

	for name, data := range map[string][]byte{
		"empty":                   nil,
		"DER":                     cert,
		"two blocks":              append(encode("CERTIFICATE", cert), encode("CERTIFICATE", cert)...),
		"trailing text":           append(encode("CERTIFICATE", cert), "text\n"...),
		"private key":             encode("PRIVATE KEY", private),
		"request as certificate":  encode("CERTIFICATE", csr),
		"certificate as key":      encode("PUBLIC KEY", cert),
		"certificate as request":  encode("CERTIFICATE REQUEST", cert),
		"invalid certificate DER": encode("CERTIFICATE", cert[:len(cert)-1]),
	} {
		if pk, err := publicKey(data); err == nil {
			t.Errorf("%s: got a %T", name, pk)
		}
	}
}
