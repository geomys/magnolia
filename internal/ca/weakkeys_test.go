package ca_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"geomys.org/magnolia/internal/acmetest"
	"geomys.org/magnolia/internal/ca"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// Moduli of weak RSA keys from the tests of badkeys, in hex.
const (
	// badkeys tests/data/rsa-fermat-hexmodulus.txt
	weakCloseFactors = "" +
		"e36099d4b2fbf4b58d6a19bb57fc3443f67d86c759169ae8038d46ec28e0256a" +
		"6730e95f7f9da57c81cd3567b0da5a716fec1a5f15e56c3731075f5351dcbab3" +
		"2b16050c3d72b5ee6c1408aa0f8ce34fa3ef9c6962f4e75b6512af8706551d28" +
		"19ac900224e4108d24b89f37580853a73aec654f90763d70e5a36fa7d1cbbeed" +
		"927ab004b7471fa3fb71c91feeeaff9e1ef464f9913b84f8da37a8d356950d00" +
		"019d6701fc749da72b5b88d48a6998ebcc096a4bc711ffbe6b89627683c14e14" +
		"fa0ca26a17c228c067295ff8117cc7095537c275e6996e1dc1452cb7f5124036" +
		"4e81841f5bb7df604df747bf774d269f38a35bf93402a08561ff89e0c43d2f97"

	// badkeys tests/data/rsa-roca.key
	weakROCA = "" +
		"9132ad211fcc0dfb4dae48326ac864c227e4b394b09bd1c4930e197028a3c907" +
		"694d2b489e4f69754aeae338c6ead939c57f406985cbbb8edf9a2055cc2946bc" +
		"05d365ba67e896c6d4811152cfa2d290514f90b352eeef27feb72fbd8dcd5bc9" +
		"15a4f4494139cc1ca10a3244fa97e53275f57b5529b4e767379007798e112a4b" +
		"a056c7b75cedb132cdf21f7bd3c9976d9da38815153477a13b3ebb2046d100a8" +
		"51dc00698f530d19396f00fbef2c4bf1659ebc4c7fd9556b5ffc93f03ca2d3df" +
		"acd222a5f028ab430a27ea31136c0c2f50c3c481931a635a37780f00d2727ae7" +
		"1aee9b40f8d1aae68535c77a56317812beb5525d4a28364f31224acac52cf72d"
)

// unsignedCSR returns a CSR from template for pub, whose private key is not
// available. Its signature is by another key, and doesn't verify.
func unsignedCSR(t testing.TB, template *x509.CertificateRequest, pub crypto.PublicKey) string {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	// A CertificationRequest is a SEQUENCE of the CertificationRequestInfo,
	// the signature algorithm, and the signature. The CertificationRequestInfo
	// is a SEQUENCE of the version, the subject, the SubjectPublicKeyInfo, and
	// the attributes.
	input := cryptobyte.String(csr)
	var request, info, version, subject, key cryptobyte.String
	if !input.ReadASN1(&request, asn1.SEQUENCE) || !input.Empty() ||
		!request.ReadASN1(&info, asn1.SEQUENCE) ||
		!info.ReadASN1Element(&version, asn1.INTEGER) ||
		!info.ReadASN1Element(&subject, asn1.SEQUENCE) ||
		!info.ReadASN1Element(&key, asn1.SEQUENCE) {
		t.Fatal("malformed CSR")
	}
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddBytes(version)
			b.AddBytes(subject)
			b.AddBytes(spki)
			b.AddBytes(info)
		})
		b.AddBytes(request)
	})
	return base64.RawURLEncoding.EncodeToString(b.BytesOrPanic())
}

// TestFinalizeWeakKeys checks that CSRs for weak RSA keys are rejected. The
// private keys are not available, so the CSRs are not signed.
func TestFinalizeWeakKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		iss, _ := newTestIssuer(t)
		c := newCAWithConfig(t, iss, ca.Config{Names: testNames(t), ShadowExperiment: true})
		srv := httptest.NewTestServer(t, c.Handler())
		client := acmetest.NewClient(t, srv.Client(), directoryURL)
		_, finalizeURL := readyOrder(t, client, "example.org")
		template := &x509.CertificateRequest{DNSNames: []string{"example.org"}}

		// 2²⁰⁴⁷ + 1 is a multiple of 3.
		smallFactor := new(big.Int).Lsh(big.NewInt(1), 2047)
		smallFactor.Add(smallFactor, big.NewInt(1))
		closeFactors, _ := new(big.Int).SetString(weakCloseFactors, 16)
		roca, _ := new(big.Int).SetString(weakROCA, 16)
		for _, tc := range []struct {
			reason  string
			modulus *big.Int
			detail  string
		}{
			{"small_factor", smallFactor, "RSA modulus has a prime factor smaller than 752"},
			{"close_factors", closeFactors, "RSA modulus has factors too close to each other"},
			{"roca", roca, "RSA modulus has the fingerprint of the ROCA vulnerability"},
		} {
			csr := unsignedCSR(t, template, &rsa.PublicKey{N: tc.modulus, E: 65537})
			resp := finalize(client, finalizeURL, csr)
			if resp.StatusCode != 400 || resp.Problem == nil ||
				resp.Problem.Type != "urn:ietf:params:acme:error:badCSR" ||
				!strings.Contains(resp.Problem.Detail, tc.detail) {
				t.Errorf("%s: got %d %s, want a 400 badCSR", tc.reason, resp.StatusCode, resp.Body)
			}
		}

		// The order can still be finalized with another key.
		csr := client.CSR(client.Key("cert"), template)
		if resp := finalize(client, finalizeURL, csr); resp.StatusCode != 200 {
			t.Errorf("finalize after weak keys: %d %s", resp.StatusCode, resp.Body)
		}
	})
}
