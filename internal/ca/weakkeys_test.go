package ca_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"geomys.org/magnolia/internal/acmetest"
	"geomys.org/magnolia/internal/ca"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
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

// debianP256Scalar is the private key of a Debian weak key, in hex:
// le64/secp256r1/secp256r1_144_nornd_le64.key in
// https://github.com/cabforum/Debian-weak-keys. Its x-coordinate starts with
// a zero byte.
const debianP256Scalar = "a71c755dc26eed85df63733b076cd2155b416500845e7c49688dc076ed11c469"

// TestKnownWeakKeys checks that the keys in the table of known weak keys are
// rejected in CSRs, for new accounts, and in key changes.
func TestKnownWeakKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scalar, err := hex.DecodeString(debianP256Scalar)
		if err != nil {
			t.Fatal(err)
		}
		debianKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
		if err != nil {
			t.Fatal(err)
		}
		weakKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		iss, _ := newTestIssuer(t)
		c := newCAWithConfig(t, iss, ca.Config{Names: testNames(t),
			WeakKeys: newWeakKeys(t, &debianKey.PublicKey, weakKey.PublicKey())})
		srv := httptest.NewTestServer(t, c.Handler())
		client := acmetest.NewClient(t, srv.Client(), directoryURL)
		weak := &acmetest.Key{Name: "weak", Priv: weakKey}
		client.Keys()["weak"] = weak
		expect := func(what string, resp *acmetest.Response, typ string) {
			t.Helper()
			if resp.StatusCode != 400 || resp.Problem == nil ||
				resp.Problem.Type != "urn:ietf:params:acme:error:"+typ ||
				!strings.Contains(resp.Problem.Detail, "public key is in the table of known weak keys") {
				t.Errorf("%s: got %d %s, want a 400 %s", what, resp.StatusCode, resp.Body, typ)
			}
		}

		_, finalizeURL := readyOrder(t, client, "example.org")
		template := &x509.CertificateRequest{DNSNames: []string{"example.org"}}
		expect("Debian key CSR", finalize(client, finalizeURL, encodeCSR(t, template, debianKey)), "badCSR")
		expect("ML-DSA key CSR", finalize(client, finalizeURL, client.CSR(weak, template)), "badCSR")
		if resp := finalize(client, finalizeURL, client.CSR(client.Key("cert"), template)); resp.StatusCode != 200 {
			t.Errorf("finalize after weak keys: %d %s", resp.StatusCode, resp.Body)
		}

		resp := client.Do(&acmetest.Request{Method: "POST", URL: client.URL("newAccount"), Key: weak, Payload: []byte(`{}`)})
		expect("new account", resp, "badPublicKey")

		account := client.Key("account")
		keyChange := func(newKey *acmetest.Key) *acmetest.Response {
			inner := client.Inner(newKey, client.URL("keyChange"),
				[]byte(`{"account":"`+account.KID+`","oldKey":`+account.JWK()+`}`))
			return client.Do(&acmetest.Request{Method: "POST", URL: client.URL("keyChange"), Key: account, Payload: inner})
		}
		expect("key change", keyChange(weak), "badPublicKey")
		if resp := keyChange(client.Key("new")); resp.StatusCode != 200 {
			t.Errorf("key change after a weak key: %d %s", resp.StatusCode, resp.Body)
		}
	})
}

// TestCompromisedKeys checks that the keys added to the accounts database of
// a running CA are rejected in CSRs, for new accounts, and in key changes.
func TestCompromisedKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		accounts := filepath.Join(t.TempDir(), "accounts.db")
		if err := ca.CreateAccounts(accounts); err != nil {
			t.Fatal(err)
		}
		iss, _ := newTestIssuer(t)
		c := newCAWithConfig(t, iss, ca.Config{Names: testNames(t), Accounts: accounts})
		srv := httptest.NewTestServer(t, c.Handler())
		client := acmetest.NewClient(t, srv.Client(), directoryURL)
		_, finalizeURL := readyOrder(t, client, "example.org")
		template := &x509.CertificateRequest{DNSNames: []string{"example.org"}}
		expect := func(what string, resp *acmetest.Response, typ string) {
			t.Helper()
			if resp.StatusCode != 400 || resp.Problem == nil ||
				resp.Problem.Type != "urn:ietf:params:acme:error:"+typ ||
				!strings.Contains(resp.Problem.Detail, "public key was reported as compromised") {
				t.Errorf("%s: got %d %s, want a 400 %s", what, resp.StatusCode, resp.Body, typ)
			}
		}

		ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		compromised := client.Key("compromised")
		for _, pk := range []crypto.PublicKey{&ecdsaKey.PublicKey, compromised.Priv.PublicKey()} {
			if added, err := ca.AddCompromisedKey(accounts, pk, "reported in a test"); err != nil || !added {
				t.Fatalf("AddCompromisedKey: %v, %v", added, err)
			}
			if added, err := ca.AddCompromisedKey(accounts, pk, "reported again"); err != nil || added {
				t.Fatalf("AddCompromisedKey of a key that was added: %v, %v", added, err)
			}
		}
		if _, err := ca.AddCompromisedKey(accounts, ed25519.PublicKey(make([]byte, 32)), "unsupported"); err == nil {
			t.Error("AddCompromisedKey accepted an Ed25519 key")
		}

		expect("ECDSA key CSR", finalize(client, finalizeURL, encodeCSR(t, template, ecdsaKey)), "badCSR")
		expect("ML-DSA key CSR", finalize(client, finalizeURL, client.CSR(compromised, template)), "badCSR")
		if resp := finalize(client, finalizeURL, client.CSR(client.Key("cert"), template)); resp.StatusCode != 200 {
			t.Errorf("finalize after compromised keys: %d %s", resp.StatusCode, resp.Body)
		}

		resp := client.Do(&acmetest.Request{Method: "POST", URL: client.URL("newAccount"), Key: compromised, Payload: []byte(`{}`)})
		expect("new account", resp, "badPublicKey")

		account := client.Key("account")
		keyChange := func(newKey *acmetest.Key) *acmetest.Response {
			inner := client.Inner(newKey, client.URL("keyChange"),
				[]byte(`{"account":"`+account.KID+`","oldKey":`+account.JWK()+`}`))
			return client.Do(&acmetest.Request{Method: "POST", URL: client.URL("keyChange"), Key: account, Payload: inner})
		}
		expect("key change", keyChange(compromised), "badPublicKey")
		if resp := keyChange(client.Key("new")); resp.StatusCode != 200 {
			t.Errorf("key change after a compromised key: %d %s", resp.StatusCode, resp.Body)
		}
	})
}

// TestCompromisedKeysOldDatabase checks that the table of compromised keys is
// added to an accounts database made without it.
func TestCompromisedKeysOldDatabase(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		accounts := filepath.Join(t.TempDir(), "accounts.db")
		conn, err := sqlite.OpenConn(accounts, sqlite.OpenReadWrite|sqlite.OpenCreate)
		if err != nil {
			t.Fatal(err)
		}
		if err := sqlitex.ExecuteTransient(conn, `
			CREATE TABLE accounts (
				kid TEXT PRIMARY KEY,
				thumbprint TEXT NOT NULL UNIQUE,
				alg TEXT NOT NULL,
				key BLOB NOT NULL,
				deactivated INTEGER NOT NULL DEFAULT 0
			) STRICT;`, nil); err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}

		iss, _ := newTestIssuer(t)
		c := newCAWithConfig(t, iss, ca.Config{Names: testNames(t), Accounts: accounts})
		srv := httptest.NewTestServer(t, c.Handler())
		client := acmetest.NewClient(t, srv.Client(), directoryURL)
		compromised := client.Key("compromised")
		if added, err := ca.AddCompromisedKey(accounts, compromised.Priv.PublicKey(), "reported in a test"); err != nil || !added {
			t.Fatalf("AddCompromisedKey: %v, %v", added, err)
		}
		resp := client.Do(&acmetest.Request{Method: "POST", URL: client.URL("newAccount"), Key: compromised, Payload: []byte(`{}`)})
		if resp.Problem == nil || resp.Problem.Type != "urn:ietf:params:acme:error:badPublicKey" {
			t.Errorf("new account with a compromised key: got %d %s", resp.StatusCode, resp.Body)
		}
		resp = client.Do(&acmetest.Request{Method: "POST", URL: client.URL("newAccount"), Key: client.Key("account"), Payload: []byte(`{}`)})
		if resp.StatusCode != 201 {
			t.Errorf("new account: got %d %s", resp.StatusCode, resp.Body)
		}
	})
}
