package ca_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/acmetest"
	"geomys.org/magnolia/internal/ca"
	"geomys.org/magnolia/internal/lint"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/mtc"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// readyOrder creates an account if needed and a ready order for names, which
// can be DNS names or IP addresses, and returns the order and finalize URLs.
func readyOrder(t testing.TB, c *acmetest.Client, names ...string) (orderURL, finalizeURL string) {
	t.Helper()
	account := c.Key("account")
	if account.KID == "" {
		resp := c.Do(&acmetest.Request{Method: "POST", URL: c.URL("newAccount"), Key: account, Payload: []byte(`{}`)})
		if resp.StatusCode != 201 {
			t.Fatalf("newAccount: %d %s", resp.StatusCode, resp.Body)
		}
	}
	var ids []string
	for _, n := range names {
		typ := "dns"
		if _, err := netip.ParseAddr(n); err == nil {
			typ = "ip"
		}
		ids = append(ids, `{"type":"`+typ+`","value":"`+n+`"}`)
	}
	resp := c.Do(&acmetest.Request{Method: "POST", URL: c.URL("newOrder"), Key: account,
		Payload: []byte(`{"identifiers":[` + strings.Join(ids, ",") + `]}`)})
	if resp.StatusCode != 201 {
		t.Fatalf("newOrder: %d %s", resp.StatusCode, resp.Body)
	}
	obj := resp.JSON.(map[string]any)
	for _, authz := range obj["authorizations"].([]any) {
		resp := c.Do(&acmetest.Request{Method: "POST", URL: authz.(string), Key: account})
		chall := resp.JSON.(map[string]any)["challenges"].([]any)[0].(map[string]any)["url"].(string)
		resp = c.Do(&acmetest.Request{Method: "POST", URL: chall, Key: account, Payload: []byte(`{}`)})
		if resp.StatusCode != 200 {
			t.Fatalf("challenge: %d %s", resp.StatusCode, resp.Body)
		}
	}
	return resp.Header.Get("Location"), obj["finalize"].(string)
}

func finalize(c *acmetest.Client, finalizeURL, csr string) *acmetest.Response {
	return c.Do(&acmetest.Request{Method: "POST", URL: finalizeURL, Key: c.Key("account"),
		Payload: []byte(`{"csr":"` + csr + `"}`)})
}

func encodeCSR(t testing.TB, template *x509.CertificateRequest, key any) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

// TestFinalizeCSR covers CSRs that the script language can't express.
func TestFinalizeCSR(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestClient(t)
		orderURL, finalizeURL := readyOrder(t, c, "example.org", "www.example.org")
		names := []string{"example.org", "www.example.org"}
		certKey := c.Key("cert").Priv
		p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rsa1024Key, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		rsa2056Key, err := rsa.GenerateKey(rand.Reader, 2056)
		if err != nil {
			t.Fatal(err)
		}
		_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		goodCSR := encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, certKey)
		badSig, err := base64.RawURLEncoding.DecodeString(encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, certKey))
		if err != nil {
			t.Fatal(err)
		}
		badSig[len(badSig)-1] ^= 1

		for _, tt := range []struct {
			name string
			csr  string
		}{
			{"invalid signature", base64.RawURLEncoding.EncodeToString(badSig)},
			{"P-224 key", encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, p224Key)},
			{"P-521 key", encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, p521Key)},
			{"RSA-1024 key", encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, rsa1024Key)},
			{"RSA-2056 key", encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, rsa2056Key)},
			{"Ed25519 key", encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, ed25519Key)},
			{"account key", encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, c.Key("account").Priv)},
			{"common name not in SANs", encodeCSR(t, &x509.CertificateRequest{DNSNames: names,
				Subject: pkix.Name{CommonName: "other.example.org"}}, certKey)},
			{"IP address", encodeCSR(t, &x509.CertificateRequest{DNSNames: names,
				IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}, certKey)},
			{"email address", encodeCSR(t, &x509.CertificateRequest{DNSNames: names,
				EmailAddresses: []string{"admin@example.org"}}, certKey)},
			{"padded base64url", encodeCSR(t, &x509.CertificateRequest{DNSNames: names}, certKey) + "="},
			// These are JSON escapes, so the decoded CSR contains CR and LF.
			{"base64url with LF", goodCSR[:40] + `\n` + goodCSR[40:]},
			{"base64url with trailing CRLF", goodCSR + `\r\n`},
		} {
			// Subtests can't run inside a synctest bubble.
			resp := finalize(c, finalizeURL, tt.csr)
			if resp.Problem == nil || resp.Problem.Type != "urn:ietf:params:acme:error:badCSR" {
				t.Errorf("%s: got %d %s, want badCSR", tt.name, resp.StatusCode, resp.Body)
			}
		}

		resp := c.Do(&acmetest.Request{Method: "POST", URL: orderURL, Key: c.Key("account")})
		if status := resp.JSON.(map[string]any)["status"]; status != "ready" {
			t.Fatalf("order is %v after bad CSRs, want ready", status)
		}

		// A common name is allowed if it's one of the DNS names, which may
		// also be repeated.
		resp = finalize(c, finalizeURL, encodeCSR(t, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "example.org"},
			DNSNames: []string{"www.example.org", "example.org", "www.example.org"},
		}, certKey))
		if status := resp.JSON.(map[string]any)["status"]; status != "valid" {
			t.Errorf("got %d %s, want valid", resp.StatusCode, resp.Body)
		}
	})
}

// TestFinalizeKeys checks that certificates are issued for every type of key
// in the profile, and that they pass the post-issuance lints.
func TestFinalizeKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newReadPathTest(t)
		keys := make(map[string]crypto.Signer)
		mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		keys["ML-DSA-44"] = mldsaKey
		for _, bits := range []int{2048, 3072, 4096} {
			key, err := rsa.GenerateKey(rand.Reader, bits)
			if err != nil {
				t.Fatal(err)
			}
			keys[fmt.Sprintf("RSA-%d", bits)] = key
		}
		for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			keys[curve.Params().Name] = key
		}
		for name, key := range keys {
			_, finalizeURL := readyOrder(t, rt.acme, "example.org")
			resp := finalize(rt.acme, finalizeURL, encodeCSR(t, &x509.CertificateRequest{DNSNames: []string{"example.org"}}, key))
			if resp.StatusCode != 200 {
				t.Errorf("%s: finalize: %d %s", name, resp.StatusCode, resp.Body)
				continue
			}
			_, body := rt.get(200, resp.JSON.(map[string]any)["certificate"].(string))
			der := decodeChain(t, body, "CERTIFICATE")[0]
			if err := rt.lint(der); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if !key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.PublicKey) {
				t.Errorf("%s: the certificate has a different public key", name)
			}
		}
	})
}

// TestFinalizeIP checks that IP identifiers are only matched by IP addresses
// in the CSR, and are certified as such.
func TestFinalizeIP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newReadPathTest(t)
		c := rt.acme
		_, finalizeURL := readyOrder(t, c, "example.org", "1.1.1.1", "2606:4700:4700::1111")
		certKey := c.Key("cert").Priv
		ips := []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2606:4700:4700::1111")}

		for _, tt := range []struct {
			name string
			csr  *x509.CertificateRequest
		}{
			{"IP addresses as DNS names", &x509.CertificateRequest{
				DNSNames: []string{"example.org", "1.1.1.1", "2606:4700:4700::1111"}}},
			{"IP address as common name", &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "1.1.1.1"}, DNSNames: []string{"example.org"}, IPAddresses: ips}},
		} {
			resp := finalize(c, finalizeURL, encodeCSR(t, tt.csr, certKey))
			if resp.Problem == nil || resp.Problem.Type != "urn:ietf:params:acme:error:badCSR" {
				t.Errorf("%s: got %d %s, want badCSR", tt.name, resp.StatusCode, resp.Body)
			}
		}

		// Addresses can be in any order, and repeated.
		resp := finalize(c, finalizeURL, encodeCSR(t, &x509.CertificateRequest{
			DNSNames: []string{"example.org"}, IPAddresses: []net.IP{ips[1], ips[0], ips[1]}}, certKey))
		if status, _ := resp.JSON.(map[string]any)["status"].(string); status != "valid" {
			t.Fatalf("got %d %s, want valid", resp.StatusCode, resp.Body)
		}
		_, body := rt.get(200, resp.JSON.(map[string]any)["certificate"].(string))
		der := decodeChain(t, body, "CERTIFICATE")[0]
		if err := rt.lint(der); err != nil {
			t.Error(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(cert.DNSNames, ","); got != "example.org" {
			t.Errorf("DNS names are %s", got)
		}
		if len(cert.IPAddresses) != 2 || !cert.IPAddresses[0].Equal(ips[0]) || !cert.IPAddresses[1].Equal(ips[1]) ||
			len(cert.IPAddresses[0]) != 4 || len(cert.IPAddresses[1]) != 16 {
			t.Errorf("IP addresses are %v", cert.IPAddresses)
		}
	})
}

// TestFinalizeNameOrder checks that the names in the certificate are in the
// sequence of the order's identifiers, whatever their sequence in the CSR.
func TestFinalizeNameOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newReadPathTest(t)
		c := rt.acme
		_, finalizeURL := readyOrder(t, c, "www.example.org", "2606:4700:4700::1111", "example.org", "1.1.1.1")

		resp := finalize(c, finalizeURL, encodeCSR(t, &x509.CertificateRequest{
			DNSNames:    []string{"example.org", "www.example.org"},
			IPAddresses: []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2606:4700:4700::1111")},
		}, c.Key("cert").Priv))
		if status, _ := resp.JSON.(map[string]any)["status"].(string); status != "valid" {
			t.Fatalf("got %d %s, want valid", resp.StatusCode, resp.Body)
		}
		_, body := rt.get(200, resp.JSON.(map[string]any)["certificate"].(string))
		cert, err := x509.ParseCertificate(decodeChain(t, body, "CERTIFICATE")[0])
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(cert.DNSNames, ","); got != "www.example.org,example.org" {
			t.Errorf("DNS names are %s", got)
		}
		if got := fmt.Sprint(cert.IPAddresses); got != "[2606:4700:4700::1111 1.1.1.1]" {
			t.Errorf("IP addresses are %s", got)
		}
	})
}

// TestFinalizeConcurrent checks that an order is processing while it's being
// finalized, and that it can't be finalized twice at the same time.
func TestFinalizeConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := newTestCA(t)
		srv := httptest.NewTestServer(t, h)
		c := acmetest.NewClient(t, srv.Client(), directoryURL)
		orderURL, finalizeURL := readyOrder(t, c, "example.org")
		csr := c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{"example.org"}})

		// A second client, for the same account, to make requests while the
		// first one is waiting.
		c2 := acmetest.NewClient(t, srv.Client(), directoryURL)
		c2.Keys()["account"] = c.Key("account")

		done := make(chan *acmetest.Response)
		go func() { done <- finalize(c, finalizeURL, csr) }()
		synctest.Wait()

		resp := c2.Do(&acmetest.Request{Method: "POST", URL: orderURL, Key: c2.Key("account")})
		if status := resp.JSON.(map[string]any)["status"]; status != "processing" {
			t.Errorf("order is %v while finalizing, want processing", status)
		}
		resp = finalize(c2, finalizeURL, csr)
		if resp.Problem == nil || resp.Problem.Type != "urn:ietf:params:acme:error:orderNotReady" {
			t.Errorf("concurrent finalize: got %d %s, want orderNotReady", resp.StatusCode, resp.Body)
		}

		resp = <-done
		if status := resp.JSON.(map[string]any)["status"]; status != "valid" {
			t.Errorf("finalize: got %d %s, want valid", resp.StatusCode, resp.Body)
		}
		resp = c2.Do(&acmetest.Request{Method: "POST", URL: orderURL, Key: c2.Key("account")})
		if status := resp.JSON.(map[string]any)["status"]; status != "valid" {
			t.Errorf("order is %v after finalizing, want valid", status)
		}
	})
}

// orderStatus returns the status and certificate URL of an order.
func orderStatus(t testing.TB, c *acmetest.Client, orderURL string) (status, certURL string) {
	t.Helper()
	resp := c.Do(&acmetest.Request{Method: "POST", URL: orderURL, Key: c.Key("account")})
	if resp.StatusCode != 200 {
		t.Fatalf("order: %d %s", resp.StatusCode, resp.Body)
	}
	obj := resp.JSON.(map[string]any)
	status, _ = obj["status"].(string)
	certURL, _ = obj["certificate"].(string)
	return status, certURL
}

// abandonableFinalize starts a finalize request that is abandoned when ctx is
// canceled, like by a client that goes away, and returns a channel that is
// closed when the client is done with it.
func abandonableFinalize(ctx context.Context, t testing.TB, c *acmetest.Client, hc *http.Client, finalizeURL, csr string) <-chan struct{} {
	t.Helper()
	account := c.Key("account")
	protected := fmt.Sprintf(`{"alg":%q,"kid":%q,"nonce":%q,"url":%q}`,
		account.Alg(), account.KID, c.Nonce(), finalizeURL)
	body := c.Sign(account, protected, []byte(`{"csr":"`+csr+`"}`))
	req, err := http.NewRequestWithContext(ctx, "POST", finalizeURL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/jose+json")
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Errorf("abandoned finalize got a response: %d", resp.StatusCode)
		}
	}()
	return done
}

// TestFinalizeAbandoned verifies that if the client goes away while its entry
// waits to be sequenced, the order stays processing and is finalized anyway,
// and the client can come back for the certificate.
func TestFinalizeAbandoned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestIssuerConfig(t)
		iss := startTestIssuer(t, config)
		srv := httptest.NewTestServer(t, newTestCAWithIssuer(t, iss))
		c := acmetest.NewClient(t, srv.Client(), directoryURL)
		orderURL, finalizeURL := readyOrder(t, c, "example.org")
		csr := c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{"example.org"}})

		ctx, cancel := context.WithCancel(t.Context())
		abandoned := abandonableFinalize(ctx, t, c, srv.Client(), finalizeURL, csr)
		synctest.Wait()
		cancel()
		<-abandoned
		synctest.Wait()
		if status, _ := orderStatus(t, c, orderURL); status != "processing" {
			t.Errorf("order is %v while waiting to be sequenced, want processing", status)
		}
		resp := finalize(c, finalizeURL, csr)
		if resp.StatusCode != 403 || resp.Problem == nil ||
			resp.Problem.Type != "urn:ietf:params:acme:error:orderNotReady" {
			t.Errorf("second finalize: got %d %s, want a 403 orderNotReady", resp.StatusCode, resp.Body)
		}

		time.Sleep(testSequencingPeriod)
		synctest.Wait()
		status, certURL := orderStatus(t, c, orderURL)
		if status != "valid" {
			t.Errorf("order is %v after the client went away, want valid", status)
		}
		index, token, _ := strings.Cut(path.Base(certURL), "-")
		if index != "1" || token == "" {
			t.Fatalf("unexpected certificate URL %q", certURL)
		}
		date := path.Base(path.Dir(certURL))
		key := "certs/" + date + "/" + ca.IndexPath(1) + "-" + token
		if _, err := config.Logs.Backend.Fetch(t.Context(), key); err != nil {
			t.Errorf("certificate file was not written: %v", err)
		}
	})
}

// TestFinalizeOrderExpired verifies that if an order expires while its entry
// waits to be sequenced, the entry is issued anyway, although the certificate
// can't be retrieved, and that issuance carries on after it.
func TestFinalizeOrderExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		config := newTestIssuerConfigIn(t, dir)
		// The sequencer runs 15 minutes after the first order expires.
		config.SequencingPeriod = 3*time.Hour + 15*time.Minute
		iss := startTestIssuer(t, config)
		srv := httptest.NewTestServer(t, newTestCAWithIssuer(t, iss))
		c := acmetest.NewClient(t, srv.Client(), directoryURL)
		orderURL, finalizeURL := readyOrder(t, c, "example.org")
		csr := c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{"example.org"}})

		// The order is finalized half an hour before it expires.
		time.Sleep(2*time.Hour + 30*time.Minute)
		ctx, cancel := context.WithCancel(t.Context())
		abandoned := abandonableFinalize(ctx, t, c, srv.Client(), finalizeURL, csr)
		synctest.Wait()
		cancel()
		<-abandoned

		time.Sleep(31 * time.Minute)
		synctest.Wait()
		resp := c.Do(&acmetest.Request{Method: "POST", URL: orderURL, Key: c.Key("account")})
		if resp.StatusCode != 404 {
			t.Errorf("expired order: got %d %s, want a 404", resp.StatusCode, resp.Body)
		}
		if n := countCertFiles(t, dir, 1); n != 0 {
			t.Errorf("found %d files for certificate 1 before it was sequenced", n)
		}

		time.Sleep(15 * time.Minute)
		synctest.Wait()
		if n := countCertFiles(t, dir, 1); n == 0 {
			t.Errorf("certificate 1 was not written after its order expired")
		}

		// The next order also expires while it waits, but its finalize request
		// gets the certificate URL.
		_, finalizeURL = readyOrder(t, c, "example.com")
		csr = c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{"example.com"}})
		time.Sleep(2*time.Hour + 30*time.Minute)
		resp = finalize(c, finalizeURL, csr)
		if resp.StatusCode != 200 {
			t.Fatalf("finalize: %d %s", resp.StatusCode, resp.Body)
		}
		obj := resp.JSON.(map[string]any)
		certURL, _ := obj["certificate"].(string)
		if index, _, _ := strings.Cut(path.Base(certURL), "-"); obj["status"] != "valid" || index != "2" {
			t.Errorf("next order is %v with certificate URL %q, want valid with index 2", obj["status"], certURL)
		}
	})
}

// TestFinalizeDeadline verifies that if an entry waits to be sequenced for
// more than an hour, the entry is not issued and its order becomes invalid,
// and that issuance carries on after it.
func TestFinalizeDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		config := newTestIssuerConfigIn(t, dir)
		config.SequencingPeriod = 90 * time.Minute
		iss := startTestIssuer(t, config)
		srv := httptest.NewTestServer(t, newTestCAWithIssuer(t, iss))
		c := acmetest.NewClient(t, srv.Client(), directoryURL)
		orderURL, finalizeURL := readyOrder(t, c, "example.org")
		csr := c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{"example.org"}})

		resp := finalize(c, finalizeURL, csr)
		if resp.StatusCode != 500 || resp.Problem == nil ||
			resp.Problem.Type != "urn:ietf:params:acme:error:serverInternal" {
			t.Errorf("finalize: got %d %s, want a 500 serverInternal", resp.StatusCode, resp.Body)
		}
		if status, _ := orderStatus(t, c, orderURL); status != "invalid" {
			t.Errorf("order is %v, want invalid", status)
		}

		// The next order is finalized half an hour before the sequencer runs.
		// Its certificate has index 1, so the first entry is not in the log.
		_, finalizeURL = readyOrder(t, c, "example.com")
		csr = c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{"example.com"}})
		time.Sleep(time.Hour)
		resp = finalize(c, finalizeURL, csr)
		if resp.StatusCode != 200 {
			t.Fatalf("finalize: %d %s", resp.StatusCode, resp.Body)
		}
		obj := resp.JSON.(map[string]any)
		certURL, _ := obj["certificate"].(string)
		if index, _, _ := strings.Cut(path.Base(certURL), "-"); obj["status"] != "valid" || index != "1" {
			t.Errorf("next order is %v with certificate URL %q, want valid with index 1", obj["status"], certURL)
		}
		if n := countCertFiles(t, dir, 1); n != 1 {
			t.Errorf("found %d files for certificate 1, want 1", n)
		}
	})
}

// countCertFiles returns the number of certificate files for the entry at
// index in the local directory dir.
func countCertFiles(t testing.TB, dir string, index int64) int {
	t.Helper()
	var n int
	err := filepath.WalkDir(filepath.Join(dir, "certs"), func(name string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasPrefix(d.Name(), ca.IndexPath(index)+"-") {
			n++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// stuckCertsBackend is a backend where uploads of certificate files block
// until their context is done.
type stuckCertsBackend struct{ lockstep.Backend }

func (b stuckCertsBackend) Upload(ctx context.Context, key string, data []byte, opts *lockstep.UploadOptions) error {
	if strings.HasPrefix(key, "certs/") {
		<-ctx.Done()
		return ctx.Err()
	}
	return b.Backend.Upload(ctx, key, data, opts)
}

// TestFinalizeUploadTimeout verifies that finalization fails, rather than
// wait forever, if the certificate file can't be written once the entry is
// sequenced.
func TestFinalizeUploadTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestIssuerConfig(t)
		config.Logs.Backend = stuckCertsBackend{config.Logs.Backend}
		iss := startTestIssuer(t, config)
		srv := httptest.NewTestServer(t, newTestCAWithIssuer(t, iss))
		c := acmetest.NewClient(t, srv.Client(), directoryURL)
		orderURL, finalizeURL := readyOrder(t, c, "example.org")
		csr := c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{"example.org"}})

		start := time.Now()
		resp := finalize(c, finalizeURL, csr)
		if resp.StatusCode != 500 || resp.Problem == nil ||
			resp.Problem.Type != "urn:ietf:params:acme:error:serverInternal" {
			t.Errorf("finalize: got %d %s, want a 500 serverInternal", resp.StatusCode, resp.Body)
		}
		if d := time.Since(start); d > testSequencingPeriod+time.Minute {
			t.Errorf("finalize took %v", d)
		}
		if status, _ := orderStatus(t, c, orderURL); status != "invalid" {
			t.Errorf("order is %v, want invalid", status)
		}
	})
}

// TestFinalizeFiles checks that the files written at issuance assemble into
// a valid standalone certificate.
func TestFinalizeFiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		iss, config := newTestIssuer(t)
		srv := httptest.NewTestServer(t, newTestCAWithIssuer(t, iss))
		logs := config.Logs
		priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		certKey := &acmetest.Key{Name: "cert", Priv: priv}

		// Issue four certificates concurrently, so they share a pool after the
		// null entry, covered by the subtrees [0, 4) and [4, 5), and the
		// inclusion proofs in the first are not empty. Each client has its
		// own account.
		names := []string{"a.example", "b.example", "c.example", "d.example"}
		finalizeURLs := make([]string, len(names))
		clients := make([]*acmetest.Client, len(names))
		for i, name := range names {
			clients[i] = acmetest.NewClient(t, srv.Client(), directoryURL)
			_, finalizeURLs[i] = readyOrder(t, clients[i], name, "www."+name)
		}
		certURLs := make([]string, len(names))
		done := make(chan struct{})
		for i, name := range names {
			go func() {
				csr := clients[i].CSR(certKey, &x509.CertificateRequest{DNSNames: []string{name, "www." + name}})
				resp := finalize(clients[i], finalizeURLs[i], csr)
				if resp.StatusCode != 200 {
					t.Errorf("finalize: %d %s", resp.StatusCode, resp.Body)
				}
				certURLs[i], _ = resp.JSON.(map[string]any)["certificate"].(string)
				done <- struct{}{}
			}()
		}
		for range names {
			<-done
		}
		var certURL, name string
		for i, u := range certURLs {
			if strings.Contains(u, "/2-") {
				certURL, name = u, names[i]
			}
		}
		if certURL == "" {
			t.Fatalf("no certificate with index 2: %q", certURLs)
		}

		rest, ok := strings.CutPrefix(certURL, testReadPrefix+"/certificate/1/")
		if !ok {
			t.Fatalf("certificate URL %s isn't under ReadPrefix %s", certURL, testReadPrefix)
		}
		date, file := path.Split(rest)
		indexString, token, ok := strings.Cut(file, "-")
		if !ok {
			t.Fatalf("certificate URL %s doesn't have a token", certURL)
		}
		if len(token) != 8 {
			t.Errorf("token %q is not 8 characters", token)
		}
		index, err := strconv.ParseInt(indexString, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		fetch := func(key string) []byte {
			t.Helper()
			b, err := logs.Backend.Fetch(t.Context(), key)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}

		// The certificate file is the TBSCertificate, and the rest of it
		// followed by the subtrees file is an MTCProof.
		certFile := cryptobyte.String(fetch("certs/" + date + "002-" + token))
		var tbs cryptobyte.String
		if !certFile.ReadASN1Element(&tbs, asn1.SEQUENCE) {
			t.Fatal("malformed certificate file")
		}
		mtcProof := slices.Concat(certFile, fetch("subtrees/000-4"))
		s := cryptobyte.String(mtcProof)
		var extensions uint16
		var start, end uint64
		var proofHashes, sigs cryptobyte.String
		if !s.ReadUint16(&extensions) || !s.ReadUint48(&start) || !s.ReadUint48(&end) ||
			!s.ReadUint16LengthPrefixed(&proofHashes) || !s.ReadUint24LengthPrefixed(&sigs) || !s.Empty() {
			t.Fatal("malformed MTCProof")
		}
		if extensions != 0 {
			t.Errorf("got extensions %d, want 0", extensions)
		}
		proof := &mtc.Proof{Start: int64(start), End: int64(end)}
		for !proofHashes.Empty() {
			var h [32]byte
			if !proofHashes.CopyBytes(h[:]) {
				t.Fatal("malformed inclusion proof")
			}
			proof.InclusionProof = append(proof.InclusionProof, h)
		}
		if start != 0 || end != 4 || len(proof.InclusionProof) != 2 {
			t.Errorf("got subtree [%d, %d) and %d proof hashes, want [0, 4) and 2", start, end, len(proof.InclusionProof))
		}
		for !sigs.Empty() {
			var id, sig cryptobyte.String
			if !sigs.ReadUint8LengthPrefixed(&id) || !sigs.ReadUint16LengthPrefixed(&sig) {
				t.Fatal("malformed cosignature")
			}
			cosignerID, err := mtc.NewTrustAnchorID(id)
			if err != nil {
				t.Fatal(err)
			}
			proof.Cosignatures = append(proof.Cosignatures, mtc.Cosignature{CosignerID: cosignerID, Signature: sig})
		}

		if ids := cosignerIDs(t, fetch("subtrees/000-4")); !slices.Equal(ids, []string{"66252.99999.0", testCAID}) {
			t.Errorf("subtree is cosigned by %v, want the mirror and the CA", ids)
		}

		der, err := mtc.Certificate(tbs, mtcProof)
		if err != nil {
			t.Fatal(err)
		}
		if err := lintStandalone(t, logs, der); err != nil {
			t.Error(err)
		}

		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cert.Signature, mtcProof) {
			t.Errorf("certificate signatureValue doesn't match the files")
		}
		if want := uint64(1<<48 | index); !cert.SerialNumber.IsUint64() || cert.SerialNumber.Uint64() != want {
			t.Errorf("serial number is %v, want %v", cert.SerialNumber, want)
		}
		if want := cert.NotAfter.UTC().Format(time.DateOnly) + "/"; date != want {
			t.Errorf("date directory is %s, want the notAfter date %s", date, want)
		}
		if got, want := strings.Join(cert.DNSNames, ","), name+",www."+name; got != want {
			t.Errorf("DNS names are %s, want %s", got, want)
		}
		if !cert.PublicKey.(*mldsa.PublicKey).Equal(certKey.Priv.Public()) {
			t.Errorf("public key doesn't match the CSR")
		}
	})
}

// lintStandalone lints a standalone certificate of an issuer. The cosigners
// are the issuance log verifiers and the cosigner mirrors.
func lintStandalone(t testing.TB, logs lockstep.Config, der []byte) error {
	t.Helper()
	cosigner := func(v *torchwood.CosignatureVerifier) lint.Cosigner {
		id, err := mtc.ParseTrustAnchorID(strings.TrimPrefix(v.Name(), "oid/1.3.6.1.4.1."))
		if err != nil {
			t.Fatal(err)
		}
		return lint.Cosigner{ID: id, Key: v.PublicKey().(*mldsa.PublicKey)}
	}
	var cas, mirrors []lint.Cosigner
	for _, v := range logs.IssuanceVerifiers {
		cas = append(cas, cosigner(v))
	}
	for _, m := range logs.Mirrors.Cosigners {
		mirrors = append(mirrors, cosigner(m.Client().Verifier()))
	}
	linter, err := lint.New()
	if err != nil {
		t.Fatal(err)
	}
	return linter.Standalone(der, cas, mirrors)
}

// cosignerIDs returns the cosigner IDs of the cosignatures in a subtrees
// file, in order.
func cosignerIDs(t testing.TB, signatures []byte) []string {
	t.Helper()
	s := cryptobyte.String(signatures)
	var sigs cryptobyte.String
	if !s.ReadUint24LengthPrefixed(&sigs) || !s.Empty() {
		t.Fatal("malformed signatures")
	}
	var ids []string
	for !sigs.Empty() {
		var id, sig cryptobyte.String
		if !sigs.ReadUint8LengthPrefixed(&id) || !sigs.ReadUint16LengthPrefixed(&sig) {
			t.Fatal("malformed cosignature")
		}
		cosignerID, err := mtc.NewTrustAnchorID(id)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, cosignerID.String())
	}
	return ids
}

// issueStandalone gets a certificate for name issued, and returns the
// standalone certificate assembled from its files, with the IDs of its
// cosigners. The certificate must be the only entry of its pool.
func issueStandalone(t testing.TB, c *acmetest.Client, backend lockstep.Backend, name string) (der []byte, ids []string) {
	t.Helper()
	fetch := func(key string) []byte {
		t.Helper()
		b, err := backend.Fetch(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	_, finalizeURL := readyOrder(t, c, name)
	csr := c.CSR(c.Key("cert"), &x509.CertificateRequest{DNSNames: []string{name}})
	resp := finalize(c, finalizeURL, csr)
	if resp.StatusCode != 200 {
		t.Fatalf("finalize: %d %s", resp.StatusCode, resp.Body)
	}
	certURL, _ := resp.JSON.(map[string]any)["certificate"].(string)
	indexString, token, _ := strings.Cut(path.Base(certURL), "-")
	index, err := strconv.ParseInt(indexString, 10, 64)
	if err != nil {
		t.Fatalf("unexpected certificate URL %q", certURL)
	}
	date := path.Base(path.Dir(certURL))

	// The certificate is the only entry of its pool, so its subtree is the
	// entry itself.
	signatures := fetch("subtrees/" + ca.IndexPath(index) + "-" + strconv.FormatInt(index+1, 10))
	// The certificate file is the TBSCertificate followed by the rest of the
	// proof.
	file := cryptobyte.String(fetch("certs/" + date + "/" + ca.IndexPath(index) + "-" + token))
	var tbs cryptobyte.String
	if !file.ReadASN1Element(&tbs, asn1.SEQUENCE) {
		t.Fatal("malformed certificate file")
	}
	der, err = mtc.Certificate(tbs, slices.Concat(file, signatures))
	if err != nil {
		t.Fatal(err)
	}
	return der, cosignerIDs(t, signatures)
}

// TestFinalizeMirrors verifies that a certificate carries the cosignature of
// the CA and of the mirror that cosigned its subtree, whichever that is.
func TestFinalizeMirrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestIssuerConfig(t)
		config.Logs.Mirrors.Cosigners = append(config.Logs.Mirrors.Cosigners,
			newTestMirror(t, "oid/1.3.6.1.4.1.66252.99999.2", config.Logs.IssuanceVerifiers...))
		iss := startTestIssuer(t, config)
		srv := httptest.NewTestServer(t, newTestCAWithIssuer(t, iss))
		c := acmetest.NewClient(t, srv.Client(), directoryURL)

		for i, tt := range []struct {
			down *lockstep.Mirror
			want []string
		}{
			{config.Logs.Mirrors.Cosigners[0], []string{testCAID, "66252.99999.2"}},
			{config.Logs.Mirrors.Cosigners[1], []string{"66252.99999.0", testCAID}},
		} {
			fakeMirror(t, tt.down).Intercept(func(r *http.Request) (status int) {
				return http.StatusServiceUnavailable
			})
			der, ids := issueStandalone(t, c, config.Logs.Backend, string(rune('a'+i))+".example")
			if !slices.Equal(ids, tt.want) {
				t.Errorf("certificate %d is cosigned by %v, want %v", i, ids, tt.want)
			}
			if err := lintStandalone(t, config.Logs, der); err != nil {
				t.Error(err)
			}

			fakeMirror(t, tt.down).Intercept(nil)
			synctest.Wait()
			syncTestMirrors(t, config)
		}
	})
}

// TestFinalizeSetMirrors verifies that after the mirrors are replaced,
// certificates carry the cosignature of one of the new mirrors, and pass the
// post-issuance lint with them.
func TestFinalizeSetMirrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestIssuerConfig(t)
		iss := startTestIssuer(t, config)
		srv := httptest.NewTestServer(t, newTestCAWithIssuer(t, iss))
		c := acmetest.NewClient(t, srv.Client(), directoryURL)

		der, ids := issueStandalone(t, c, config.Logs.Backend, "a.example")
		if want := []string{"66252.99999.0", testCAID}; !slices.Equal(ids, want) {
			t.Errorf("certificate is cosigned by %v, want %v", ids, want)
		}
		if err := lintStandalone(t, config.Logs, der); err != nil {
			t.Error(err)
		}

		// A set that can't cosign certificates is rejected, and the mirrors
		// stay the same.
		for name, m := range map[string]*lockstep.Mirror{
			"mirror not named after a trust anchor ID": newTestMirror(t, "example.com/mirror"),
			"mirror with the name of the CA":           newTestMirror(t, "oid/1.3.6.1.4.1."+testCAID),
		} {
			if err := iss.SetMirrors(&lockstep.MirrorSet{Cosigners: []*lockstep.Mirror{m}}); err == nil {
				t.Errorf("%s: SetMirrors returned no error", name)
			}
		}
		if err := iss.SetMirrors(nil); err == nil {
			t.Error("SetMirrors(nil) returned no error")
		}
		synctest.Wait()
		syncTestMirrors(t, config)
		if _, ids := issueStandalone(t, c, config.Logs.Backend, "b.example"); !slices.Equal(ids, []string{"66252.99999.0", testCAID}) {
			t.Errorf("certificate is cosigned by %v after rejected sets", ids)
		}

		// The mirror is replaced by a new one, which starts behind.
		newConfig := config
		newConfig.Logs.Mirrors = &lockstep.MirrorSet{Cosigners: []*lockstep.Mirror{
			newTestMirror(t, "oid/1.3.6.1.4.1.66252.99999.2", config.Logs.IssuanceVerifiers...),
		}}
		if err := iss.SetMirrors(newConfig.Logs.Mirrors); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		syncTestMirrors(t, newConfig)
		der, ids = issueStandalone(t, c, config.Logs.Backend, "c.example")
		if want := []string{testCAID, "66252.99999.2"}; !slices.Equal(ids, want) {
			t.Errorf("certificate is cosigned by %v, want %v", ids, want)
		}
		if err := lintStandalone(t, newConfig.Logs, der); err != nil {
			t.Error(err)
		}
		if err := lintStandalone(t, config.Logs, der); err == nil {
			t.Error("the certificate passes the lint with the old mirrors")
		}

		// The first mirror was not submitted to after it was removed.
		if size := fakeMirror(t, config.Logs.Mirrors.Cosigners[0]).Size(testIssuanceOrigin); size != 3 {
			t.Errorf("the removed mirror has size %d, expected 3", size)
		}
	})
}
