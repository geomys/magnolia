package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/sunlight/chain"
	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/ca"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/namelists"
	"geomys.org/magnolia/internal/weakkeys"
)

const (
	testCAID           = "66252.128.1"
	testIssuanceOrigin = "oid/1.3.6.1.4.1.66252.128.1.0.1"
	testEvidenceOrigin = "magnolia.test/evidence"
	testWritePrefix    = "https://magnolia.test/acme"
)

// newTestCA starts a CA serving cleartext HTTP/2, like magnolia-ca does behind
// a reverse proxy. It returns the address of the CA, and the directory where
// it stores certificates.
func newTestCA(t *testing.T) (addr, dir string) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelWarn}))
	newSigner := func(name string) *torchwood.CosignatureSigner {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		s, err := torchwood.NewCosignatureSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	dir = t.TempDir()
	backend, err := lockstep.NewLocalBackend(t.Context(), dir, logger)
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(t.TempDir(), "lock.db")
	if err := lockstep.CreateSQLiteLockDatabase(lock); err != nil {
		t.Fatal(err)
	}
	caCosigner := newSigner("oid/1.3.6.1.4.1." + testCAID)
	evidenceSigner := newSigner(testEvidenceOrigin)
	signer, err := lockstep.NewSQLiteSigner(t.Context(), lock, logger,
		testIssuanceOrigin, []*torchwood.CosignatureSigner{caCosigner},
		testEvidenceOrigin, []*torchwood.CosignatureSigner{evidenceSigner})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { signer.Close() })
	config := ca.IssuerConfig{
		CAID:       testCAID,
		ReadPrefix: "https://read.magnolia.test/" + testCAID,
		Logs: lockstep.Config{
			Logger:            logger,
			Backend:           backend,
			Signer:            signer,
			IssuanceOrigin:    testIssuanceOrigin,
			IssuanceVerifiers: []*torchwood.CosignatureVerifier{caCosigner.Verifier()},
			EvidenceOrigin:    testEvidenceOrigin,
			EvidenceVerifiers: []*torchwood.CosignatureVerifier{evidenceSigner.Verifier()},
		},
		SequencingPeriod: 10 * time.Millisecond,
	}
	if err := ca.CreateIssuer(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	iss, err := ca.LoadIssuer(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- iss.RunSequencer(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("sequencer: %v", err)
		}
	})

	tlds, err := namelists.ParseTLDs([]byte("COM\nEXAMPLE\n"))
	if err != nil {
		t.Fatal(err)
	}
	suffixes, err := namelists.ParsePublicSuffixes([]byte("// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n"))
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := namelists.ParseReservedIPs(
		[]byte("Address Block,Name\n10.0.0.0/8,Private-Use\n"),
		[]byte("Address Block,Name\n::1/128,Loopback Address\n"))
	if err != nil {
		t.Fatal(err)
	}
	accounts := filepath.Join(t.TempDir(), "accounts.db")
	if err := ca.CreateAccounts(accounts); err != nil {
		t.Fatal(err)
	}
	weakKeysPath := filepath.Join(t.TempDir(), "weak-keys")
	if err := weakkeys.WriteFile(weakKeysPath, nil); err != nil {
		t.Fatal(err)
	}
	weakKeys, err := weakkeys.Open([]string{weakKeysPath}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.New(ca.Config{
		WritePrefix:      testWritePrefix,
		NonceKey:         bytes.Repeat([]byte{42}, 32),
		Accounts:         accounts,
		Issuer:           iss,
		Names:            namelists.Static(tlds, suffixes, reserved),
		WeakKeys:         weakKeys,
		ShadowExperiment: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	// Nonces minted in the same millisecond the CA started are rejected.
	time.Sleep(2 * time.Millisecond)

	srv := httptest.NewUnstartedServer(c.Handler())
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), dir
}

// syncBuffer is a bytes.Buffer that can be read while it is written to.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newTestExchange returns an exchange with a new account on the CA at caAddr,
// along with its logs.
func newTestExchange(t *testing.T, caAddr string) (*exchange, *syncBuffer) {
	t.Helper()
	m := newMetrics()
	client, err := newACMEClient(t.Context(), newHTTPClient(caAddr), testWritePrefix+"/directory", m.requests)
	if err != nil {
		t.Fatal(err)
	}
	logs := new(syncBuffer)
	logger := slog.New(slog.NewTextHandler(io.MultiWriter(logs, t.Output()), nil))
	roots := new(chain.Roots)
	if err := roots.Add(testRoot().der); err != nil {
		t.Fatal(err)
	}
	return newExchange(logger, roots, client, m, 10*time.Second, time.Hour), logs
}

// testIssuer is a root that issues the certificates submitted in tests.
type testIssuer struct {
	der  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestIssuer(name string) *testIssuer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &testIssuer{der: der, cert: cert, key: key}
}

// testRoot is the root that test exchanges accept chains to.
var testRoot = sync.OnceValue(func() *testIssuer { return newTestIssuer("Test Root") })

// newIntermediate returns an intermediate issued by i.
func (i *testIssuer) newIntermediate(t *testing.T, name string) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := i.issueFor(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, &key.PublicKey)
	return &testIssuer{der: der, cert: parseLeaf(t, der), key: key}
}

// issue returns a certificate issued from template, with a new key.
func (i *testIssuer) issue(t *testing.T, template *x509.Certificate) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return i.issueFor(t, template, &key.PublicKey)
}

// issueFor returns a certificate issued from template for the public key pub.
func (i *testIssuer) issueFor(t *testing.T, template *x509.Certificate, pub crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, i.cert, pub, i.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// leafTemplate returns the template of a server certificate that was just
// issued, backdated by an hour, with the given names.
func leafTemplate(dnsNames []string, ips []net.IP) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(0xc0ffee),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
}

// testLeaf returns a certificate with the given names, issued by the test
// root.
func testLeaf(t *testing.T, dnsNames []string, ips []net.IP) []byte {
	t.Helper()
	return testRoot().issue(t, leafTemplate(dnsNames, ips))
}

func parseLeaf(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// post submits body to the exchange endpoint.
func post(ex *exchange, body []byte) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	ex.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/exchange", bytes.NewReader(body)))
	return rec
}

// pemChain returns the PEM encoding of DER certificates.
func pemChain(chain ...[]byte) []byte {
	var out []byte
	for _, der := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}

// certFiles returns the files of the certificates issued by the CA that
// stores them in dir, in the order they were issued.
func certFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "certs", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// checkRedirect checks that rec redirects to the certificate in file, and
// returns its URL.
func checkRedirect(t *testing.T, rec *httptest.ResponseRecorder, file string) string {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("exchange: status %d, body %q", rec.Code, rec.Body)
	}
	location := rec.Header().Get("Location")
	if !strings.HasPrefix(location, "https://read.magnolia.test/"+testCAID+"/certificate/1/") {
		t.Errorf("Location = %q, not a certificate URL", location)
	}
	// Both end with the random token of the certificate.
	_, token, _ := strings.Cut(filepath.Base(file), "-")
	if len(token) != 8 || !strings.HasSuffix(location, "-"+token) {
		t.Errorf("Location = %q, not the URL of %s", location, file)
	}
	if rec.Body.String() != location+"\n" {
		t.Errorf("body = %q, want the URL of the certificate", rec.Body)
	}
	return location
}

func TestExchange(t *testing.T) {
	caAddr, dir := newTestCA(t)
	ex, logs := newTestExchange(t, caAddr)

	// A certificate that was issued a month ago is exchanged like any other.
	template := leafTemplate([]string{"exchange.example.com", "*.wildcard.example.com"}, []net.IP{net.IPv4(8, 8, 4, 4)})
	template.NotBefore = time.Now().AddDate(0, 0, -30)
	template.NotAfter = time.Now().AddDate(0, 0, 60)
	leaf := testRoot().issue(t, template)

	rec := post(ex, pemChain(leaf, testRoot().der))
	files := certFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("certificates issued by the CA: %q, status %d, body %q", files, rec.Code, rec.Body)
	}
	location := checkRedirect(t, rec, files[0])
	cert, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"exchange.example.com", "*.wildcard.example.com", string([]byte{8, 8, 4, 4})} {
		if !bytes.Contains(cert, []byte(name)) {
			t.Errorf("issued certificate doesn't include %q", name)
		}
	}
	if spki := parseLeaf(t, leaf).RawSubjectPublicKeyInfo; !bytes.Contains(cert, spki) {
		t.Error("issued certificate doesn't have the public key of the submitted one")
	}

	// Exchanged again right away, with or without the root in the chain, it
	// gets the same certificate.
	rec = post(ex, pemChain(leaf))
	if again := checkRedirect(t, rec, files[0]); again != location {
		t.Errorf("exchanged again: Location = %q, want %q", again, location)
	}
	if files := certFiles(t, dir); len(files) != 1 {
		t.Errorf("certificates issued by the CA after exchanging again: %q", files)
	}

	// Exchanged again later, it gets a new certificate.
	for _, e := range ex.recent {
		e.at = e.at.Add(-2 * time.Hour)
	}
	rec = post(ex, pemChain(leaf))
	files = certFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("certificates issued by the CA after exchanging later: %q, status %d, body %q", files, rec.Code, rec.Body)
	}
	if later := checkRedirect(t, rec, files[1]); later == location {
		t.Errorf("exchanged later: Location is still %q", later)
	}

	if strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("unexpected errors in the logs:\n%s", logs)
	}
	rec = httptest.NewRecorder()
	ex.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{
		`magnolia_exchange_exchanges_total{result="issued"} 2`,
		`magnolia_exchange_exchanges_total{result="reused"} 1`,
		`magnolia_exchange_issuance_duration_seconds_count 2`,
		`magnolia_exchange_acme_request_duration_seconds_count{endpoint="finalize",status="200"} 2`,
	} {
		if !strings.Contains(rec.Body.String(), want+"\n") {
			t.Errorf("metrics don't include %q", want)
		}
	}
}

// TestIntermediates checks that certificates issued by an intermediate are
// exchanged with their chain, whether or not it includes the root.
func TestIntermediates(t *testing.T) {
	caAddr, dir := newTestCA(t)
	ex, _ := newTestExchange(t, caAddr)
	intermediate := testRoot().newIntermediate(t, "Test Intermediate")
	names := []string{"exchange.example.com"}

	rec := post(ex, pemChain(intermediate.issue(t, leafTemplate(names, nil)), intermediate.der))
	files := certFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("with its chain: certificates issued by the CA: %q, status %d, body %q", files, rec.Code, rec.Body)
	}
	checkRedirect(t, rec, files[0])

	rec = post(ex, pemChain(intermediate.issue(t, leafTemplate(names, nil)), intermediate.der, testRoot().der))
	files = certFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("with its chain and root: certificates issued by the CA: %q, status %d, body %q", files, rec.Code, rec.Body)
	}
	checkRedirect(t, rec, files[1])
}

// TestMaxRecent checks that only the latest exchanges are remembered.
func TestMaxRecent(t *testing.T) {
	caAddr, dir := newTestCA(t)
	ex, _ := newTestExchange(t, caAddr)
	ex.maxRecent = 2
	names := []string{"exchange.example.com"}
	a, b, c := testLeaf(t, names, nil), testLeaf(t, names, nil), testLeaf(t, names, nil)

	// The steps are the certificate that is exchanged, and how many
	// certificates the CA issued by then.
	for i, step := range []struct {
		leaf   []byte
		issued int
	}{
		{a, 1}, {b, 2}, {a, 2}, {b, 2},
		// c takes the place of a, the oldest.
		{c, 3}, {c, 3}, {b, 3},
		// a takes the place of b.
		{a, 4}, {c, 4}, {a, 4}, {b, 5},
	} {
		if rec := post(ex, pemChain(step.leaf)); rec.Code != http.StatusSeeOther {
			t.Fatalf("step %d: status %d, body %q", i, rec.Code, rec.Body)
		}
		if files := certFiles(t, dir); len(files) != step.issued {
			t.Fatalf("step %d: the CA issued %d certificates, want %d", i, len(files), step.issued)
		}
		if len(ex.recent) > 2 || len(ex.queue) > 2 {
			t.Fatalf("step %d: %d exchanges are remembered, and %d are queued", i, len(ex.recent), len(ex.queue))
		}
	}

	// Failed exchanges take the place of the oldest ones too, but they are
	// not remembered.
	rejected := pemChain(testLeaf(t, []string{"exchange.invalid"}, nil))
	for range 3 {
		if rec := post(ex, rejected); rec.Code != 400 {
			t.Fatalf("rejected by the CA: status %d, body %q", rec.Code, rec.Body)
		}
	}
	if len(ex.recent) != 0 || len(ex.queue) != 2 {
		t.Errorf("after failures: %d exchanges are remembered, and %d are queued", len(ex.recent), len(ex.queue))
	}
}

// TestRejected checks that nothing is issued for requests that are not a PEM
// chain, for chains that don't lead to a root, and for certificates that are
// not valid.
func TestRejected(t *testing.T) {
	caAddr, dir := newTestCA(t)
	names := []string{"exchange.example.com"}
	other := newTestIssuer("Other Root")
	edit := func(f func(*x509.Certificate)) *x509.Certificate {
		template := leafTemplate(names, nil)
		f(template)
		return template
	}
	for _, tt := range []struct {
		name   string
		body   []byte
		result string
		want   string
	}{
		{"empty", nil, "malformed", "no PEM certificates"},
		{"not PEM", []byte("not PEM"), "malformed", "no PEM certificates"},
		{"DER", testLeaf(t, names, nil), "malformed", "no PEM certificates"},
		{"not a certificate block", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")}),
			"malformed", `unexpected PEM block type "PRIVATE KEY"`},
		{"trailing data", slices.Concat(pemChain(testLeaf(t, names, nil)), []byte("trailing data")),
			"malformed", "trailing data"},
		{"not a certificate", pemChain([]byte("not a certificate")), "unverified", "(outer-not-der)"},
		{"unknown root", pemChain(other.issue(t, leafTemplate(names, nil))), "unverified", "(unknown-root)"},
		{"unknown root in the chain", pemChain(other.issue(t, leafTemplate(names, nil)), other.der),
			"unverified", "(unknown-root)"},
		{"without its chain", pemChain(testRoot().newIntermediate(t, "Test Intermediate").issue(t, leafTemplate(names, nil))),
			"unverified", "(unknown-root)"},
		{"not a server certificate", pemChain(testRoot().issue(t, edit(func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}))), "unverified", "(eku)"},
		{"expired", pemChain(testRoot().issue(t, edit(func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(-90 * time.Minute)
			c.NotAfter = time.Now().Add(-time.Minute)
		}))), "unverified", "(validity)"},
		{"not yet valid", pemChain(testRoot().issue(t, edit(func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(time.Hour)
			c.NotAfter = time.Now().Add(2 * time.Hour)
		}))), "unverified", "(validity)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ex, logs := newTestExchange(t, caAddr)
			rec := post(ex, tt.body)
			if rec.Code != 400 || !strings.Contains(rec.Body.String(), tt.want) {
				t.Errorf("status %d, body %q, want 400 and %q", rec.Code, rec.Body, tt.want)
			}
			if !strings.Contains(logs.String(), "level=ERROR") {
				t.Errorf("failure was not logged:\n%s", logs)
			}
			rec = httptest.NewRecorder()
			ex.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
			if want := `magnolia_exchange_exchanges_total{result="` + tt.result + `"} 1`; !strings.Contains(rec.Body.String(), want+"\n") {
				t.Errorf("metrics don't include %q", want)
			}
			if len(ex.recent) != 0 {
				t.Errorf("the certificate was recorded as exchanged")
			}
		})
	}
	if files := certFiles(t, dir); len(files) != 0 {
		t.Errorf("the CA issued certificates: %q", files)
	}
}

func TestFailures(t *testing.T) {
	caAddr, dir := newTestCA(t)

	t.Run("rejected by the CA", func(t *testing.T) {
		ex, logs := newTestExchange(t, caAddr)
		body := pemChain(testLeaf(t, []string{"exchange.example.com", "exchange.invalid"}, nil))
		// The failure is not remembered, and a retry fails the same way.
		for range 2 {
			rec := post(ex, body)
			if rec.Code != 400 || rec.Header().Get("Content-Type") != "application/problem+json" {
				t.Errorf("status %d, Content-Type %q, want the problem document of the CA", rec.Code, rec.Header().Get("Content-Type"))
			}
			for _, want := range []string{"urn:ietf:params:acme:error:rejectedIdentifier", "does not end in a public top-level domain"} {
				if !strings.Contains(rec.Body.String(), want) {
					t.Errorf("body doesn't include %q: %s", want, rec.Body)
				}
			}
		}
		for _, want := range []string{"level=ERROR", "issuance failed", "result=rejectedIdentifier", "newOrder",
			"serial=c0ffee", "exchange.invalid"} {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("logs don't include %q:\n%s", want, logs)
			}
		}
	})

	t.Run("CA unreachable", func(t *testing.T) {
		ex, logs := newTestExchange(t, caAddr)
		l, err := net.Listen("tcp", "localhost:0")
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
		ex.client.hc = newHTTPClient(l.Addr().String())
		rec := post(ex, pemChain(testLeaf(t, []string{"exchange.example.com"}, nil)))
		if rec.Code != 502 || !strings.Contains(rec.Body.String(), "issuance failed") {
			t.Errorf("status %d, body %q, want 502", rec.Code, rec.Body)
		}
		if !strings.Contains(logs.String(), "result=transport") {
			t.Errorf("failure was not logged:\n%s", logs)
		}
		if len(ex.recent) != 0 {
			t.Errorf("the certificate was recorded as exchanged")
		}
	})

	t.Run("exchange in progress", func(t *testing.T) {
		ex, _ := newTestExchange(t, caAddr)
		leaf := testLeaf(t, []string{"exchange.example.com"}, nil)
		ex.recent[sha256.Sum256(leaf)] = &exchanged{at: time.Now()}
		rec := post(ex, pemChain(leaf))
		if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
			t.Errorf("status %d, Retry-After %q, body %q, want 429", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
		}
	})

	if files := certFiles(t, dir); len(files) != 0 {
		t.Errorf("the CA issued certificates: %q", files)
	}
}

func TestHome(t *testing.T) {
	caAddr, _ := newTestCA(t)
	ex, _ := newTestExchange(t, caAddr)
	rec := httptest.NewRecorder()
	ex.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "<table>") {
		t.Errorf("home page before any request: status %d, body:\n%s", rec.Code, rec.Body)
	}
	post(ex, []byte("not PEM"))
	post(ex, pemChain(testLeaf(t, []string{"exchange.example.com"}, nil)))
	rec = httptest.NewRecorder()
	ex.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	for _, want := range []string{
		"curl -L --data-binary @fullchain.pem \\\n    https://example.com/exchange",
		"curl -L -D - --data-binary @fullchain.pem \\\n    -H \"Accept: application/pem-certificate-chain-with-properties\" \\\n    https://example.com/exchange",
		"acme-optional-alternate",
		`<form id="form">`,
	} {
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("home page: status %d, doesn't include %q:\n%s", rec.Code, want, rec.Body)
		}
	}
	for _, want := range []string{"<tr><td>issued<td>1\n", "<tr><td>malformed<td>1\n"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("home page doesn't include %q:\n%s", want, rec.Body)
		}
	}
}

func TestParseRoots(t *testing.T) {
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testRoot().der})
	other := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newTestIssuer("Other Root").der})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})
	garbage := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})
	for _, tt := range []struct {
		name string
		pem  []byte
		ok   bool
	}{
		{"one root", root, true},
		{"two roots", slices.Concat(root, []byte("\n"), other), true},
		{"empty", nil, false},
		{"not PEM", []byte("not PEM"), false},
		{"not a certificate block", slices.Concat(root, key), false},
		{"not a certificate", garbage, false},
		{"trailing data", slices.Concat(root, []byte("trailing data")), false},
	} {
		if _, err := parseRoots(tt.pem); (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok = %v", tt.name, err, tt.ok)
		}
	}
}
