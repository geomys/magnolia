package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json/v2"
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
	testCAID           = "66252.99999.1"
	testIssuanceOrigin = "oid/1.3.6.1.4.1.66252.99999.1.0.1"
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

// newTestShadow returns a shadow with a new account on the CA at caAddr,
// along with its logs.
func newTestShadow(t *testing.T, caAddr string, maxInflight int) (*shadow, *syncBuffer) {
	t.Helper()
	signer, created, err := loadSCTSigner(filepath.Join(t.TempDir(), "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Error("the key was not reported as created")
	}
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
	sh := newShadow(logger, signer, roots, client, m, maxInflight, 10*time.Second)
	t.Cleanup(sh.Wait)
	return sh, logs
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

// testRoot is the root that test shadows accept chains to.
var testRoot = sync.OnceValue(func() *testIssuer { return newTestIssuer("Test Root") })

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

// addChain submits a chain and checks that the response is a valid SCT for
// its first entry.
func addChain(t *testing.T, sh *shadow, chain ...[]byte) {
	t.Helper()
	body, err := json.Marshal(map[string][][]byte{"chain": chain})
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().UnixMilli()
	rec := httptest.NewRecorder()
	sh.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/ct/v1/add-chain", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("add-chain: status %d, body %q", rec.Code, rec.Body)
	}
	var sct struct {
		SCTVersion *int   `json:"sct_version"`
		ID         []byte `json:"id"`
		Timestamp  int64  `json:"timestamp"`
		Extensions string `json:"extensions"`
		Signature  []byte `json:"signature"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sct, json.RejectUnknownMembers(true)); err != nil {
		t.Fatalf("add-chain: %v in %q", err, rec.Body)
	}
	if sct.SCTVersion == nil || *sct.SCTVersion != 0 {
		t.Errorf("sct_version is not 0 in %q", rec.Body)
	}
	if sct.Extensions != "" {
		t.Errorf("extensions = %q, want none", sct.Extensions)
	}
	if now := time.Now().UnixMilli(); sct.Timestamp < before || sct.Timestamp > now {
		t.Errorf("timestamp = %d, want between %d and %d", sct.Timestamp, before, now)
	}
	spki, err := x509.MarshalPKIXPublicKey(&sh.signer.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if id := sha256.Sum256(spki); !bytes.Equal(sct.ID, id[:]) {
		t.Errorf("id = %x, want %x", sct.ID, id)
	}

	// RFC 6962, Section 3.2: version, signature type, timestamp, entry type,
	// certificate, and extensions.
	input := []byte{0, 0}
	input = binary.BigEndian.AppendUint64(input, uint64(sct.Timestamp))
	input = append(input, 0, 0)
	input = append(input, byte(len(chain[0])>>16), byte(len(chain[0])>>8), byte(len(chain[0])))
	input = append(input, chain[0]...)
	input = append(input, 0, 0)
	digest := sha256.Sum256(input)
	// SHA-256, ECDSA, and a 16-bit length.
	sig := sct.Signature
	if len(sig) < 4 || sig[0] != 4 || sig[1] != 3 || int(sig[2])<<8|int(sig[3]) != len(sig)-4 {
		t.Fatalf("signature %x is not a SHA-256 ECDSA DigitallySigned", sig)
	}
	if !ecdsa.VerifyASN1(&sh.signer.key.PublicKey, digest[:], sig[4:]) {
		t.Error("SCT signature doesn't verify")
	}
}

func TestIssued(t *testing.T) {
	caAddr, dir := newTestCA(t)
	sh, logs := newTestShadow(t, caAddr, 10)

	leaf := testLeaf(t, []string{"shadow.example.com", "*.wildcard.example.com"}, []net.IP{net.IPv4(8, 8, 4, 4)})
	addChain(t, sh, leaf, testRoot().der)
	sh.Wait()

	if sh.metrics.issued != 1 || sh.metrics.failed != 0 {
		t.Fatalf("issued %d and failed %d, want 1 and 0", sh.metrics.issued, sh.metrics.failed)
	}
	if logs.String() != "" {
		t.Errorf("unexpected logs:\n%s", logs)
	}
	files, err := filepath.Glob(filepath.Join(dir, "certs", "*", "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("certificates issued by the CA: %q, %v", files, err)
	}
	cert, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shadow.example.com", "*.wildcard.example.com", string([]byte{8, 8, 4, 4})} {
		if !bytes.Contains(cert, []byte(name)) {
			t.Errorf("issued certificate doesn't include %q", name)
		}
	}
	if spki := parseLeaf(t, leaf).RawSubjectPublicKeyInfo; !bytes.Contains(cert, spki) {
		t.Error("issued certificate doesn't have the public key of the submitted one")
	}
	rec := httptest.NewRecorder()
	sh.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<tr><td>issued<td>1\n") {
		t.Errorf("home page: status %d, body:\n%s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	sh.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{
		`magnolia_shadow_issuances_total{result="issued"} 1`,
		`magnolia_shadow_issuance_duration_seconds_count 1`,
		`magnolia_shadow_acme_request_duration_seconds_count{endpoint="finalize",status="200"} 1`,
		`magnolia_shadow_identifiers_sum 3`,
		`magnolia_shadow_inflight_issuances 0`,
	} {
		if !strings.Contains(rec.Body.String(), want+"\n") {
			t.Errorf("metrics don't include %q", want)
		}
	}
}

func parseLeaf(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestKeys checks that each certificate has the public key of the submitted
// certificate, whatever the type of the key, if the profile of the CA allows
// that type.
func TestKeys(t *testing.T) {
	caAddr, dir := newTestCA(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"shadow.example.com"}

	var keys [][]byte
	for _, pub := range []crypto.PublicKey{&rsaKey.PublicKey, &p384Key.PublicKey} {
		sh, _ := newTestShadow(t, caAddr, 10)
		leaf := testRoot().issueFor(t, leafTemplate(names, nil), pub)
		addChain(t, sh, leaf)
		sh.Wait()
		if sh.metrics.issued != 1 || sh.metrics.failed != 0 {
			t.Fatalf("%T: issued %d and failed %d, want 1 and 0", pub, sh.metrics.issued, sh.metrics.failed)
		}
		keys = append(keys, parseLeaf(t, leaf).RawSubjectPublicKeyInfo)
	}
	files, err := filepath.Glob(filepath.Join(dir, "certs", "*", "*"))
	if err != nil || len(files) != len(keys) {
		t.Fatalf("certificates issued by the CA: %q, %v", files, err)
	}
	// The certificates are issued in order, and their files are named after
	// their index.
	for i, file := range files {
		cert, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(cert, keys[i]) {
			t.Errorf("%s doesn't have the public key of submitted certificate %d", file, i)
		}
	}

	sh, logs := newTestShadow(t, caAddr, 10)
	addChain(t, sh, testRoot().issueFor(t, leafTemplate(names, nil), &p224Key.PublicKey))
	sh.Wait()
	if n := sh.metrics.failures["badCSR"]; n != 1 || sh.metrics.issued != 0 {
		t.Errorf("P-224: failures = %v and issued = %d, want one badCSR", sh.metrics.failures, sh.metrics.issued)
	}
	if !strings.Contains(logs.String(), "ECDSA curve is not P-256 or P-384") {
		t.Errorf("logs don't include the reason:\n%s", logs)
	}
}

func TestFailures(t *testing.T) {
	caAddr, dir := newTestCA(t)

	t.Run("rejected by the CA", func(t *testing.T) {
		sh, logs := newTestShadow(t, caAddr, 10)
		addChain(t, sh, testLeaf(t, []string{"shadow.example.com", "shadow.invalid"}, nil))
		sh.Wait()
		if n := sh.metrics.failures["rejectedIdentifier"]; n != 1 || sh.metrics.issued != 0 {
			t.Errorf("failures = %v and issued = %d, want one rejectedIdentifier", sh.metrics.failures, sh.metrics.issued)
		}
		for _, want := range []string{"level=ERROR", "issuance failed", "result=rejectedIdentifier", "newOrder",
			"does not end in a public top-level domain", "serial=c0ffee", "shadow.invalid"} {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("logs don't include %q:\n%s", want, logs)
			}
		}
	})

	t.Run("too many in flight", func(t *testing.T) {
		sh, logs := newTestShadow(t, caAddr, 1)
		sh.inflight <- struct{}{}
		addChain(t, sh, testLeaf(t, []string{"shadow.example.com"}, nil))
		<-sh.inflight
		sh.Wait()
		if n := sh.metrics.failures["dropped"]; n != 1 || sh.metrics.issued != 0 {
			t.Errorf("failures = %v and issued = %d, want one dropped", sh.metrics.failures, sh.metrics.issued)
		}
		if !strings.Contains(logs.String(), "level=ERROR") {
			t.Errorf("failure was not logged:\n%s", logs)
		}
	})

	t.Run("CA unreachable", func(t *testing.T) {
		sh, logs := newTestShadow(t, caAddr, 10)
		l, err := net.Listen("tcp", "localhost:0")
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
		sh.client.hc = newHTTPClient(l.Addr().String())
		addChain(t, sh, testLeaf(t, []string{"shadow.example.com"}, nil))
		sh.Wait()
		if n := sh.metrics.failures["transport"]; n != 1 || sh.metrics.issued != 0 {
			t.Errorf("failures = %v and issued = %d, want one transport", sh.metrics.failures, sh.metrics.issued)
		}
		if !strings.Contains(logs.String(), "level=ERROR") {
			t.Errorf("failure was not logged:\n%s", logs)
		}
	})

	if files, _ := filepath.Glob(filepath.Join(dir, "certs", "*", "*")); len(files) != 0 {
		t.Errorf("the CA issued certificates: %q", files)
	}
}

// TestUnverified checks that chains that don't lead to a root, or of
// certificates that are not valid or not recent, still get an SCT, but are
// not shadowed.
func TestUnverified(t *testing.T) {
	caAddr, dir := newTestCA(t)
	names := []string{"shadow.example.com"}
	other := newTestIssuer("Other Root")
	// An issuer with the name of the test root, but not its key.
	impostor := &testIssuer{cert: new(*testRoot().cert), key: other.key}
	impostor.cert.PublicKey = &other.key.PublicKey
	edit := func(f func(*x509.Certificate)) *x509.Certificate {
		template := leafTemplate(names, nil)
		f(template)
		return template
	}
	for _, tt := range []struct {
		name  string
		chain [][]byte
		want  string
	}{
		{"not a certificate", [][]byte{[]byte("not a certificate")}, "reason=outer-not-der"},
		{"unknown root", [][]byte{other.issue(t, leafTemplate(names, nil))}, "reason=unknown-root"},
		{"unknown root in the chain", [][]byte{other.issue(t, leafTemplate(names, nil)), other.der}, "reason=unknown-root"},
		{"signed by another key", [][]byte{impostor.issue(t, leafTemplate(names, nil))}, "reason=bad-signature"},
		{"self-signed", [][]byte{func() []byte {
			template := leafTemplate(names, nil)
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			return der
		}()}, "reason=unknown-root"},
		{"not a server certificate", [][]byte{testRoot().issue(t, edit(func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}))}, "reason=eku"},
		{"expired", [][]byte{testRoot().issue(t, edit(func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(-90 * time.Minute)
			c.NotAfter = time.Now().Add(-time.Minute)
		}))}, "reason=validity"},
		{"issued more than an hour ago", [][]byte{testRoot().issue(t, edit(func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(-2*time.Hour - time.Minute)
		}))}, "reason=age"},
		{"not yet valid", [][]byte{testRoot().issue(t, edit(func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(time.Hour)
			c.NotAfter = time.Now().Add(2 * time.Hour)
		}))}, "reason=validity"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sh, logs := newTestShadow(t, caAddr, 10)
			addChain(t, sh, tt.chain...)
			sh.Wait()
			if n := sh.metrics.failures["unverified"]; n != 1 || sh.metrics.issued != 0 {
				t.Errorf("failures = %v and issued = %d, want one unverified", sh.metrics.failures, sh.metrics.issued)
			}
			for _, want := range []string{"level=ERROR", "failed to verify submitted chain", tt.want} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("logs don't include %q:\n%s", want, logs)
				}
			}
		})
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "certs", "*", "*")); len(files) != 0 {
		t.Errorf("the CA issued certificates: %q", files)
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

func TestAddChainRejected(t *testing.T) {
	caAddr, _ := newTestCA(t)
	sh, _ := newTestShadow(t, caAddr, 10)
	for _, body := range []string{``, `{}`, `{"chain":[]}`, `{"chain":[""]}`, `{"chain":["not base64"]}`, `{"chain":"AAAA"}`} {
		rec := httptest.NewRecorder()
		sh.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/ct/v1/add-chain", strings.NewReader(body)))
		if rec.Code != 400 {
			t.Errorf("add-chain with body %q: status %d, want 400", body, rec.Code)
		}
	}
	sh.Wait()
	if sh.metrics.issued != 0 || sh.metrics.failed != 0 {
		t.Errorf("issued %d and failed %d, want none", sh.metrics.issued, sh.metrics.failed)
	}
}

func TestSCTSignerReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	first, created, err := loadSCTSigner(path)
	if err != nil || !created {
		t.Fatalf("first load: created = %v, err = %v", created, err)
	}
	second, created, err := loadSCTSigner(path)
	if err != nil || created {
		t.Fatalf("second load: created = %v, err = %v", created, err)
	}
	if first.LogID() != second.LogID() || !first.key.Equal(second.key) {
		t.Error("the key changed across loads")
	}
}
