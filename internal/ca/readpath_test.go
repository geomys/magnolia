package ca_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/acmetest"
	"geomys.org/magnolia/internal/landmark"
	"geomys.org/magnolia/internal/lint"
	"geomys.org/magnolia/internal/mtc"
	"geomys.org/magnolia/internal/readpath"
	"golang.org/x/crypto/cryptobyte"
)

// readPathTest is a CA and the read path of its issuer, served by the same
// test server at their respective hosts.
type readPathTest struct {
	t      *testing.T
	dir    string // the local directory of the issuer
	rp     *readpath.ReadPath
	client *http.Client
	acme   *acmetest.Client
	lint   func(der []byte) error // lints a standalone certificate

	// The sequencer runs every period, counting from started.
	period  time.Duration
	started time.Time

	caVerifier       *torchwood.CosignatureVerifier
	evidenceVerifier *torchwood.CosignatureVerifier
}

// newReadPathTest must be called inside a synctest bubble.
func newReadPathTest(t *testing.T) *readPathTest {
	t.Helper()
	return newReadPathTestWithPeriod(t, testSequencingPeriod)
}

// newReadPathTestWithPeriod is like newReadPathTest, but the issuer sequences
// its logs every period.
func newReadPathTestWithPeriod(t *testing.T, period time.Duration) *readPathTest {
	t.Helper()
	dir := t.TempDir()
	config := newTestIssuerConfigIn(t, dir)
	config.SequencingPeriod = period
	started := time.Now()
	iss := startTestIssuer(t, config)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	rp, err := readpath.New(readpath.Config{
		CAID:             testCAID,
		ReadPrefix:       testReadPrefix,
		WritePrefix:      "https://magnolia.test/acme",
		NonceKey:         bytes.Repeat([]byte{42}, 32),
		Files:            root.FS(),
		CAVerifier:       config.Logs.IssuanceVerifiers[0],
		EvidenceVerifier: config.Logs.EvidenceVerifiers[0],
		NotBefore:        time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("magnolia.test/", newTestCAWithIssuer(t, iss))
	mux.Handle("read.magnolia.test/", rp.Handler())
	srv := httptest.NewTestServer(t, mux)
	return &readPathTest{
		t: t, dir: dir, rp: rp, client: srv.Client(),
		period: period, started: started,
		lint:             func(der []byte) error { return lintStandalone(t, config.Logs, der) },
		caVerifier:       config.Logs.IssuanceVerifiers[0],
		evidenceVerifier: config.Logs.EvidenceVerifiers[0],
		acme:             acmetest.NewClient(t, srv.Client(), directoryURL),
	}
}

// issue returns the certificate URL of a new certificate for names, once the
// sequencer runs. It waits until a minute before that to create the order,
// because an entry can't wait for more than an hour to be sequenced.
func (rt *readPathTest) issue(names ...string) string {
	rt.t.Helper()
	untilSequencing := rt.period - time.Since(rt.started)%rt.period
	time.Sleep(untilSequencing - time.Minute)
	_, finalizeURL := readyOrder(rt.t, rt.acme, names...)
	csr := rt.acme.CSR(rt.acme.Key("cert"), &x509.CertificateRequest{DNSNames: names})
	resp := finalize(rt.acme, finalizeURL, csr)
	if resp.StatusCode != 200 {
		rt.t.Fatalf("finalize: %d %s", resp.StatusCode, resp.Body)
	}
	return resp.JSON.(map[string]any)["certificate"].(string)
}

// do sends a request with no body, and optional header name and value pairs.
func (rt *readPathTest) do(method, url string, header ...string) (*http.Response, []byte) {
	rt.t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		rt.t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := rt.client.Do(req)
	if err != nil {
		rt.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		rt.t.Fatal(err)
	}
	return resp, body
}

// get is like do, but fails the test if the status is not want.
func (rt *readPathTest) get(want int, url string, header ...string) (*http.Response, []byte) {
	rt.t.Helper()
	resp, body := rt.do("GET", url, header...)
	if resp.StatusCode != want {
		rt.t.Fatalf("GET %s: got %d %s, want %d", url, resp.StatusCode, body, want)
	}
	return resp, body
}

func (rt *readPathTest) readFile(name string) []byte {
	rt.t.Helper()
	b, err := os.ReadFile(filepath.Join(rt.dir, filepath.FromSlash(name)))
	if err != nil {
		rt.t.Fatal(err)
	}
	return b
}

func (rt *readPathTest) writeFile(name string, data []byte) {
	rt.t.Helper()
	path := filepath.Join(rt.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		rt.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		rt.t.Fatal(err)
	}
}

// link returns the target of the Link header with the given relation.
func link(resp *http.Response, rel string) string {
	for _, l := range resp.Header.Values("Link") {
		if target, ok := strings.CutSuffix(l, `>;rel="`+rel+`"`); ok {
			return strings.TrimPrefix(target, "<")
		}
	}
	return ""
}

// decodeChain returns the contents of the PEM blocks of a response body, which
// must have the given types.
func decodeChain(t *testing.T, body []byte, types ...string) [][]byte {
	t.Helper()
	var blocks [][]byte
	for _, typ := range types {
		var b *pem.Block
		b, body = pem.Decode(body)
		if b == nil || b.Type != typ {
			t.Fatalf("expected a %s block", typ)
		}
		blocks = append(blocks, b.Bytes)
	}
	if len(body) != 0 {
		t.Fatalf("trailing data after the PEM blocks: %q", body)
	}
	return blocks
}

func TestReadPathCertificate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newReadPathTest(t)
		certURL := rt.issue("example.org", "www.example.org")

		// The certificate URL is a capability, so it works with a plain GET.
		resp, body := rt.get(200, certURL)
		if ct := resp.Header.Get("Content-Type"); ct != "application/pem-certificate-chain" {
			t.Errorf("Content-Type is %q", ct)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
			t.Errorf("Cache-Control is %q", cc)
		}
		if resp.Header.Get("Replay-Nonce") != "" {
			t.Error("cacheable response has a Replay-Nonce")
		}
		if link(resp, "index") != directoryURL {
			t.Errorf("missing index link: %q", resp.Header.Values("Link"))
		}
		der := decodeChain(t, body, "CERTIFICATE")[0]
		if err := rt.lint(der); err != nil {
			t.Error(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(cert.DNSNames, ","); got != "example.org,www.example.org" {
			t.Errorf("DNS names are %s", got)
		}
		if !cert.PublicKey.(*mldsa.PublicKey).Equal(rt.acme.Key("cert").Priv.Public()) {
			t.Error("public key doesn't match the CSR")
		}

		// The CA certificate is the issuer of the certificate.
		caResp, caBody := rt.get(200, testReadPrefix+"/ca.pem")
		if ct := caResp.Header.Get("Content-Type"); ct != "application/pem-certificate-chain" {
			t.Errorf("ca.pem Content-Type is %q", ct)
		}
		if cc := caResp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
			t.Errorf("ca.pem Cache-Control is %q", cc)
		}
		if !bytes.Equal(caBody, rt.rp.CACertificate()) {
			t.Error("ca.pem is not the CACertificate of the read path")
		}
		caCert, err := x509.ParseCertificate(decodeChain(t, caBody, "CERTIFICATE")[0])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(caCert.RawSubject, cert.RawIssuer) {
			t.Error("CA certificate subject is not the certificate issuer")
		}
		if !bytes.Equal(caCert.SubjectKeyId, cert.AuthorityKeyId) {
			t.Error("CA certificate subject key identifier is not the certificate authority key identifier")
		}
		if !rt.caVerifier.PublicKey().(*mldsa.PublicKey).Equal(caCert.PublicKey) {
			t.Error("CA certificate key is not the CA cosigner key")
		}

		// POST-as-GET works like GET, without verifying the JWS, and returns a
		// nonce that the CA accepts.
		resp, postBody := rt.do("POST", certURL, "Content-Type", "application/jose+json")
		if resp.StatusCode != 200 || !bytes.Equal(postBody, body) {
			t.Errorf("POST: got %d and a different body than GET", resp.StatusCode)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("POST Cache-Control is %q", cc)
		}
		nonce := resp.Header.Get("Replay-Nonce")
		if nonce == "" {
			t.Fatal("POST response has no Replay-Nonce")
		}
		account := rt.acme.Key("account")
		if resp := rt.acme.Do(&acmetest.Request{Method: "POST", URL: account.KID, Key: account,
			Protected: map[string]string{"nonce": `"` + nonce + `"`}}); resp.StatusCode != 200 {
			t.Errorf("CA rejected the read path nonce: %d %s", resp.StatusCode, resp.Body)
		}

		// The properties are only included on request.
		caID := mtc.MustParseTrustAnchorID(testCAID)
		resp, body = rt.get(200, certURL, "Accept", "application/pem-certificate-chain-with-properties")
		if ct := resp.Header.Get("Content-Type"); ct != "application/pem-certificate-chain-with-properties" {
			t.Errorf("Content-Type is %q", ct)
		}
		blocks := decodeChain(t, body, "CERTIFICATE PROPERTIES", "CERTIFICATE")
		if want, _ := mtc.StandaloneProperties(caID); !bytes.Equal(blocks[0], want) {
			t.Errorf("properties are %x, want %x", blocks[0], want)
		}
		if !bytes.Equal(blocks[1], der) {
			t.Error("certificate with properties doesn't match")
		}

		// Other tokens, indexes, and dates don't exist.
		date := cert.NotAfter.UTC().Format(time.DateOnly)
		token := strings.TrimPrefix(certURL[strings.LastIndex(certURL, "/")+1:], "1-")
		prefix := testReadPrefix + "/certificate/1/"
		for _, u := range []string{
			prefix + date + "/1-AAAAAAAA",
			prefix + date + "/2-" + token,
			prefix + date + "/01-" + token,
			prefix + date + "/1-" + strings.ToLower(token),
			prefix + "2000-01-01/1-" + token,
			prefix + "tomorrow/1-" + token,
			prefix + date + "/001-" + token,
		} {
			resp, body := rt.do("GET", u)
			if resp.StatusCode != 404 {
				t.Errorf("GET %s: got %d %s, want 404", u, resp.StatusCode, body)
			}
		}
		resp, _ = rt.get(404, prefix+date+"/1-AAAAAAAA")
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("404 Content-Type is %q", ct)
		}
	})
}

func TestReadPathCertificateExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Empty pools are sequenced too, and the test runs for days.
		rt := newReadPathTestWithPeriod(t, 12*time.Hour)
		certURL := rt.issue("example.org")
		_, body := rt.get(200, certURL)
		cert, err := x509.ParseCertificate(decodeChain(t, body, "CERTIFICATE")[0])
		if err != nil {
			t.Fatal(err)
		}

		// The certificate expires on the date in its URL, and is served until
		// the end of that day.
		midnight := cert.NotAfter.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1)
		if date := midnight.AddDate(0, 0, -1).Format(time.DateOnly); !strings.Contains(certURL, "/"+date+"/") {
			t.Fatalf("certificate URL %s doesn't have date %s", certURL, date)
		}
		time.Sleep(time.Until(midnight) - time.Second)
		rt.get(200, certURL)
		time.Sleep(time.Second)
		resp, _ := rt.get(404, certURL)
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("404 Content-Type is %q", ct)
		}
		if resp, body := rt.do("POST", certURL, "Content-Type", "application/jose+json"); resp.StatusCode != 404 {
			t.Errorf("POST: got %d %s, want 404", resp.StatusCode, body)
		}

		// The files of the certificate, which has index 1, are still there.
		date, id, _ := strings.Cut(strings.TrimPrefix(certURL, testReadPrefix+"/certificate/1/"), "/")
		rt.readFile("certs/" + date + "/00" + id)
	})
}

func TestReadPathLogs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newReadPathTest(t)
		certURL := rt.issue("example.org")
		token := certURL[strings.LastIndex(certURL, "-")+1:]

		for _, tt := range []struct {
			path, file  string
			contentType string
			immutable   bool
			gzip        bool
		}{
			{"/log/1/checkpoint", "issuance/checkpoint", "text/plain; charset=utf-8", false, false},
			{"/evidence/1/checkpoint", "evidence/checkpoint", "text/plain; charset=utf-8", false, false},
			{"/log/1/tile/0/000.p/2", "issuance/tile/0/000.p/2", "application/octet-stream", true, false},
			{"/evidence/1/tile/0/000.p/2", "evidence/tile/0/000.p/2", "application/octet-stream", true, false},
			{"/log/1/tile/entries/000.p/2", "issuance/tile/entries/000.p/2", "application/octet-stream", true, true},
			{"/evidence/1/tile/entries/000.p/2", "evidence/tile/entries/000.p/2", "application/octet-stream", true, true},
			{"/log/1/subtrees/001-2", "subtrees/001-2", "application/octet-stream", true, false},
		} {
			// Setting Accept-Encoding stops the client from decompressing.
			resp, body := rt.get(200, testReadPrefix+tt.path, "Accept-Encoding", "identity")
			if ct := resp.Header.Get("Content-Type"); ct != tt.contentType {
				t.Errorf("%s: Content-Type is %q, want %q", tt.path, ct, tt.contentType)
			}
			if cc := resp.Header.Get("Cache-Control"); strings.Contains(cc, "immutable") != tt.immutable || cc == "" {
				t.Errorf("%s: Cache-Control is %q", tt.path, cc)
			}
			if ce := resp.Header.Get("Content-Encoding"); (ce == "gzip") != tt.gzip {
				t.Errorf("%s: Content-Encoding is %q", tt.path, ce)
			}
			if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
				t.Errorf("%s: missing Access-Control-Allow-Origin", tt.path)
			}
			if !bytes.Equal(body, rt.readFile(tt.file)) {
				t.Errorf("%s: body doesn't match %s", tt.path, tt.file)
			}
		}

		// Only the documented URLs are served: no directories, no certificate
		// files, no staging bundles, and no other methods.
		date := certURL[len(testReadPrefix+"/certificate/1/"):][:len(time.DateOnly)]
		rt.readFile("certs/" + date + "/001-" + token)
		for _, path := range []string{
			"",
			"/",
			"/log",
			"/log/1",
			"/log/1/tile",
			"/log/1/tile/",
			"/log/1/tile/0",
			"/log/1/tile/entries",
			"/log/1/tile/0/001",
			"/log/1/tile/0%2F000.p%2F2%2F",
			"/log/1/subtrees",
			"/log/2/checkpoint",
			"/log/checkpoint",
			"/issuance/checkpoint",
			"/evidence/1/subtrees/001-2",
			"/certs/" + date + "/001-" + token,
			"/certificate/1/" + date,
			"/subtrees/001-2",
			"/staging",
		} {
			resp, body := rt.do("GET", testReadPrefix+path)
			if resp.StatusCode != 404 {
				t.Errorf("GET %s: got %d %s, want 404", path, resp.StatusCode, body)
			}
		}
		if resp, _ := rt.do("POST", testReadPrefix+"/log/1/checkpoint"); resp.StatusCode != 405 {
			t.Errorf("POST checkpoint: got %d, want 405", resp.StatusCode)
		}
		if resp, body := rt.do("HEAD", testReadPrefix+"/log/1/checkpoint"); resp.StatusCode != 200 || len(body) != 0 {
			t.Errorf("HEAD checkpoint: got %d and %d bytes", resp.StatusCode, len(body))
		}
	})
}

func TestReadPathHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newReadPathTest(t)
		if err := rt.rp.CheckHealth(time.Minute); err != nil {
			t.Error(err)
		}
		// Empty pools are sequenced too, so the checkpoint stays fresh.
		time.Sleep(3 * testSequencingPeriod)
		synctest.Wait()
		if err := rt.rp.CheckHealth(testSequencingPeriod + time.Minute); err != nil {
			t.Error(err)
		}
		time.Sleep(10 * time.Second)
		if err := rt.rp.CheckHealth(5 * time.Second); err == nil {
			t.Error("stale checkpoint is healthy")
		}

		// Each checkpoint must be signed by its log.
		issuance, evidence := rt.readFile("issuance/checkpoint"), rt.readFile("evidence/checkpoint")
		rt.writeFile("issuance/checkpoint", evidence)
		if err := rt.rp.CheckHealth(testSequencingPeriod + time.Minute); err == nil || !strings.Contains(err.Error(), "issuance log") {
			t.Errorf("evidence checkpoint as the issuance checkpoint: got %v", err)
		}
		rt.writeFile("issuance/checkpoint", issuance)
		if err := rt.rp.CheckHealth(testSequencingPeriod + time.Minute); err != nil {
			t.Error(err)
		}
		rt.writeFile("evidence/checkpoint", issuance)
		if err := rt.rp.CheckHealth(testSequencingPeriod + time.Minute); err == nil || !strings.Contains(err.Error(), "evidence log") {
			t.Errorf("issuance checkpoint as the evidence checkpoint: got %v", err)
		}
	})
}

// lintLandmark lints a landmark-relative certificate of the landmark of s
// with the given number. It computes the hashes of the landmark subtrees from
// the tiles of the issuance log, and checks the tiles against the checkpoint
// of the log.
func (rt *readPathTest) lintLandmark(der []byte, s landmark.Sequence, number int64) error {
	rt.t.Helper()
	tree, _ := rt.checkpoint()
	tiles, err := torchwood.NewTileFS(os.DirFS(filepath.Join(rt.dir, "issuance")))
	if err != nil {
		rt.t.Fatal(err)
	}
	hashes := torchwood.TileHashReaderWithContext(rt.t.Context(), tree, tiles)

	i := slices.IndexFunc(s, func(l landmark.Landmark) bool { return l.Number == number })
	if i < 0 || i == len(s)-1 {
		rt.t.Fatalf("landmark %d or the one before it is not in the sequence", number)
	}
	leftStart, mid, err := torchwood.CoverInterval(s[i+1].TreeSize, s[i].TreeSize)
	if err != nil {
		rt.t.Fatal(err)
	}
	subtrees := [2]lint.Subtree{{Start: leftStart, End: mid}, {Start: mid, End: s[i].TreeSize}}
	for j := range subtrees {
		subtrees[j].Hash, err = torchwood.SubtreeHash(subtrees[j].Start, subtrees[j].End, hashes)
		if err != nil {
			rt.t.Fatal(err)
		}
	}
	linter, err := lint.New()
	if err != nil {
		rt.t.Fatal(err)
	}
	return linter.Landmark(der, subtrees)
}

func TestReadPathLandmark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newReadPathTest(t)
		first := rt.issue("first.example")

		// The standalone certificate links to the landmark-relative one.
		resp, body := rt.get(200, first)
		standalone, err := x509.ParseCertificate(decodeChain(t, body, "CERTIFICATE")[0])
		if err != nil {
			t.Fatal(err)
		}
		firstLandmark := link(resp, "acme-optional-alternate")
		if firstLandmark != first+"/landmark" {
			t.Fatalf("acme-optional-alternate link is %q", firstLandmark)
		}
		if got := resp.Header.Get("Access-Control-Expose-Headers"); got != "Link, Retry-After" {
			t.Errorf("standalone Access-Control-Expose-Headers is %q", got)
		}

		// Until a landmark covers the certificate, the response is a 202.
		// Its Retry-After is the next time that is five minutes into an hour.
		// The landmarker runs at the start of the hour, and its run might not
		// be over in the first five minutes.
		hour := time.Now().Truncate(time.Hour).Add(2 * time.Hour)
		for _, tt := range []struct{ at, want time.Duration }{
			{-time.Minute, 5 * time.Minute},
			{0, 5 * time.Minute},
			{time.Minute, 5 * time.Minute},
			{5*time.Minute - time.Second, 5 * time.Minute},
			{5 * time.Minute, 65 * time.Minute},
			{6 * time.Minute, 65 * time.Minute},
		} {
			time.Sleep(time.Until(hour.Add(tt.at)))
			resp, body = rt.get(202, firstLandmark)
			if got := resp.Header.Get("Access-Control-Expose-Headers"); got != "Link, Retry-After" {
				t.Errorf("202 Access-Control-Expose-Headers is %q", got)
			}
			seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
			if err != nil {
				t.Fatalf("Retry-After is %q", resp.Header.Get("Retry-After"))
			}
			retry := time.Now().Add(time.Duration(seconds) * time.Second)
			if want := hour.Add(tt.want); retry.Before(want) || retry.After(want.Add(time.Second)) {
				t.Errorf("%v into the hour: Retry-After is at %v, want %v", tt.at, retry, want)
			}
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("202 Cache-Control is %q", cc)
		}
		if len(body) != 0 {
			t.Errorf("202 body is %q", body)
		}
		resp, _ = rt.do("POST", firstLandmark, "Content-Type", "application/jose+json")
		if resp.StatusCode != 202 || resp.Header.Get("Replay-Nonce") == "" || resp.Header.Get("Retry-After") == "" {
			t.Errorf("POST: got %d, Replay-Nonce %q, Retry-After %q", resp.StatusCode,
				resp.Header.Get("Replay-Nonce"), resp.Header.Get("Retry-After"))
		}

		// The first landmark covers the null entry and the certificate, and
		// expires after the certificate.
		s, _ := rt.allocate()
		if len(s) != 2 || s[0].Number != 1 || s[0].TreeSize != 2 {
			t.Fatalf("landmarks are %+v", s)
		}
		if s[0].Expiry.Before(standalone.NotAfter) {
			t.Errorf("landmark expires at %v, before the certificate at %v", s[0].Expiry, standalone.NotAfter)
		}
		if max := time.Now().Add(mtc.ValidityPeriod); s[0].Expiry.After(max) {
			t.Errorf("landmark expires at %v, after %v", s[0].Expiry, max)
		}

		// The landmarks file is served as it is.
		resp, body = rt.get(200, testReadPrefix+"/log/1/landmarks")
		if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
			t.Errorf("landmarks Content-Type is %q", ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("landmarks Cache-Control is %q", cc)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Error("landmarks: missing Access-Control-Allow-Origin")
		}
		if !bytes.Equal(body, rt.readFile("landmarks")) || !bytes.Equal(body, s.Bytes()) {
			t.Errorf("landmarks are %q, the file is %q, and the sequence is %q", body, rt.readFile("landmarks"), s.Bytes())
		}

		// The landmark-relative certificate has the TBSCertificate of the
		// standalone one, and no cosignatures.
		resp, body = rt.get(200, firstLandmark)
		if ct := resp.Header.Get("Content-Type"); ct != "application/pem-certificate-chain" {
			t.Errorf("Content-Type is %q", ct)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
			t.Errorf("Cache-Control is %q", cc)
		}
		if link(resp, "index") != directoryURL {
			t.Errorf("missing index link: %q", resp.Header.Values("Link"))
		}
		if l := link(resp, "acme-optional-alternate"); l != "" {
			t.Errorf("landmark-relative certificate has an alternate: %q", l)
		}
		der := decodeChain(t, body, "CERTIFICATE")[0]
		if err := rt.lintLandmark(der, s, 1); err != nil {
			t.Error(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cert.RawTBSCertificate, standalone.RawTBSCertificate) {
			t.Error("the TBSCertificate is not the one of the standalone certificate")
		}
		if len(der) >= len(standalone.Raw) {
			t.Errorf("landmark-relative certificate is %d bytes, and the standalone one %d", len(der), len(standalone.Raw))
		}

		// POST-as-GET works like GET.
		resp, postBody := rt.do("POST", firstLandmark, "Content-Type", "application/jose+json")
		if resp.StatusCode != 200 || !bytes.Equal(postBody, body) {
			t.Errorf("POST: got %d and a different body than GET", resp.StatusCode)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("POST Cache-Control is %q", cc)
		}
		if resp.Header.Get("Replay-Nonce") == "" {
			t.Error("POST response has no Replay-Nonce")
		}

		// The properties name the landmark.
		caID := mtc.MustParseTrustAnchorID(testCAID)
		resp, body = rt.get(200, firstLandmark, "Accept", "application/pem-certificate-chain-with-properties")
		if ct := resp.Header.Get("Content-Type"); ct != "application/pem-certificate-chain-with-properties" {
			t.Errorf("Content-Type is %q", ct)
		}
		blocks := decodeChain(t, body, "CERTIFICATE PROPERTIES", "CERTIFICATE")
		if want, _ := mtc.LandmarkProperties(caID, 1); !bytes.Equal(blocks[0], want) {
			t.Errorf("properties are %x, want %x", blocks[0], want)
		}
		if !bytes.Equal(blocks[1], der) {
			t.Error("certificate with properties doesn't match")
		}

		// A run of the landmarker with no new entries changes nothing.
		if again, _ := rt.allocate(); !bytes.Equal(again.Bytes(), s.Bytes()) {
			t.Errorf("landmarks changed from %q to %q with no new entries", s.Bytes(), again.Bytes())
		}

		// The next landmark covers the certificates since the first, with two
		// subtrees. The certificates of the first landmark don't change.
		var urls []string
		for _, name := range []string{"a.example", "b.example", "c.example", "d.example", "e.example"} {
			u := rt.issue(name) + "/landmark"
			rt.get(202, u)
			urls = append(urls, u)
		}
		s, _ = rt.allocate()
		if len(s) != 3 || s[0].Number != 2 || s[0].TreeSize != 7 || s[1].Number != 1 {
			t.Fatalf("landmarks are %+v", s)
		}
		ends := make(map[uint64]bool)
		for _, u := range urls {
			_, body := rt.get(200, u, "Accept", "application/pem-certificate-chain-with-properties")
			blocks := decodeChain(t, body, "CERTIFICATE PROPERTIES", "CERTIFICATE")
			if want, _ := mtc.LandmarkProperties(caID, 2); !bytes.Equal(blocks[0], want) {
				t.Errorf("%s: properties are %x, want %x", u, blocks[0], want)
			}
			if err := rt.lintLandmark(blocks[1], s, 2); err != nil {
				t.Errorf("%s: %v", u, err)
			}
			ends[proofEnd(t, blocks[1])] = true
		}
		if len(ends) != 2 {
			t.Errorf("the certificates of landmark 2 are in the subtrees that end at %v, want two subtrees", ends)
		}
		_, body = rt.get(200, firstLandmark)
		if !bytes.Equal(decodeChain(t, body, "CERTIFICATE")[0], der) {
			t.Error("the certificate of the first landmark changed")
		}

		// Other tokens and indexes don't exist, with or without a landmark.
		date := cert.NotAfter.UTC().Format(time.DateOnly)
		prefix := testReadPrefix + "/certificate/1/" + date
		for _, u := range []string{
			prefix + "/1-AAAAAAAA/landmark",
			prefix + "/9-AAAAAAAA/landmark",
			firstLandmark + "/",
			firstLandmark + "/landmark",
			strings.Replace(firstLandmark, date, "2000-01-01", 1),
		} {
			resp, body := rt.do("GET", u)
			if resp.StatusCode != 404 {
				t.Errorf("GET %s: got %d %s, want 404", u, resp.StatusCode, body)
			}
		}

		// Once a landmark is not in the file anymore, its certificates
		// expired, and they are not served.
		rt.writeFile("landmarks", []byte("2\n7 "+strconv.FormatInt(s[0].Expiry.Unix(), 10)+"\n"))
		rt.get(404, firstLandmark)
		rt.get(404, urls[0])
		rt.get(200, first)

		// Without the file, the landmarks of the log are lost. The read path
		// reports an error, and doesn't answer as if the log had no landmarks.
		if err := os.Remove(filepath.Join(rt.dir, "landmarks")); err != nil {
			t.Fatal(err)
		}
		rt.get(500, firstLandmark)
		rt.get(404, testReadPrefix+"/log/1/landmarks")
		rt.get(200, first)
	})
}

// proofEnd returns the end of the subtree of the MTCProof of a certificate.
func proofEnd(t *testing.T, der []byte) uint64 {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	s := cryptobyte.String(cert.Signature)
	var start, end uint64
	if !s.Skip(2) || !s.ReadUint48(&start) || !s.ReadUint48(&end) {
		t.Fatal("malformed MTCProof")
	}
	return end
}
