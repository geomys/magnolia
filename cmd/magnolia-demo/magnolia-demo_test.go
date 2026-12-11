package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"geomys.org/magnolia/internal/mtc"
	"golang.org/x/crypto/cryptobyte"
)

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPatternContains runs the test vectors of
// draft-ietf-tls-trust-anchor-ids-08, Appendix B.
func TestPatternContains(t *testing.T) {
	for _, tt := range []struct {
		pattern string
		ids     []string
		want    bool
	}{
		{"81fd5981fd597b8348861580", []string{
			"81fd597b8615",
			"81fd59822c8704",
			"81fd598348868d1f",
			"81fd59834881ffffffffffffffff7f",
			"81fd59834882808080808080808000",
		}, true},
		{"81fd5981fd597b8348861580", []string{
			"81fd597b",
			"81fd597b861500",
			"81fd5a7b8615",
			"81fd5983748615",
			"81fd597b853c",
			"8081fd597b8615",
			"81fd597b8695",
			"",
		}, false},
		{"81fd5981fd598280808080808080800182808080808080808003", []string{
			"81fd5982808080808080808001",
			"81fd5982808080808080808002",
			"81fd5982808080808080808003",
		}, true},
		{"81fd5981fd598280808080808080800182808080808080808003", []string{
			"81fd5902",
			"81fd5982808080808080808000",
			"81fd5982808080808080808004",
		}, false},
		{"81fd59", []string{"81fd59"}, false},
		{"81fd", []string{"81fd59"}, false},
		{"81fd5981ffff", []string{"81fd59"}, false},
		{"8042", []string{"00"}, false},
	} {
		for _, id := range tt.ids {
			if got := patternContains(decodeHex(t, tt.pattern), decodeHex(t, id)); got != tt.want {
				t.Errorf("patternContains(%s, %s) = %v, want %v", tt.pattern, id, got, tt.want)
			}
		}
	}
}

func TestStrings(t *testing.T) {
	for id, want := range map[string]string{
		"81fd5901":                       "32473.1",
		"8485 4c81 0001":                 "66252.128.1",
		"81fd59834881ffffffffffffffff7f": "32473.456.18446744073709551615",
		"81fd59834882808080808080808000": "32473.456.18446744073709551616",
		"81fd":                           "0x81fd",
	} {
		id = strings.ReplaceAll(id, " ", "")
		if got := idString(decodeHex(t, id)); got != want {
			t.Errorf("idString(%s) = %q, want %q", id, got, want)
		}
	}
	for pattern, want := range map[string]string{
		"81fd5981fd597b8348861580":       "32473.{123-456}.{789-}",
		"84854c84854c8100810001010202":   "66252.128.1.2",
		"84854c84854c810081000101020200": "0x84854c84854c810081000101020200",
	} {
		if got := patternString(decodeHex(t, pattern)); got != want {
			t.Errorf("patternString(%s) = %q, want %q", pattern, got, want)
		}
	}
}

// testClientHello returns the bytes of a connection that starts with a
// ClientHello with a server_name extension and, if trustAnchors is not nil,
// a trust_anchors extension. The ClientHello is split in records of at most
// recordSize bytes.
func testClientHello(t *testing.T, trustAnchors [][]byte, recordSize int) []byte {
	t.Helper()
	b := cryptobyte.NewBuilder(nil)
	b.AddUint8(1) // ClientHello
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tls.VersionTLS12)
		b.AddBytes(make([]byte, 32))
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, 32)) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(tls.TLS_AES_128_GCM_SHA256) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0) // server_name
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("demo.example.com")) })
				})
			})
			if trustAnchors == nil {
				return
			}
			b.AddUint16(extensionTrustAnchors)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, id := range trustAnchors {
						b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(id) })
					}
				})
			})
		})
	})
	msg, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var conn []byte
	for fragment := range slices.Chunk(msg, recordSize) {
		conn = append(conn, 22, 3, 1, byte(len(fragment)>>8), byte(len(fragment)))
		conn = append(conn, fragment...)
	}
	// The start of a record that is not part of the ClientHello.
	return append(conn, 20, 3, 3)
}

func TestRequestedTrustAnchors(t *testing.T) {
	testing1 := mtc.MustParseTrustAnchorID("66252.128.1").Bytes()
	group := mtc.MustParseTrustAnchorID("66252.128.1.2.1.42").Bytes()
	for _, tt := range []struct {
		name         string
		trustAnchors [][]byte
		recordSize   int
		sent         bool
	}{
		{"not sent", nil, 16384, false},
		{"empty", [][]byte{}, 16384, true},
		{"two IDs", [][]byte{testing1, group}, 16384, true},
		{"two IDs in small records", [][]byte{testing1, group}, 7, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hello, err := clientHello(testClientHello(t, tt.trustAnchors, tt.recordSize))
			if err != nil {
				t.Fatal(err)
			}
			ids, sent, err := requestedTrustAnchors(hello)
			if err != nil {
				t.Fatal(err)
			}
			if sent != tt.sent {
				t.Errorf("sent = %v, want %v", sent, tt.sent)
			}
			if !slices.EqualFunc(ids, tt.trustAnchors, slices.Equal) {
				t.Errorf("requested trust anchors = %x, want %x", ids, tt.trustAnchors)
			}
		})
	}

	conn := testClientHello(t, [][]byte{testing1}, 16384)
	if _, err := clientHello(conn[:len(conn)-10]); err == nil {
		t.Error("clientHello accepted a truncated ClientHello")
	}
	if _, err := clientHello([]byte{23, 3, 3, 0, 1, 0}); err == nil {
		t.Error("clientHello accepted an application data record")
	}
}

// selfSigned returns a self-signed certificate for demo.example.com.
func selfSigned(t *testing.T, issuer string, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: issuer},
		DNSNames:     []string{"demo.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// testExchange is an exchange and the read path of its CA, 66252.128.1. Every
// exchange issues a certificate with the next number.
type testExchange struct {
	mu sync.Mutex
	// certificates are the certificates issued so far. Certificate n is at
	// /certificate/n, and its landmark-relative certificate is at
	// /certificate/n/landmark.
	certificates [][]byte
	// landmarks is the number of landmarks. Landmark n covers certificate n
	// alone, and the others get a 202 with retryAfter.
	landmarks  int
	retryAfter string
	// other is served as the landmark-relative certificate of every
	// certificate, if it is not nil.
	other []byte
	// requests is the number of requests for landmark-relative certificates.
	requests int
}

// newTestDemo returns a demo with a self-signed classical certificate, and
// the exchange it got its first Merkle Tree Certificate from. The exchange
// issues self-signed certificates.
func newTestDemo(t *testing.T) (*demo, *testExchange) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalDER := selfSigned(t, "Classical Test CA", key)
	classical := pemCertificate(classicalDER)
	caID := mtc.MustParseTrustAnchorID("66252.128.1")

	ex := &testExchange{retryAfter: "600"}
	respond := func(w http.ResponseWriter, r *http.Request, properties, der []byte) {
		if r.Header.Get("Accept") != propertiesType {
			t.Errorf("certificate request has Accept %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", propertiesType)
		w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties}))
		w.Write(pemCertificate(der))
	}
	certificate := func(r *http.Request) (n int, der []byte) {
		n, _ = strconv.Atoi(r.PathValue("n"))
		if n < 1 || n > len(ex.certificates) {
			t.Fatalf("request for certificate %q", r.PathValue("n"))
		}
		return n, ex.certificates[n-1]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /exchange", func(w http.ResponseWriter, r *http.Request) {
		ex.mu.Lock()
		defer ex.mu.Unlock()
		if body, _ := io.ReadAll(r.Body); string(body) != string(classical) {
			t.Errorf("exchange request body is not the classical chain")
		}
		ex.certificates = append(ex.certificates, selfSigned(t, "Merkle Tree Test CA", key))
		http.Redirect(w, r, fmt.Sprintf("/certificate/%d", len(ex.certificates)), http.StatusSeeOther)
	})
	mux.HandleFunc("GET /certificate/{n}", func(w http.ResponseWriter, r *http.Request) {
		ex.mu.Lock()
		defer ex.mu.Unlock()
		n, der := certificate(r)
		properties, err := mtc.StandaloneProperties(caID)
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Add("Link", `<https://acme.example.com/directory>;rel="index"`)
		w.Header().Add("Link", fmt.Sprintf(`</certificate/%d/landmark>;rel="acme-optional-alternate"`, n))
		respond(w, r, properties, der)
	})
	mux.HandleFunc("GET /certificate/{n}/landmark", func(w http.ResponseWriter, r *http.Request) {
		ex.mu.Lock()
		defer ex.mu.Unlock()
		ex.requests++
		n, der := certificate(r)
		if n > ex.landmarks {
			w.Header().Set("Retry-After", ex.retryAfter)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		properties, err := mtc.LandmarkProperties(caID, int64(n))
		if err != nil {
			t.Fatal(err)
		}
		if ex.other != nil {
			der = ex.other
		}
		respond(w, r, properties, der)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	d := &demo{
		logger:      slog.New(slog.NewTextHandler(t.Output(), nil)),
		exchangeURL: server.URL + "/exchange",
		client:      server.Client(),
		classical: func() (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{classicalDER}, PrivateKey: key}, nil
		},
	}
	if err := d.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return d, ex
}

func TestChoose(t *testing.T) {
	d, _ := newTestDemo(t)
	c := d.credentials.Load()
	if len(c.exchanges) != 1 {
		t.Fatal("the exchange failed")
	}
	standalone := c.exchanges[0].standalone
	if got := idString(standalone.id); got != "66252.128.1" {
		t.Errorf("trust anchor ID = %s", got)
	}
	if len(standalone.patterns) != 1 || patternString(standalone.patterns[0]) != "66252.128.1.2.{0-}.{0-}" {
		t.Errorf("trust anchor group patterns = %x", standalone.patterns)
	}

	id := func(s string) []byte { return mtc.MustParseTrustAnchorID(s).Bytes() }
	tls13 := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12}}
	tls12 := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS12}}
	for _, tt := range []struct {
		name      string
		hello     *tls.ClientHelloInfo
		sent      bool
		requested [][]byte
		want      *mtcCertificate
		reason    string
	}{
		{"not sent", tls13, false, nil, nil, "no trust_anchors extension"},
		{"empty", tls13, true, nil, nil, "is empty"},
		{"CA ID", tls13, true, [][]byte{id("32473.1"), id("66252.128.1")}, standalone, "66252.128.1, the trust anchor ID of the standalone certificate"},
		{"landmark group", tls13, true, [][]byte{id("66252.128.1.2.1.42")}, standalone, "66252.128.1.2.1.42, which is in the trust anchor groups 66252.128.1.2.{0-}.{0-} of the standalone certificate"},
		{"other CA", tls13, true, [][]byte{id("66252.128.2"), id("66252.128.2.2.1.42")}, nil, "none of the 2 requested"},
		{"landmark", tls13, true, [][]byte{id("66252.128.1.1.1.42")}, nil, "none of the 1 requested"},
		{"TLS 1.2", tls12, true, [][]byte{id("66252.128.1")}, nil, "TLS 1.3"},
	} {
		got, reason := choose(c, time.Now(), tt.hello, tt.sent, tt.requested)
		if got != tt.want || !strings.Contains(reason, tt.reason) {
			t.Errorf("%s: choose = %v, %q, want %v, %q", tt.name, got, reason, tt.want, tt.reason)
		}
		if strings.Contains(reason, "landmark-relative") {
			t.Errorf("%s: the reason is about a landmark-relative certificate the server doesn't have: %q", tt.name, reason)
		}
	}

	if got, reason := choose(c, standalone.certificate.Leaf.NotAfter.Add(time.Second), tls13, true, [][]byte{id("66252.128.1")}); got != nil {
		t.Errorf("choose picked an expired certificate: %q", reason)
	}
	if got, reason := choose(&credentials{classical: c.classical}, time.Now(), tls13, true, [][]byte{id("66252.128.1")}); got != nil {
		t.Errorf("choose picked a missing certificate: %q", reason)
	}
}

// update replaces the exchanges of d with copies that f modified.
func update(d *demo, f func(e *exchanged)) {
	old := d.credentials.Load()
	c := &credentials{classical: old.classical}
	for _, e := range old.exchanges {
		e := *e
		f(&e)
		c.exchanges = append(c.exchanges, &e)
	}
	d.credentials.Store(c)
}

// TestLandmark follows the certificates of a server through three exchanges.
func TestLandmark(t *testing.T) {
	d, ex := newTestDemo(t)
	refresh := func() *credentials {
		t.Helper()
		if err := d.refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		return d.credentials.Load()
	}
	// due makes the landmark-relative certificates that the server doesn't
	// have due to be fetched.
	due := func() { update(d, func(e *exchanged) { e.landmarkRetry = time.Now() }) }
	// exchangeAgain makes the latest exchange old enough to be replaced.
	exchangeAgain := func() { update(d, func(e *exchanged) { e.at = e.at.Add(-exchangeInterval) }) }
	set := func(f func()) {
		ex.mu.Lock()
		defer ex.mu.Unlock()
		f()
	}
	requests := func() int {
		ex.mu.Lock()
		defer ex.mu.Unlock()
		return ex.requests
	}
	id := func(s string) []byte { return mtc.MustParseTrustAnchorID(s).Bytes() }
	hello := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}}
	expect := func(c *credentials, requested string, want *mtcCertificate, reason string) {
		t.Helper()
		got, r := choose(c, time.Now(), hello, true, [][]byte{id(requested)})
		if got != want || !strings.Contains(r, reason) {
			t.Errorf("a client that requested %s got %+v, %q, want %+v, %q", requested, got, r, want, reason)
		}
	}
	retryIn := func(e *exchanged, want time.Duration) {
		t.Helper()
		if in := time.Until(e.landmarkRetry); in < want-time.Minute || in > want {
			t.Errorf("the next try is in %v, want %v", in, want)
		}
	}

	// The exchange links to the landmark-relative certificate, which is not
	// available yet. The server asks for it once, and comes back when the
	// CA says to.
	c := d.credentials.Load()
	first := c.exchanges[0]
	if want := strings.TrimSuffix(d.exchangeURL, "/exchange") + "/certificate/1/landmark"; first.landmarkURL != want {
		t.Fatalf("the landmark-relative certificate is at %q, want %q", first.landmarkURL, want)
	}
	if first.landmark != nil || requests() != 1 {
		t.Fatalf("the server has a landmark-relative certificate after %d requests", requests())
	}
	retryIn(first, 10*time.Minute)
	if next, ok := c.nextLandmark(time.Now()); !ok || !next.Equal(first.landmarkRetry) {
		t.Errorf("the next fetch is at %v, %v, want %v", next, ok, first.landmarkRetry)
	}
	if c = refresh(); c.exchanges[0].landmark != nil || requests() != 1 {
		t.Errorf("the server asked again before the retry time: %d requests", requests())
	}
	expect(c, "66252.128.1.2.1.1", c.exchanges[0].standalone, "of the standalone certificate")

	// The Retry-After has bounds, and the server tries later if it can't
	// parse it.
	for retryAfter, want := range map[string]time.Duration{
		"5":      minLandmarkRetry,
		"999999": maxLandmarkRetry,
		"soon":   retryInterval,
	} {
		set(func() { ex.retryAfter = retryAfter })
		due()
		retryIn(refresh().exchanges[0], want)
	}

	// A certificate that is not the standalone one with another proof is
	// rejected.
	set(func() {
		ex.landmarks, ex.other = 1, selfSigned(t, "Other Test CA", d.credentials.Load().classical.PrivateKey.(*ecdsa.PrivateKey))
	})
	due()
	if c = refresh(); c.exchanges[0].landmark != nil {
		t.Error("the server accepted another certificate as the landmark-relative one")
	}
	retryIn(c.exchanges[0], retryInterval)

	// Once a landmark covers the certificate, the server fetches the
	// landmark-relative certificate, and prefers it for the clients that
	// have the landmark.
	set(func() { ex.other = nil })
	due()
	c = refresh()
	first = c.exchanges[0]
	if first.landmark == nil {
		t.Fatal("the server didn't fetch the landmark-relative certificate")
	}
	if got := idString(first.landmark.id); got != "66252.128.1.1.1.1" {
		t.Errorf("landmark-relative trust anchor ID = %s", got)
	}
	if len(first.landmark.patterns) != 1 || patternString(first.landmark.patterns[0]) != "66252.128.1.2.1.{1-}" {
		t.Errorf("landmark-relative trust anchor group patterns = %x", first.landmark.patterns)
	}
	if !first.landmark.landmark || first.landmark.url != first.landmarkURL {
		t.Errorf("landmark-relative certificate = %+v", first.landmark)
	}
	if _, ok := c.nextLandmark(time.Now()); ok {
		t.Error("the server still has a landmark-relative certificate to fetch")
	}
	before := requests()
	if refresh(); requests() != before {
		t.Error("the server asked for a landmark-relative certificate it has")
	}
	expect(c, "66252.128.1.2.1.1", first.landmark, "66252.128.1.2.1.{1-} of the landmark-relative certificate")
	expect(c, "66252.128.1.2.1.7", first.landmark, "of the landmark-relative certificate")
	expect(c, "66252.128.1.1.1.1", first.landmark, "the trust anchor ID of the landmark-relative certificate")
	expect(c, "66252.128.1.2.1.0", first.standalone, "and none of the requested trust anchor IDs match a landmark-relative certificate")
	expect(c, "66252.128.1", first.standalone, "the trust anchor ID of the standalone certificate, and none")
	expect(c, "66252.128.2.2.1.1", nil, "none of the 1 requested")

	// After the next exchange, the clients that don't have the landmark of
	// the latest certificate get the landmark-relative certificate of the
	// exchange before it.
	exchangeAgain()
	c = refresh()
	if len(c.exchanges) != 2 || c.exchanges[1].standalone != first.standalone || c.exchanges[0].landmark != nil {
		t.Fatalf("exchanges = %+v", c.exchanges)
	}
	expect(c, "66252.128.1.2.1.2", first.landmark, "of the landmark-relative certificate")
	set(func() { ex.landmarks = 2 })
	due()
	c = refresh()
	second := c.exchanges[0]
	if second.landmark == nil || c.exchanges[1].landmark != first.landmark {
		t.Fatalf("exchanges = %+v", c.exchanges)
	}
	expect(c, "66252.128.1.2.1.2", second.landmark, "66252.128.1.2.1.{2-} of the landmark-relative certificate")
	expect(c, "66252.128.1.2.1.1", first.landmark, "66252.128.1.2.1.{1-} of the landmark-relative certificate")
	expect(c, "66252.128.1.2.1.0", second.standalone, "of the standalone certificate, and none")

	// Only the latest two exchanges are kept.
	exchangeAgain()
	c = refresh()
	if len(c.exchanges) != 2 || c.exchanges[1].standalone != second.standalone || c.exchanges[0].standalone.url == second.standalone.url {
		t.Fatalf("exchanges = %+v", c.exchanges)
	}
	expect(c, "66252.128.1.2.1.1", c.exchanges[0].standalone, "of the standalone certificate, and none")
}

func TestAlternateLink(t *testing.T) {
	base, err := url.Parse("https://ca.example.com/certificate/1/2026-12-17/2-ABCDEFGH")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		links []string
		want  string
	}{
		{nil, ""},
		{[]string{`<https://acme.example.com/directory>;rel="index"`}, ""},
		{[]string{
			`<https://acme.example.com/directory>;rel="index"`,
			`<https://ca.example.com/certificate/1/2026-12-17/2-ABCDEFGH/landmark>;rel="acme-optional-alternate"`,
		}, "https://ca.example.com/certificate/1/2026-12-17/2-ABCDEFGH/landmark"},
		{[]string{`<https://acme.example.com/directory>; rel="index", </a,b/landmark>; title="a, b"; rel="alternate acme-optional-alternate"`},
			"https://ca.example.com/a,b/landmark"},
		{[]string{`<2-ABCDEFGH/landmark>;rel=acme-optional-alternate`}, "https://ca.example.com/certificate/1/2026-12-17/2-ABCDEFGH/landmark"},
		{[]string{`<https://ca.example.com/landmark>;rel="acme-optional-alternates"`}, ""},
		{[]string{`https://ca.example.com/landmark;rel="acme-optional-alternate"`}, ""},
		{[]string{`<https://ca.example.com/landmark;rel="acme-optional-alternate"`}, ""},
	} {
		resp := &http.Response{Header: http.Header{"Link": tt.links}, Request: &http.Request{URL: base}}
		if got := alternateLink(resp); got != tt.want {
			t.Errorf("alternateLink(%q) = %q, want %q", tt.links, got, tt.want)
		}
	}
}

// recordedConn is a net.Conn with a remote address, for getCertificate.
type recordedConn struct {
	net.Conn
}

func (recordedConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
}

func TestGetCertificate(t *testing.T) {
	d, _ := newTestDemo(t)
	c := d.credentials.Load()
	testing1 := mtc.MustParseTrustAnchorID("66252.128.1").Bytes()
	hello := func(trustAnchors [][]byte) (*tls.ClientHelloInfo, *helloConn) {
		hc := &helloConn{Conn: recordedConn{}, recorded: testClientHello(t, trustAnchors, 100)}
		return &tls.ClientHelloInfo{Conn: hc, SupportedVersions: []uint16{tls.VersionTLS13}}, hc
	}

	info, hc := hello([][]byte{testing1})
	cert, err := d.getCertificate(info)
	if err != nil {
		t.Fatal(err)
	}
	if cert != c.exchanges[0].standalone.certificate || hc.info.certificate != c.exchanges[0].standalone || hc.info.helloErr != nil {
		t.Errorf("a client that requested the CA ID got the classical certificate: %+v", hc.info)
	}
	if hc.recording || hc.recorded != nil {
		t.Error("the connection is still recorded after the ClientHello")
	}

	info, hc = hello(nil)
	cert, err = d.getCertificate(info)
	if err != nil {
		t.Fatal(err)
	}
	if cert != c.classical || hc.info.certificate != nil || hc.info.helloErr != nil {
		t.Errorf("a client without trust_anchors got the Merkle Tree Certificate: %+v", hc.info)
	}
}

func TestServer(t *testing.T) {
	d, ex := newTestDemo(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := d.server()
	go s.Serve(d.listener(l))
	t.Cleanup(func() { s.Close() })

	for _, protos := range [][]string{{"h2"}, {"http/1.1"}} {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "demo.example.com",
				NextProtos:         protos,
			},
			ForceAttemptHTTP2: protos[0] == "h2",
		}
		t.Cleanup(transport.CloseIdleConnections)
		resp, err := (&http.Client{Transport: transport}).Get("https://" + l.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d: %s", protos[0], resp.StatusCode, body)
		}
		if got := resp.TLS.PeerCertificates[0].Issuer.CommonName; got != "Classical Test CA" {
			t.Errorf("%s: got the certificate of %q", protos[0], got)
		}
		for _, want := range []string{
			"<big>the classical certificate</big>",
			"Because the ClientHello has no trust_anchors extension.",
			"<tr><th>trust_anchors<td>not sent\n",
			"<tr><th>server_name<td>demo.example.com\n",
			"<tr><th>version<td>TLS 1.3\n",
			"<p>standalone\n",
			"<tr><th>trust anchor ID<td>66252.128.1\n",
			"<tr><th>trust anchor groups<td>66252.128.1.2.{0-}.{0-}<br>\n",
			"The landmark-relative certificate of the latest exchange is not available\nyet.",
			"CN=Merkle Tree Test CA",
			"CN=Classical Test CA",
		} {
			if !strings.Contains(string(body), want) {
				t.Errorf("%s: home page doesn't include %q:\n%s", protos[0], want, body)
			}
		}
		if strings.Contains(string(body), "parsing error") {
			t.Errorf("%s: the ClientHello was not parsed:\n%s", protos[0], body)
		}
	}

	// Once the server has the landmark-relative certificate, it lists it
	// first.
	ex.mu.Lock()
	ex.landmarks = 1
	ex.mu.Unlock()
	update(d, func(e *exchanged) { e.landmarkRetry = time.Now() })
	if err := d.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := d.credentials.Load()
	if len(c.exchanges) != 1 || c.exchanges[0].landmark == nil {
		t.Fatalf("exchanges = %+v", c.exchanges)
	}
	rec := httptest.NewRecorder()
	info := &connInfo{credentials: c, certificate: c.exchanges[0].landmark, reason: "of the test"}
	req := httptest.NewRequest("GET", "/", nil).WithContext(
		context.WithValue(t.Context(), connInfoKey{}, &helloConn{info: info}))
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	d.handleHome(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		"<big>the landmark-relative Merkle Tree Certificate</big>",
		"<p>landmark-relative, sent on this connection\n",
		"<tr><th>trust anchor ID<td>66252.128.1.1.1.1\n",
		"<tr><th>trust anchor groups<td>66252.128.1.2.1.{1-}<br>\n",
		"<p>standalone\n",
		"/certificate/1/landmark</a>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("home page doesn't include %q:\n%s", want, body)
		}
	}
	if strings.Index(body, "<p>landmark-relative") > strings.Index(body, "<p>standalone") {
		t.Errorf("home page lists the standalone certificate first:\n%s", body)
	}
	if strings.Contains(body, "not available") {
		t.Errorf("home page says a landmark-relative certificate is not available:\n%s", body)
	}
}

func TestHTTPLog(t *testing.T) {
	var buf bytes.Buffer
	d := &demo{logger: slog.New(slog.NewTextHandler(&buf, nil))}
	errorLog := d.server().ErrorLog
	errorLog.Printf("http: TLS handshake error from %s: %v", "192.0.2.1:1234", "EOF")
	if buf.Len() != 0 {
		t.Errorf("handshake error was logged: %s", buf.String())
	}
	errorLog.Printf("http: panic serving %s: %v", "192.0.2.1:1234", "oops")
	if got := buf.String(); !strings.Contains(got, "level=WARN") || !strings.Contains(got, "panic serving") {
		t.Errorf("panic was not logged as a warning: %q", got)
	}
}
