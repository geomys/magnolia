package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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

// newTestDemo returns a demo with a self-signed classical certificate, and an
// exchange that returns another self-signed certificate with the certificate
// properties of a standalone certificate of the CA 66252.128.1.
func newTestDemo(t *testing.T) *demo {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalDER := selfSigned(t, "Classical Test CA", key)
	classical := pemCertificate(classicalDER)

	properties, err := mtc.StandaloneProperties(mtc.MustParseTrustAnchorID("66252.128.1"))
	if err != nil {
		t.Fatal(err)
	}
	exchanged := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties})
	exchanged = append(exchanged, pemCertificate(selfSigned(t, "Merkle Tree Test CA", key))...)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /exchange", func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); string(body) != string(classical) {
			t.Errorf("exchange request body is not the classical chain")
		}
		http.Redirect(w, r, "/certificate", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /certificate", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != propertiesType {
			t.Errorf("certificate request has Accept %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", propertiesType)
		w.Write(exchanged)
	})
	exchange := httptest.NewServer(mux)
	t.Cleanup(exchange.Close)

	d := &demo{
		logger:      slog.New(slog.NewTextHandler(t.Output(), nil)),
		exchangeURL: exchange.URL + "/exchange",
		client:      exchange.Client(),
		classical: func() (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{classicalDER}, PrivateKey: key}, nil
		},
	}
	if err := d.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestChoose(t *testing.T) {
	d := newTestDemo(t)
	c := d.credentials.Load()
	if c.mtc == nil {
		t.Fatal("the exchange failed")
	}
	if got := idString(c.mtc.id); got != "66252.128.1" {
		t.Errorf("trust anchor ID = %s", got)
	}
	if len(c.mtc.patterns) != 1 || patternString(c.mtc.patterns[0]) != "66252.128.1.2.{0-}.{0-}" {
		t.Errorf("trust anchor group patterns = %x", c.mtc.patterns)
	}

	id := func(s string) []byte { return mtc.MustParseTrustAnchorID(s).Bytes() }
	tls13 := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12}}
	tls12 := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS12}}
	for _, tt := range []struct {
		name      string
		hello     *tls.ClientHelloInfo
		sent      bool
		requested [][]byte
		want      bool
		reason    string
	}{
		{"not sent", tls13, false, nil, false, "no trust_anchors extension"},
		{"empty", tls13, true, nil, false, "is empty"},
		{"CA ID", tls13, true, [][]byte{id("32473.1"), id("66252.128.1")}, true, "66252.128.1, the trust anchor ID"},
		{"landmark group", tls13, true, [][]byte{id("66252.128.1.2.1.42")}, true, "66252.128.1.2.1.42, which is in the trust anchor groups 66252.128.1.2.{0-}.{0-}"},
		{"other CA", tls13, true, [][]byte{id("66252.128.2"), id("66252.128.2.2.1.42")}, false, "none of the 2 requested"},
		{"landmark", tls13, true, [][]byte{id("66252.128.1.1.1.42")}, false, "none of the 1 requested"},
		{"TLS 1.2", tls12, true, [][]byte{id("66252.128.1")}, false, "TLS 1.3"},
	} {
		got, reason := choose(c, time.Now(), tt.hello, tt.sent, tt.requested)
		if got != tt.want || !strings.Contains(reason, tt.reason) {
			t.Errorf("%s: choose = %v, %q, want %v, %q", tt.name, got, reason, tt.want, tt.reason)
		}
	}

	if got, reason := choose(c, c.mtc.certificate.Leaf.NotAfter.Add(time.Second), tls13, true, [][]byte{id("66252.128.1")}); got {
		t.Errorf("choose picked an expired certificate: %q", reason)
	}
	if got, reason := choose(&credentials{classical: c.classical}, time.Now(), tls13, true, [][]byte{id("66252.128.1")}); got {
		t.Errorf("choose picked a missing certificate: %q", reason)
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
	d := newTestDemo(t)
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
	if cert != c.mtc.certificate || !hc.info.mtc || hc.info.helloErr != nil {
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
	if cert != c.classical || hc.info.mtc || hc.info.helloErr != nil {
		t.Errorf("a client without trust_anchors got the Merkle Tree Certificate: %+v", hc.info)
	}
}

func TestServer(t *testing.T) {
	d := newTestDemo(t)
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
			"<tr><th>trust anchor ID<td>66252.128.1\n",
			"<tr><th>trust anchor groups<td>66252.128.1.2.{0-}.{0-}<br>\n",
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
