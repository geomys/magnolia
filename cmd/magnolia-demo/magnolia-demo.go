// Command magnolia-demo is an experiment that serves HTTPS with a Merkle Tree
// Certificate to the clients that ask for one, and with a certificate from a
// classical CA to the others.
//
// It loads a classical certificate chain and its private key, and exchanges
// the chain for a Merkle Tree Certificate with the same public key at a
// magnolia-exchange instance. The Merkle Tree Certificate expires in less
// than a week, so the chain is exchanged again every day. The files are read
// again every hour, and a renewed chain is exchanged right away.
//
// A client asks for a Merkle Tree Certificate with the trust_anchors
// extension of draft-ietf-tls-trust-anchor-ids-08. The Merkle Tree
// Certificate is used if one of the requested trust anchor IDs is the trust
// anchor ID of the certificate, or matches one of its trust anchor groups,
// according to the certificate properties returned by the exchange.
//
// crypto/tls doesn't implement the extension. Its contents are parsed from a
// copy of the ClientHello, and the server can't send the extension in the
// EncryptedExtensions and Certificate messages, which the draft requires. A
// client can't recover from a classical certificate it doesn't trust by
// trying again with a trust anchor ID the server has.
//
// It listens for TLS, and has to be reached directly, or through a proxy
// that forwards the TCP connection. The page at / shows what the client
// requested and which certificate it got. Logs are written to stderr, and the
// -debug flag adds a line for every connection.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const (
	// refreshInterval is how often the certificate files are read again.
	refreshInterval = time.Hour
	// retryInterval is the time before trying again to get the certificates
	// after a failure.
	retryInterval = 15 * time.Minute
	// exchangeInterval is how often the chain is exchanged again.
	exchangeInterval = 24 * time.Hour

	propertiesType = "application/pem-certificate-chain-with-properties"
)

func main() {
	fs := flag.NewFlagSet("magnolia-demo", flag.ExitOnError)
	listenFlag := fs.String("listen", "localhost:8443", "address to listen on for TLS")
	chainFlag := fs.String("chain", "", "path to the PEM file of the classical certificate and its chain")
	keyFlag := fs.String("key", "", "path to the PEM file of the private key of the certificate")
	exchangeFlag := fs.String("exchange", "", "URL of the exchange endpoint of magnolia-exchange")
	debugFlag := fs.Bool("debug", false, "log the certificate selection and the handshake errors of every connection")
	fs.Parse(os.Args[1:])

	level := slog.LevelInfo
	if *debugFlag {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if *chainFlag == "" || *keyFlag == "" {
		fatalError(logger, "missing -chain or -key flag")
	}
	if *exchangeFlag == "" {
		fatalError(logger, "missing -exchange flag")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	d := &demo{
		logger:      logger,
		exchangeURL: *exchangeFlag,
		// An exchange waits for the certificate to be issued.
		client: &http.Client{Timeout: 2 * time.Minute},
		classical: func() (*tls.Certificate, error) {
			certificate, err := tls.LoadX509KeyPair(*chainFlag, *keyFlag)
			if err != nil {
				return nil, err
			}
			return &certificate, nil
		},
	}
	// The server starts with only the classical certificate if the exchange
	// fails.
	refreshErr := d.refresh(ctx)
	if d.credentials.Load() == nil {
		fatalError(logger, "failed to load the classical certificate", "err", refreshErr)
	}
	go func() {
		for err := refreshErr; ; err = d.refresh(ctx) {
			interval := refreshInterval
			if err != nil {
				logger.Error("failed to get the certificates", "err", err)
				interval = retryInterval
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
		}
	}()

	s := d.server()
	l, err := net.Listen("tcp", *listenFlag)
	if err != nil {
		fatalError(logger, "failed to listen", "addr", *listenFlag, "err", err)
	}
	logger.Info("listening", "addr", l.Addr())
	go func() {
		if err := s.Serve(d.listener(l)); !errors.Is(err, http.ErrServerClosed) {
			logger.Error("serve error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		logger.Error("failed to shut down server", "err", err)
	}

	os.Exit(1)
}

func fatalError(logger *slog.Logger, msg string, args ...any) {
	logger.Error(msg, args...)
	os.Exit(1)
}

type demo struct {
	logger      *slog.Logger
	exchangeURL string
	client      *http.Client

	// classical loads the current classical certificate.
	classical func() (*tls.Certificate, error)

	// credentials is nil until the classical certificate is loaded.
	credentials atomic.Pointer[credentials]
}

// credentials are the certificates of the server, which share a private key.
type credentials struct {
	classical *tls.Certificate
	// mtc is nil until the first exchange succeeds.
	mtc *mtcCredential
}

// mtcCredential is a Merkle Tree Certificate and its certificate properties.
type mtcCredential struct {
	certificate *tls.Certificate
	url         string
	exchanged   time.Time

	// id is the trust anchor ID of the certificate, and patterns are the
	// patterns of the trust anchor groups it is in, in their binary
	// representation.
	id       []byte
	patterns [][]byte
}

// refresh loads the classical certificate, and exchanges it if it changed or
// if the Merkle Tree Certificate is due to be replaced. If the exchange
// fails, the Merkle Tree Certificate of the same classical certificate is
// kept, if there is one.
func (d *demo) refresh(ctx context.Context) error {
	classical, err := d.classical()
	if err != nil {
		return fmt.Errorf("failed to load the classical certificate: %w", err)
	}
	if classical.Leaf == nil {
		classical.Leaf, err = x509.ParseCertificate(classical.Certificate[0])
		if err != nil {
			return fmt.Errorf("failed to parse the classical certificate: %w", err)
		}
	}
	c := &credentials{classical: classical}
	old := d.credentials.Load()
	if old != nil && bytes.Equal(old.classical.Certificate[0], classical.Certificate[0]) {
		c.mtc = old.mtc
	} else {
		d.logger.Info("loaded classical certificate", "issuer", classical.Leaf.Issuer.String(),
			"not_after", classical.Leaf.NotAfter)
	}
	if c.mtc != nil && time.Since(c.mtc.exchanged) < exchangeInterval {
		d.credentials.Store(c)
		return nil
	}
	mtc, err := d.exchange(ctx, c)
	if err != nil {
		d.credentials.Store(c)
		return fmt.Errorf("failed to exchange the classical certificate at %s: %w", d.exchangeURL, err)
	}
	d.logger.Info("exchanged the classical certificate", "url", mtc.url,
		"trust_anchor_id", idString(mtc.id), "not_after", mtc.certificate.Leaf.NotAfter)
	c.mtc = mtc
	d.credentials.Store(c)
	return nil
}

// exchange exchanges the classical chain of c for a Merkle Tree Certificate
// and its certificate properties.
func (d *demo) exchange(ctx context.Context, c *credentials) (*mtcCredential, error) {
	var chainPEM []byte
	for _, der := range c.classical.Certificate {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", d.exchangeURL, bytes.NewReader(chainPEM))
	if err != nil {
		return nil, err
	}
	// The exchange redirects to the certificate, and the client sends the
	// Accept header again when it follows the redirect.
	req.Header.Set("Accept", propertiesType)
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(body[:min(len(body), 500)]))
	}
	if mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mediaType != propertiesType {
		return nil, fmt.Errorf("response of type %q, not %s", resp.Header.Get("Content-Type"), propertiesType)
	}

	block, rest := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE PROPERTIES" {
		return nil, errors.New("response doesn't start with the certificate properties")
	}
	id, patterns, err := parseProperties(block.Bytes)
	if err != nil {
		return nil, err
	}
	certificate := &tls.Certificate{PrivateKey: c.classical.PrivateKey}
	for {
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected %q PEM block in the response", block.Type)
		}
		certificate.Certificate = append(certificate.Certificate, block.Bytes)
	}
	if len(certificate.Certificate) == 0 {
		return nil, errors.New("response has no certificates")
	}
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("failed to parse the Merkle Tree Certificate: %w", err)
	}
	if !bytes.Equal(certificate.Leaf.RawSubjectPublicKeyInfo, c.classical.Leaf.RawSubjectPublicKeyInfo) {
		return nil, errors.New("the Merkle Tree Certificate has a different public key")
	}
	return &mtcCredential{
		certificate: certificate,
		url:         resp.Request.URL.String(),
		exchanged:   time.Now(),
		id:          id,
		patterns:    patterns,
	}, nil
}

// parseProperties parses a CertificatePropertyList, defined in
// draft-ietf-tls-trust-anchor-ids-08, Section 7. It returns the trust anchor
// ID and the trust anchor group patterns, if present.
func parseProperties(list []byte) (id []byte, patterns [][]byte, err error) {
	const propertyTrustAnchorID, propertyTrustAnchorGroups = 0, 1
	s := cryptobyte.String(list)
	var properties cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&properties) || !s.Empty() {
		return nil, nil, errors.New("malformed certificate properties")
	}
	for !properties.Empty() {
		var propertyType uint16
		var data cryptobyte.String
		if !properties.ReadUint16(&propertyType) || !properties.ReadUint16LengthPrefixed(&data) {
			return nil, nil, errors.New("malformed certificate property")
		}
		switch propertyType {
		case propertyTrustAnchorID:
			id = bytes.Clone(data)
		case propertyTrustAnchorGroups:
			var groups cryptobyte.String
			if !data.ReadUint16LengthPrefixed(&groups) || !data.Empty() {
				return nil, nil, errors.New("malformed trust_anchor_groups property")
			}
			for !groups.Empty() {
				var pattern cryptobyte.String
				if !groups.ReadUint8LengthPrefixed(&pattern) {
					return nil, nil, errors.New("malformed trust anchor ID pattern")
				}
				patterns = append(patterns, bytes.Clone(pattern))
			}
		}
	}
	if len(id) == 0 {
		return nil, nil, errors.New("certificate properties have no trust anchor ID")
	}
	return id, patterns, nil
}

// connInfo is what the home page shows about a connection.
type connInfo struct {
	credentials *credentials

	// The Merkle Tree Certificate was sent if mtc is true, the classical one
	// otherwise. reason says why.
	mtc    bool
	reason string

	helloSize    int
	helloErr     error
	trustAnchors [][]byte
	// sent is true if the ClientHello has a trust_anchors extension, even
	// an empty one.
	sent bool

	serverName   string
	versions     []uint16
	cipherSuites []uint16
	curves       []tls.CurveID
	schemes      []tls.SignatureScheme
	protos       []string
	extensions   []uint16
}

// choose reports whether to send the Merkle Tree Certificate of c to a
// client that requested the trust anchor IDs, and why.
func choose(c *credentials, now time.Time, hello *tls.ClientHelloInfo, sent bool, requested [][]byte) (mtc bool, reason string) {
	switch {
	case c.mtc == nil:
		return false, "the server has no Merkle Tree Certificate"
	case now.After(c.mtc.certificate.Leaf.NotAfter):
		return false, "the Merkle Tree Certificate of the server expired"
	case !slices.Contains(hello.SupportedVersions, tls.VersionTLS13):
		return false, "the client doesn't support TLS 1.3"
	case !sent:
		return false, "the ClientHello has no trust_anchors extension"
	case len(requested) == 0:
		return false, "the trust_anchors extension of the ClientHello is empty"
	}
	for _, id := range requested {
		if bytes.Equal(id, c.mtc.id) {
			return true, fmt.Sprintf("the client requested %s, the trust anchor ID of the certificate", idString(id))
		}
	}
	for _, id := range requested {
		for _, pattern := range c.mtc.patterns {
			if patternContains(pattern, id) {
				return true, fmt.Sprintf("the client requested %s, which is in the trust anchor groups %s of the certificate",
					idString(id), patternString(pattern))
			}
		}
	}
	return false, fmt.Sprintf("none of the %d requested trust anchor IDs match the Merkle Tree Certificate", len(requested))
}

// getCertificate picks the certificate for a connection, and records what the
// home page shows about it.
func (d *demo) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	credentials := d.credentials.Load()
	if credentials == nil {
		return nil, errors.New("the server has no certificate yet")
	}
	info := &connInfo{
		credentials:  credentials,
		serverName:   hello.ServerName,
		versions:     hello.SupportedVersions,
		cipherSuites: hello.CipherSuites,
		curves:       hello.SupportedCurves,
		schemes:      hello.SignatureSchemes,
		protos:       hello.SupportedProtos,
		extensions:   hello.Extensions,
	}
	if c, ok := hello.Conn.(*helloConn); ok {
		c.info = info
		raw, err := clientHello(c.stopRecording())
		if err == nil {
			info.helloSize = len(raw)
			info.trustAnchors, info.sent, err = requestedTrustAnchors(raw)
		}
		info.helloErr = err
	} else {
		info.helloErr = errors.New("the ClientHello was not recorded")
	}

	info.mtc, info.reason = choose(info.credentials, time.Now(), hello, info.sent, info.trustAnchors)
	requested := make([]string, 0, len(info.trustAnchors))
	for _, id := range info.trustAnchors {
		requested = append(requested, idString(id))
	}
	d.logger.Debug("selected certificate", "remote", hello.Conn.RemoteAddr(), "server_name", hello.ServerName,
		"mtc", info.mtc, "reason", info.reason, "trust_anchors_sent", info.sent, "trust_anchors", requested,
		"hello_err", info.helloErr)
	if info.mtc {
		return info.credentials.mtc.certificate, nil
	}
	return info.credentials.classical, nil
}

type connInfoKey struct{}

// listener returns the TLS listener of the server on top of l.
func (d *demo) listener(l net.Listener) net.Listener {
	return tls.NewListener(helloListener{l}, &tls.Config{
		GetCertificate: d.getCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
		// A resumed connection has no certificate selection to show.
		SessionTicketsDisabled: true,
	})
}

func (d *demo) server() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", d.handleHome)
	return &http.Server{
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  time.Minute,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				if hc, ok := tc.NetConn().(*helloConn); ok {
					return context.WithValue(ctx, connInfoKey{}, hc)
				}
			}
			return ctx
		},
		ErrorLog: log.New(httpLog{d.logger}, "", 0),
	}
}

// httpLog is the destination of the error log of the HTTP server. Any client
// can make a handshake fail, so those errors are logged at the debug level,
// like the certificate selections.
type httpLog struct {
	logger *slog.Logger
}

func (l httpLog) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	level := slog.LevelWarn
	if strings.HasPrefix(msg, "http: TLS handshake error") {
		level = slog.LevelDebug
	}
	l.logger.Log(context.Background(), level, msg, "source", "http")
	return len(p), nil
}
