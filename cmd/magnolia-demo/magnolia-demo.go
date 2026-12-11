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
// The exchange returns the standalone certificate, which links to the
// landmark-relative certificate. The CA serves the landmark-relative
// certificate once a landmark covers the certificate, within about an hour,
// and the server fetches it when the CA says to try again. The
// landmark-relative certificate is much smaller, and only the clients that
// have its landmark can verify it.
//
// A client asks for a Merkle Tree Certificate with the trust_anchors
// extension of draft-ietf-tls-trust-anchor-ids-08. A certificate can be sent
// if one of the requested trust anchor IDs is the trust anchor ID of the
// certificate, or matches one of its trust anchor groups, according to its
// certificate properties. The server prefers a landmark-relative certificate
// to a standalone one.
//
// Clients take some time to get a new landmark, so the server also keeps the
// certificates of the exchange before the latest. A client that doesn't have
// the landmark of the latest certificate can still get the landmark-relative
// certificate of the day before.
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
	"strconv"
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
	// minLandmarkRetry and maxLandmarkRetry bound the Retry-After of a
	// landmark-relative certificate that is not available yet.
	minLandmarkRetry = time.Minute
	maxLandmarkRetry = 2 * time.Hour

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
			// A landmark-relative certificate is fetched when the CA said to
			// try again. A refresh that failed before it got to fetch it
			// leaves that time in the past.
			if next, ok := d.credentials.Load().nextLandmark(time.Now()); ok {
				interval = min(interval, max(time.Until(next), minLandmarkRetry))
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
// They are not modified once they are stored.
type credentials struct {
	classical *tls.Certificate
	// exchanges are the latest exchange and the one before it, newest first.
	// It is empty until the first exchange succeeds.
	exchanges []*exchanged
}

// exchanged is the Merkle Tree Certificate of an exchange, in its two
// formats.
type exchanged struct {
	at         time.Time
	standalone *mtcCertificate

	// landmark is the landmark-relative certificate. It is nil until a
	// landmark covers the certificate and the server fetches it.
	landmark *mtcCertificate
	// landmarkURL is the URL of the landmark-relative certificate. It is
	// empty if the standalone certificate has no link to one.
	landmarkURL string
	// landmarkRetry is when to try to fetch the landmark-relative
	// certificate next.
	landmarkRetry time.Time
}

// pending reports whether the landmark-relative certificate of e is still to
// be fetched.
func (e *exchanged) pending(now time.Time) bool {
	return e.landmark == nil && e.landmarkURL != "" && !now.After(e.standalone.certificate.Leaf.NotAfter)
}

// nextLandmark returns the earliest time at which to try to fetch a
// landmark-relative certificate, if any is still to be fetched.
func (c *credentials) nextLandmark(now time.Time) (next time.Time, ok bool) {
	for _, e := range c.exchanges {
		if e.pending(now) && (!ok || e.landmarkRetry.Before(next)) {
			next, ok = e.landmarkRetry, true
		}
	}
	return next, ok
}

// candidates returns the Merkle Tree Certificates of c that have not
// expired, in order of preference: the landmark-relative ones, newest first,
// and then the standalone ones.
func (c *credentials) candidates(now time.Time) []*mtcCertificate {
	var candidates []*mtcCertificate
	for _, e := range c.exchanges {
		if e.landmark != nil && !now.After(e.landmark.certificate.Leaf.NotAfter) {
			candidates = append(candidates, e.landmark)
		}
	}
	for _, e := range c.exchanges {
		if !now.After(e.standalone.certificate.Leaf.NotAfter) {
			candidates = append(candidates, e.standalone)
		}
	}
	return candidates
}

// mtcCertificate is a Merkle Tree Certificate in one of its two formats, and
// its certificate properties.
type mtcCertificate struct {
	certificate *tls.Certificate
	url         string
	// landmark is true for a landmark-relative certificate, and false for a
	// standalone one.
	landmark bool

	// id is the trust anchor ID of the certificate, and patterns are the
	// patterns of the trust anchor groups it is in, in their binary
	// representation.
	id       []byte
	patterns [][]byte
}

// format returns the name of the format of the certificate.
func (m *mtcCertificate) format() string {
	if m.landmark {
		return "landmark-relative"
	}
	return "standalone"
}

// matches reports whether m can be sent to a client that requested the trust
// anchor IDs, and why.
func (m *mtcCertificate) matches(requested [][]byte) (reason string, ok bool) {
	for _, id := range requested {
		if bytes.Equal(id, m.id) {
			return fmt.Sprintf("the client requested %s, the trust anchor ID of the %s certificate",
				idString(id), m.format()), true
		}
	}
	for _, id := range requested {
		for _, pattern := range m.patterns {
			if patternContains(pattern, id) {
				return fmt.Sprintf("the client requested %s, which is in the trust anchor groups %s of the %s certificate",
					idString(id), patternString(pattern), m.format()), true
			}
		}
	}
	return "", false
}

// refresh loads the classical certificate, exchanges it if it changed or if
// the latest exchange is due to be replaced, and fetches the
// landmark-relative certificates that are due. If the exchange fails, the
// Merkle Tree Certificates of the same classical certificate are kept.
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
		for _, e := range old.exchanges {
			if !time.Now().After(e.standalone.certificate.Leaf.NotAfter) {
				c.exchanges = append(c.exchanges, e)
			}
		}
	} else {
		d.logger.Info("loaded classical certificate", "issuer", classical.Leaf.Issuer.String(),
			"not_after", classical.Leaf.NotAfter)
	}
	if len(c.exchanges) == 0 || time.Since(c.exchanges[0].at) >= exchangeInterval {
		e, eerr := d.exchange(ctx, c)
		if eerr != nil {
			err = fmt.Errorf("failed to exchange the classical certificate at %s: %w", d.exchangeURL, eerr)
		} else {
			d.logger.Info("exchanged the classical certificate", "url", e.standalone.url,
				"trust_anchor_id", idString(e.standalone.id), "not_after", e.standalone.certificate.Leaf.NotAfter,
				"landmark_url", e.landmarkURL)
			// The exchange before this one stays, and the older one goes.
			c.exchanges = append([]*exchanged{e}, c.exchanges[:min(len(c.exchanges), 1)]...)
		}
	}
	for i, e := range c.exchanges {
		if e.pending(time.Now()) && !time.Now().Before(e.landmarkRetry) {
			c.exchanges[i] = d.fetchLandmark(ctx, e, classical)
		}
	}
	d.credentials.Store(c)
	return err
}

// exchange exchanges the classical chain of c for a Merkle Tree Certificate.
// It returns the standalone certificate, and the URL of the landmark-relative
// one.
func (d *demo) exchange(ctx context.Context, c *credentials) (*exchanged, error) {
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
	standalone, err := parseCertificate(resp, body, c.classical)
	if err != nil {
		return nil, err
	}
	return &exchanged{
		at:          time.Now(),
		standalone:  standalone,
		landmarkURL: alternateLink(resp),
	}, nil
}

// fetchLandmark tries to fetch the landmark-relative certificate of e. It
// returns a copy of e with the certificate, or with the time of the next try
// if the certificate is not available yet or if the request failed.
func (d *demo) fetchLandmark(ctx context.Context, e *exchanged, classical *tls.Certificate) *exchanged {
	next := *e
	landmark, retry, err := d.getLandmark(ctx, e, classical)
	switch {
	case err != nil:
		d.logger.Error("failed to fetch the landmark-relative certificate", "url", e.landmarkURL, "err", err)
		next.landmarkRetry = time.Now().Add(retryInterval)
	case landmark == nil:
		next.landmarkRetry = time.Now().Add(retry)
		d.logger.Info("the landmark-relative certificate is not available yet", "url", e.landmarkURL,
			"retry", next.landmarkRetry)
	default:
		next.landmark = landmark
		d.logger.Info("fetched the landmark-relative certificate", "url", landmark.url,
			"trust_anchor_id", idString(landmark.id), "size", len(landmark.certificate.Certificate[0]),
			"standalone_size", len(e.standalone.certificate.Certificate[0]))
	}
	return &next
}

// getLandmark requests the landmark-relative certificate of e. If the
// response is a 202, no landmark covers the certificate yet, and getLandmark
// returns how long to wait before trying again.
func (d *demo) getLandmark(ctx context.Context, e *exchanged, classical *tls.Certificate) (landmark *mtcCertificate, retry time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", e.landmarkURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", propertiesType)
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode == http.StatusAccepted {
		seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		if err != nil {
			return nil, 0, fmt.Errorf("status 202 with Retry-After %q", resp.Header.Get("Retry-After"))
		}
		return nil, min(max(time.Duration(seconds)*time.Second, minLandmarkRetry), maxLandmarkRetry), nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(body[:min(len(body), 500)]))
	}
	landmark, err = parseCertificate(resp, body, classical)
	if err != nil {
		return nil, 0, err
	}
	landmark.landmark = true
	// The two formats only differ in the proof, which is in the signature.
	if !bytes.Equal(landmark.certificate.Leaf.RawTBSCertificate, e.standalone.certificate.Leaf.RawTBSCertificate) {
		return nil, 0, errors.New("the landmark-relative certificate is not the standalone certificate with another proof")
	}
	return landmark, 0, nil
}

// alternateLink returns the URL of the landmark-relative certificate, which
// the response with a standalone certificate links to with the
// acme-optional-alternate relation
// (draft-ietf-plants-merkle-tree-certs-09, Section 9.1). It returns an empty
// string if there is no such link.
func alternateLink(resp *http.Response) string {
	for _, v := range resp.Header.Values("Link") {
		for {
			v = strings.TrimLeft(v, " \t,")
			target, rest, ok := strings.Cut(strings.TrimPrefix(v, "<"), ">")
			if !strings.HasPrefix(v, "<") || !ok {
				break
			}
			// The parameters of a link end at the first comma that is not
			// in a quoted string.
			end, quoted := len(rest), false
			for i, c := range rest {
				if c == '"' {
					quoted = !quoted
				} else if c == ',' && !quoted {
					end = i
					break
				}
			}
			for param := range strings.SplitSeq(rest[:end], ";") {
				name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
				if !strings.EqualFold(name, "rel") || !slices.Contains(strings.Fields(strings.Trim(value, `"`)), "acme-optional-alternate") {
					continue
				}
				if u, err := resp.Request.URL.Parse(target); err == nil {
					return u.String()
				}
			}
			v = rest[end:]
		}
	}
	return ""
}

// parseCertificate parses the response with a Merkle Tree Certificate and its
// certificate properties. The certificate must have the public key of the
// classical certificate, and it gets its private key.
func parseCertificate(resp *http.Response, body []byte, classical *tls.Certificate) (*mtcCertificate, error) {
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
	certificate := &tls.Certificate{PrivateKey: classical.PrivateKey}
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
	if !bytes.Equal(certificate.Leaf.RawSubjectPublicKeyInfo, classical.Leaf.RawSubjectPublicKeyInfo) {
		return nil, errors.New("the Merkle Tree Certificate has a different public key")
	}
	return &mtcCertificate{
		certificate: certificate,
		url:         resp.Request.URL.String(),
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

	// certificate is the Merkle Tree Certificate that was sent, or nil if
	// the classical certificate was. reason says why.
	certificate *mtcCertificate
	reason      string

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

// choose picks the Merkle Tree Certificate of c to send to a client that
// requested the trust anchor IDs, and says why. It returns nil if the client
// gets the classical certificate.
func choose(c *credentials, now time.Time, hello *tls.ClientHelloInfo, sent bool, requested [][]byte) (certificate *mtcCertificate, reason string) {
	candidates := c.candidates(now)
	switch {
	case len(c.exchanges) == 0:
		return nil, "the server has no Merkle Tree Certificate"
	case len(candidates) == 0:
		return nil, "the Merkle Tree Certificate of the server expired"
	case !slices.Contains(hello.SupportedVersions, tls.VersionTLS13):
		return nil, "the client doesn't support TLS 1.3"
	case !sent:
		return nil, "the ClientHello has no trust_anchors extension"
	case len(requested) == 0:
		return nil, "the trust_anchors extension of the ClientHello is empty"
	}
	for _, m := range candidates {
		reason, ok := m.matches(requested)
		if !ok {
			continue
		}
		// The landmark-relative certificates come first, so none of them
		// matched if a standalone certificate is picked.
		if !m.landmark && candidates[0].landmark {
			reason += ", and none of the requested trust anchor IDs match a landmark-relative certificate"
		}
		return m, reason
	}
	return nil, fmt.Sprintf("none of the %d requested trust anchor IDs match a Merkle Tree Certificate", len(requested))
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

	info.certificate, info.reason = choose(info.credentials, time.Now(), hello, info.sent, info.trustAnchors)
	format := "classical"
	if info.certificate != nil {
		format = info.certificate.format()
	}
	requested := make([]string, 0, len(info.trustAnchors))
	for _, id := range info.trustAnchors {
		requested = append(requested, idString(id))
	}
	d.logger.Debug("selected certificate", "remote", hello.Conn.RemoteAddr(), "server_name", hello.ServerName,
		"certificate", format, "reason", info.reason, "trust_anchors_sent", info.sent, "trust_anchors", requested,
		"hello_err", info.helloErr)
	if info.certificate != nil {
		return info.certificate.certificate, nil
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
