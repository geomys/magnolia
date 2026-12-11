// Command magnolia-exchange is an experiment that exchanges the certificates
// of another CA for Merkle Tree Certificates.
//
// A PEM certificate chain is POSTed to /exchange. If it leads to one of the
// roots of the other CA and its first certificate is valid, a certificate for
// the public key and the identifiers of that certificate is requested from the
// CA, over ACME, and the response redirects to it. The CA serves the standalone
// certificate there, with a link to the landmark-relative one.
//
// The CA validates nothing: the submitted certificate is the only evidence
// that the identifiers were validated, which can be as long ago as it was
// issued. Certificates are public, so anyone can exchange any of them, but
// only the holder of the key can use the result.
//
// The CA has to be configured with its ShadowExperiment switch, to accept CSRs
// that are not signed by the key they are for.
//
// A certificate exchanged again shortly after gets the same certificate, so
// that retries don't issue more certificates.
//
// It listens for plain HTTP, and is meant to run behind a reverse proxy that
// terminates TLS. A form to exchange certificates is served at /, metrics are
// exposed at /metrics, and logs are written to stderr.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"filippo.io/sunlight/chain"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func main() {
	fs := flag.NewFlagSet("magnolia-exchange", flag.ExitOnError)
	listenFlag := fs.String("listen", "localhost:8080", "address to listen on for plain HTTP")
	directoryFlag := fs.String("directory", "", "ACME directory URL of the CA")
	caAddrFlag := fs.String("ca-addr", "", "host:port to reach the CA at over cleartext HTTP/2, "+
		"instead of the host of the directory URL over HTTPS")
	rootsFlag := fs.String("roots", "", "path to the PEM file of the roots that submitted chains must lead to")
	timeoutFlag := fs.Duration("timeout", time.Minute, "time limit of each issuance")
	reuseFlag := fs.Duration("reuse", time.Hour, "time for which a certificate exchanged again gets the same certificate")
	fs.Parse(os.Args[1:])

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	if *directoryFlag == "" {
		fatalError(logger, "missing -directory flag")
	}
	if *rootsFlag == "" {
		fatalError(logger, "missing -roots flag")
	}
	rootsPEM, err := os.ReadFile(*rootsFlag)
	if err != nil {
		fatalError(logger, "failed to read roots", "path", *rootsFlag, "err", err)
	}
	roots, err := parseRoots(rootsPEM)
	if err != nil {
		fatalError(logger, "failed to parse roots", "path", *rootsFlag, "err", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	m := newMetrics()
	client, err := newACMEClient(ctx, newHTTPClient(*caAddrFlag), *directoryFlag, m.requests)
	if err != nil {
		fatalError(logger, "failed to set up ACME account", "directory", *directoryFlag, "err", err)
	}
	logger.Info("created ACME account", "directory", *directoryFlag, "account", client.kid)

	ex := newExchange(logger, roots, client, m, *timeoutFlag, *reuseFlag)

	s := &http.Server{
		Handler:     ex.Handler(),
		ReadTimeout: 5 * time.Second,
		// Responses to exchange requests are written once the certificate is
		// issued.
		WriteTimeout: *timeoutFlag + 5*time.Second,
		// This is longer than the idle connection timeout of the reverse
		// proxy, so the proxy is always the first to close an idle
		// connection. If this side closed a connection while the proxy was
		// sending a request on it, the proxy would return an error.
		IdleTimeout: 5 * time.Minute,
		ErrorLog: slog.NewLogLogger(logger.Handler().WithAttrs(
			[]slog.Attr{slog.String("source", "http")},
		), slog.LevelWarn),
	}
	l, err := net.Listen("tcp", *listenFlag)
	if err != nil {
		fatalError(logger, "failed to listen", "addr", *listenFlag, "err", err)
	}
	logger.Info("listening", "addr", l.Addr())
	go func() {
		if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			logger.Error("serve error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down")
	// Exchanges in progress get a few seconds to finish. The CA completes the
	// issuances that are abandoned regardless.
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

// newHTTPClient returns the client used to reach the CA. If caAddr is not
// empty, every request is sent to it over cleartext HTTP/2, like a reverse
// proxy in front of the CA would, regardless of its URL.
func newHTTPClient(caAddr string) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 100
	if caAddr == "" {
		return &http.Client{Transport: t}
	}
	t.Protocols = new(http.Protocols)
	t.Protocols.SetUnencryptedHTTP2(true)
	return &http.Client{Transport: &reroutedTransport{addr: caAddr, rt: t}}
}

type reroutedTransport struct {
	addr string
	rt   http.RoundTripper
}

func (t *reroutedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Host = req.URL.Host
	req.URL.Scheme = "http"
	req.URL.Host = t.addr
	return t.rt.RoundTrip(req)
}

// parseRoots parses a PEM file of one or more root certificates.
func parseRoots(pemBytes []byte) (*chain.Roots, error) {
	certs, err := parseChain(pemBytes)
	if err != nil {
		return nil, err
	}
	roots := new(chain.Roots)
	for n, cert := range certs {
		if err := roots.Add(cert); err != nil {
			return nil, fmt.Errorf("certificate %d: %w", n, err)
		}
	}
	return roots, nil
}

// parseChain parses one or more PEM certificates, and returns their DER
// encodings without parsing them.
func parseChain(pemBytes []byte) ([][]byte, error) {
	var certs [][]byte
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		certs = append(certs, block.Bytes)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificates")
	}
	if len(bytes.TrimSpace(pemBytes)) != 0 {
		return nil, errors.New("trailing data after the certificates")
	}
	return certs, nil
}

// exchange turns the certificate chains submitted to it into issuances.
type exchange struct {
	logger   *slog.Logger
	verifier *chain.Verifier
	client   *acmeClient
	metrics  *metrics
	timeout  time.Duration
	reuse    time.Duration
	// maxRecent is the number of exchanges that are remembered, see
	// [maxRecent].
	maxRecent int

	mu sync.Mutex
	// recent holds the exchanges of the last reuse that didn't fail, by the
	// SHA-256 hash of the submitted certificate.
	recent map[[sha256.Size]byte]*exchanged
	// queue holds the exchanges of the last reuse, oldest first.
	queue []queued
}

// exchanged is the exchange of a certificate.
type exchanged struct {
	at  time.Time
	url string // of the issued certificate, empty until it is issued
}

type queued struct {
	id [sha256.Size]byte
	e  *exchanged
}

// maxRecent is the number of exchanges that are remembered for reuse. Past it,
// the oldest ones are forgotten early, and their certificates get a new
// certificate if exchanged again.
//
// An exchange takes about 300 bytes between the map, the queue, and the URL,
// so this keeps them well under a gigabyte.
const maxRecent = 1 << 20

func newExchange(logger *slog.Logger, roots *chain.Roots, client *acmeClient, m *metrics, timeout, reuse time.Duration) *exchange {
	return &exchange{
		logger:    logger,
		verifier:  &chain.Verifier{Roots: roots, ExtKeyUsage: chain.ServerAuth},
		client:    client,
		metrics:   m,
		timeout:   timeout,
		reuse:     reuse,
		maxRecent: maxRecent,
		recent:    make(map[[sha256.Size]byte]*exchanged),
	}
}

func (ex *exchange) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /exchange", ex.handleExchange)
	mux.HandleFunc("GET /{$}", ex.handleHome)
	mux.Handle("GET /metrics", promhttp.HandlerFor(ex.metrics.registry, promhttp.HandlerOpts{
		ErrorLog: slog.NewLogLogger(ex.logger.Handler().WithAttrs(
			[]slog.Attr{slog.String("source", "metrics")},
		), slog.LevelWarn),
	}))
	return mux
}

// handleExchange issues a certificate with the public key and the identifiers
// of the first certificate of the PEM chain in the request body, and
// redirects to its URL.
//
// Nothing is issued unless the chain leads to one of the roots and the
// certificate is valid: the CA validates nothing, so the certificate is the
// only evidence that the identifiers were validated.
func (ex *exchange) handleExchange(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var certs [][]byte
	if err == nil {
		certs, err = parseChain(body)
	}
	if err != nil {
		ex.metrics.record("malformed")
		ex.logger.Error("rejected exchange request", "err", err)
		http.Error(w, "invalid certificate chain: "+err.Error(), http.StatusBadRequest)
		return
	}

	now := time.Now()
	verified, err := ex.verifier.Verify(certs, false)
	reason := "chain"
	if e, ok := errors.AsType[*chain.Error](err); ok {
		reason = e.Reason
	}
	if err == nil && (now.Before(verified.NotBefore) || now.After(verified.NotAfter)) {
		reason, err = "validity", fmt.Errorf("certificate is only valid from %v to %v",
			verified.NotBefore.Format(time.RFC3339), verified.NotAfter.Format(time.RFC3339))
	}
	var cert *x509.Certificate
	if err == nil {
		reason = "unparsable"
		cert, err = x509.ParseCertificate(certs[0])
	}
	if err != nil {
		ex.metrics.record("unverified")
		ex.logger.Error("failed to verify submitted chain", "reason", reason, "err", err)
		http.Error(w, "certificate chain not accepted ("+reason+"): "+err.Error(), http.StatusBadRequest)
		return
	}
	ids := identifiers(cert)
	attrs := []any{"serial", cert.SerialNumber.Text(16), "identifiers", ids}

	id := sha256.Sum256(certs[0])
	e, previousURL, started := ex.begin(id, now)
	if !started && previousURL == "" {
		ex.metrics.record("inProgress")
		w.Header().Set("Retry-After", "1")
		http.Error(w, "this certificate is being exchanged by another request", http.StatusTooManyRequests)
		return
	}
	if !started {
		ex.metrics.record("reused")
		ex.logger.Info("exchanged certificate again", append(attrs, "url", previousURL)...)
		redirect(w, previousURL)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), ex.timeout)
	defer cancel()
	start := time.Now()
	certURL, err := ex.client.issue(ctx, ids, &x509.CertificateRequest{
		DNSNames:    cert.DNSNames,
		IPAddresses: cert.IPAddresses,
	}, cert.RawSubjectPublicKeyInfo)
	elapsed := time.Since(start)
	ex.end(id, e, certURL)

	res := result(err)
	ex.metrics.record(res)
	attrs = append(attrs, "elapsed", elapsed)
	if err != nil {
		attrs = append(attrs, "result", res, "err", err)
		if p, ok := errors.AsType[*problem](err); ok {
			attrs = append(attrs, "problem", string(p.body))
		}
		ex.logger.Error("issuance failed", attrs...)
		// The problem documents of the CA say why it didn't issue, for
		// example that it doesn't accept one of the identifiers.
		if p, ok := errors.AsType[*problem](err); ok && p.typ != "" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(p.status)
			w.Write(p.body)
			return
		}
		status := http.StatusBadGateway
		if res == "timeout" {
			status = http.StatusGatewayTimeout
		}
		http.Error(w, "issuance failed: "+err.Error(), status)
		return
	}
	ex.metrics.duration.Observe(elapsed.Seconds())
	ex.logger.Info("exchanged certificate", append(attrs, "url", certURL)...)
	redirect(w, certURL)
}

// begin starts the exchange of the certificate with hash id, unless there is
// one from the last reuse. If there is, it returns the URL of its certificate,
// which is empty if the exchange is still in progress.
func (ex *exchange) begin(id [sha256.Size]byte, now time.Time) (e *exchanged, previousURL string, started bool) {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	for len(ex.queue) > 0 && now.Sub(ex.queue[0].e.at) > ex.reuse {
		ex.forgetOldest()
	}
	if e, ok := ex.recent[id]; ok {
		return e, e.url, false
	}
	for len(ex.queue) > 0 && len(ex.queue) >= ex.maxRecent {
		ex.forgetOldest()
	}
	e = &exchanged{at: now}
	ex.recent[id] = e
	ex.queue = append(ex.queue, queued{id, e})
	return e, "", true
}

// forgetOldest removes the oldest exchange from queue and from recent.
func (ex *exchange) forgetOldest() {
	q := ex.queue[0]
	ex.queue[0] = queued{}
	ex.queue = ex.queue[1:]
	// A failed exchange is not in recent, and a later exchange of the same
	// certificate might be.
	if ex.recent[q.id] == q.e {
		delete(ex.recent, q.id)
	}
}

// end finishes an exchange started by begin, with the URL of the issued
// certificate. If it is empty, the exchange failed, and the certificate can be
// exchanged again right away.
func (ex *exchange) end(id [sha256.Size]byte, e *exchanged, certURL string) {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if certURL != "" {
		e.url = certURL
	} else if ex.recent[id] == e {
		delete(ex.recent, id)
	}
}

// redirect responds to an exchange request with the URL of the issued
// certificate, to be fetched with a GET request.
func redirect(w http.ResponseWriter, certURL string) {
	w.Header().Set("Location", certURL)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusSeeOther)
	fmt.Fprintln(w, certURL)
}

// identifiers returns the ACME identifiers for the DNS names and IP addresses
// of cert, as they are, leaving it to the CA to reject them.
func identifiers(cert *x509.Certificate) []identifier {
	ids := make([]identifier, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	for _, name := range cert.DNSNames {
		ids = append(ids, identifier{Type: "dns", Value: name})
	}
	for _, ip := range cert.IPAddresses {
		addr, _ := netip.AddrFromSlice(ip)
		ids = append(ids, identifier{Type: "ip", Value: addr.String()})
	}
	return ids
}

// result returns the metrics label for an issuance that ended with err:
// "issued", the short name of the ACME error type returned by the CA,
// "timeout", "transport" for requests that got no response, or "protocol" for
// responses that are not what an ACME client expects.
func result(err error) string {
	if err == nil {
		return "issued"
	}
	if p, ok := errors.AsType[*problem](err); ok {
		return p.Name()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if _, ok := errors.AsType[*url.Error](err); ok {
		return "transport"
	}
	return "protocol"
}
