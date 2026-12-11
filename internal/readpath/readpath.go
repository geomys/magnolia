// Package readpath implements the read path of an issuer: an HTTP handler that
// serves its logs and certificates from the files written by magnolia-ca and
// magnolia-landmarker.
//
// The URLs and the files they are served from are described in doc/urls.md.
package readpath

import (
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"crypto/mldsa"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/acmeerrors"
	"geomys.org/magnolia/internal/landmark"
	"geomys.org/magnolia/internal/mtc"
	"geomys.org/magnolia/internal/nonce"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type Config struct {
	// CAID is the CA ID, such as "66252.1".
	CAID string

	// ReadPrefix is the absolute URL prefix of the read path of the issuer,
	// without a trailing slash, such as "https://issuer-1.example.com".
	ReadPrefix string

	// WritePrefix is the absolute URL prefix of the ACME server, without a
	// trailing slash, such as "https://acme.example.com". Certificates link
	// to its directory.
	WritePrefix string

	// NonceKey is the nonce key of the ACME server, to mint the nonces
	// returned to POST-as-GET requests for certificates.
	NonceKey []byte

	// Files is the local directory of the issuer.
	Files fs.FS

	// CAVerifier and EvidenceVerifier are the verifiers of the CA cosigner and
	// of the evidence log, for [ReadPath.CheckHealth]. CAVerifier is also the
	// public key of the CA certificate.
	CAVerifier       *torchwood.CosignatureVerifier
	EvidenceVerifier *torchwood.CosignatureVerifier

	// NotBefore is the day the CA cosigner key was generated, the notBefore
	// of the CA certificate.
	NotBefore time.Time
}

type ReadPath struct {
	caID       mtc.TrustAnchorID
	prefix     *url.URL
	directory  string
	nonces     *nonce.Issuer
	files      fs.FS
	caVerifier *torchwood.CosignatureVerifier
	evVerifier *torchwood.CosignatureVerifier
	caPEM      []byte

	reqCount    *prometheus.CounterVec
	reqDuration *prometheus.SummaryVec
	resSize     *prometheus.SummaryVec
}

func New(c Config) (*ReadPath, error) {
	caID, err := mtc.ParseTrustAnchorID(c.CAID)
	if err != nil {
		return nil, err
	}
	prefix, err := parsePrefix("ReadPrefix", c.ReadPrefix)
	if err != nil {
		return nil, err
	}
	writePrefix, err := parsePrefix("WritePrefix", c.WritePrefix)
	if err != nil {
		return nil, err
	}
	nonces, err := nonce.NewIssuer(c.NonceKey)
	if err != nil {
		return nil, err
	}
	if c.Files == nil {
		return nil, errors.New("missing Files")
	}
	if c.CAVerifier == nil {
		return nil, errors.New("missing CAVerifier")
	}
	if name := oidPrefix + caID.String(); c.CAVerifier.Name() != name {
		return nil, fmt.Errorf("CAVerifier is %q, expected %q", c.CAVerifier.Name(), name)
	}
	if c.EvidenceVerifier == nil {
		return nil, errors.New("missing EvidenceVerifier")
	}
	caKey, ok := c.CAVerifier.PublicKey().(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("CAVerifier is not an ML-DSA cosigner")
	}
	caCert, err := mtc.CACertificate(&mtc.CATemplate{
		CAID:      caID,
		NotBefore: c.NotBefore,
		PublicKey: caKey,
		// The c2sp.org/mtc-tlog CA prefix URL, see doc/urls.md.
		PrefixURLs: []string{prefix.String() + "/log"},
	})
	if err != nil {
		return nil, fmt.Errorf("couldn't build CA certificate: %w", err)
	}
	return &ReadPath{
		caID:       caID,
		prefix:     prefix,
		directory:  writePrefix.String() + "/directory",
		nonces:     nonces,
		files:      filesOnlyFS{c.Files},
		caVerifier: c.CAVerifier,
		evVerifier: c.EvidenceVerifier,
		caPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert}),

		reqCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "http_requests_total",
				Help: "HTTP requests served.",
			},
			[]string{"log", "kind", "code"},
		),
		reqDuration: prometheus.NewSummaryVec(
			prometheus.SummaryOpts{
				Name:       "http_request_duration_seconds",
				Help:       "HTTP request serving latencies in seconds.",
				Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
			[]string{"log", "kind"},
		),
		resSize: prometheus.NewSummaryVec(
			prometheus.SummaryOpts{
				Name:       "http_response_size_bytes",
				Help:       "HTTP response sizes in bytes.",
				Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
			[]string{"log", "kind"},
		),
	}, nil
}

// oidPrefix is prepended to the ASCII representation of a trust anchor ID to
// represent it as a log origin or cosigner name, as specified in
// https://c2sp.org/mtc-tlog@v0.1.0#representing-trust-anchor-ids.
const oidPrefix = "oid/1.3.6.1.4.1."

// parsePrefix parses an absolute https URL prefix without a trailing slash.
func parsePrefix(name, prefix string) (*url.URL, error) {
	u, err := url.Parse(prefix)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", name, err)
	}
	switch {
	case u.Scheme != "https":
		return nil, fmt.Errorf("%s must be an https URL", name)
	case u.Host == "":
		return nil, fmt.Errorf("%s must have a host", name)
	case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		return nil, fmt.Errorf("%s must not have a query, fragment, or userinfo", name)
	case strings.HasSuffix(u.Path, "/"):
		return nil, fmt.Errorf("%s must not have a trailing slash", name)
	}
	return u, nil
}

// CACertificate returns the PEM encoded CA certificate of the issuer, which is
// served at ReadPrefix + "/ca.pem".
func (rp *ReadPath) CACertificate() []byte {
	return rp.caPEM
}

// Metrics returns the metrics to register for this read path.
func (rp *ReadPath) Metrics() []prometheus.Collector {
	return []prometheus.Collector{rp.reqCount, rp.reqDuration, rp.resSize}
}

const (
	cacheImmutable = "public, max-age=604800, immutable"
	cacheNever     = "no-store"
)

// Handler returns the handler of the URLs under the ReadPrefix.
func (rp *ReadPath) Handler() http.Handler {
	mux := http.NewServeMux()
	prefix := rp.prefix.Path
	mux.Handle("GET "+prefix+"/ca.pem", rp.instrument("", "ca",
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Content-Type", chainType)
			w.Header().Set("Cache-Control", cacheImmutable)
			w.Write(rp.caPEM)
		})))
	// The issuance log is served under log/, from the files in issuance/.
	for dir, log := range map[string]string{"log": "issuance", "evidence": "evidence"} {
		mux.Handle("GET "+prefix+"/"+dir+"/1/checkpoint", rp.instrument(log, "checkpoint",
			rp.file("text/plain; charset=utf-8", cacheNever, false, func(*http.Request) string {
				return log + "/checkpoint"
			})))
		mux.Handle("GET "+prefix+"/"+dir+"/1/tile/{path...}", rp.instrument(log, "tile",
			rp.file("application/octet-stream", cacheImmutable, false, func(r *http.Request) string {
				return log + "/tile/" + r.PathValue("path")
			})))
		mux.Handle("GET "+prefix+"/"+dir+"/1/tile/entries/{path...}", rp.instrument(log, "entries",
			rp.file("application/octet-stream", cacheImmutable, true, func(r *http.Request) string {
				return log + "/tile/entries/" + r.PathValue("path")
			})))
	}
	mux.Handle("GET "+prefix+"/log/1/subtrees/{path...}", rp.instrument("issuance", "subtrees",
		rp.file("application/octet-stream", cacheImmutable, false, func(r *http.Request) string {
			return "subtrees/" + r.PathValue("path")
		})))
	mux.Handle("GET "+prefix+"/log/1/landmarks", rp.instrument("issuance", "landmarks",
		rp.file("text/plain; charset=utf-8", cacheNever, false, func(*http.Request) string {
			return "landmarks"
		})))
	certificate := rp.instrument("issuance", "certificate", http.HandlerFunc(rp.serveCertificate))
	mux.Handle("GET "+prefix+"/certificate/1/{date}/{id}", certificate)
	mux.Handle("POST "+prefix+"/certificate/1/{date}/{id}", certificate)
	landmarkCertificate := rp.instrument("issuance", "landmark", http.HandlerFunc(rp.serveLandmark))
	mux.Handle("GET "+prefix+"/certificate/1/{date}/{id}/landmark", landmarkCertificate)
	mux.Handle("POST "+prefix+"/certificate/1/{date}/{id}/landmark", landmarkCertificate)
	return mux
}

// instrument returns h with request metrics labeled with log and kind.
func (rp *ReadPath) instrument(log, kind string, h http.Handler) http.Handler {
	labels := prometheus.Labels{"log": log, "kind": kind}
	h = promhttp.InstrumentHandlerDuration(rp.reqDuration.MustCurryWith(labels), h)
	h = promhttp.InstrumentHandlerResponseSize(rp.resSize.MustCurryWith(labels), h)
	return promhttp.InstrumentHandlerCounter(rp.reqCount.MustCurryWith(labels), h)
}

// file returns a handler that serves the file named by fileName from the local
// directory. If gzip is set, the file is compressed at rest, and is served
// with Content-Encoding: gzip regardless of the Accept-Encoding of the request,
// as allowed by c2sp.org/tlog-tiles.
func (rp *ReadPath) file(contentType, cacheControl string, gzip bool, fileName func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := fileName(r)
		// Wildcards can match percent-encoded slashes.
		if !fs.ValidPath(name) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", cacheControl)
		if gzip {
			w.Header().Set("Content-Encoding", "gzip")
		}
		http.ServeFileFS(w, r, rp.files, name)
	})
}

// filesOnlyFS hides directories, so [http.ServeFileFS] serves 404s instead of
// directory listings (and of redirects to them).
type filesOnlyFS struct {
	fsys fs.FS
}

func (f filesOnlyFS) Open(name string) (fs.File, error) {
	file, err := f.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return file, nil
}

const (
	chainType      = "application/pem-certificate-chain"
	propertiesType = "application/pem-certificate-chain-with-properties"
)

// serveCertificate serves a standalone certificate, as the ACME certificate
// resource of RFC 8555, Section 7.4.2.
func (rp *ReadPath) serveCertificate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Expose-Headers", "Link, Retry-After")
	w.Header().Set("Link", `<`+rp.directory+`>;rel="index"`)
	cacheControl := cacheImmutable
	if r.Method == http.MethodPost {
		w.Header().Set("Replay-Nonce", rp.nonces.Mint())
		cacheControl = cacheNever
	}

	_, tbs, standalone, err := rp.readCertificate(r)
	if err != nil {
		writeError(w, err)
		return
	}

	// The certificate file has the proof up to the signatures field, and the
	// subtrees file has the signatures.
	s := cryptobyte.String(standalone)
	var start, end uint64
	if !s.Skip(2) || !s.ReadUint48(&start) || !s.ReadUint48(&end) {
		writeError(w, acmeerrors.Internal("malformed certificate file"))
		return
	}
	signatures, err := rp.readFile("subtrees/" + indexPath(int64(start)) + "-" + strconv.FormatUint(end, 10))
	if err != nil {
		writeError(w, err)
		return
	}
	cert, cerr := mtc.Certificate(tbs, slices.Concat(standalone, signatures))
	if cerr != nil {
		writeError(w, acmeerrors.Internal("couldn't assemble certificate: %w", cerr))
		return
	}

	// The landmark-relative certificate is at the same URL with /landmark
	// appended, see doc/urls.md.
	w.Header().Add("Link", `<`+rp.prefix.String()+`/certificate/1/`+r.PathValue("date")+`/`+r.PathValue("id")+`/landmark>;rel="acme-optional-alternate"`)
	rp.writeCertificate(w, r, cacheControl, cert, func() ([]byte, error) {
		return mtc.StandaloneProperties(rp.caID)
	})
}

// landmarkInterval and landmarkMargin control when to expect the next landmark
// to be allocated. The landmarker runs at the start of every landmarkInterval.
// landmarkMargin is how long a run can take to write the file, including a late
// start. They match the timer of magnolia-landmarker.
const (
	landmarkInterval = time.Hour
	landmarkMargin   = 5 * time.Minute
)

// serveLandmark serves a landmark-relative certificate, as an optional
// alternate of the standalone certificate, specified in
// draft-ietf-plants-merkle-tree-certs-09, Section 9.1.
//
// It responds with a 202 until a landmark covers the certificate.
func (rp *ReadPath) serveLandmark(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Expose-Headers", "Link, Retry-After")
	w.Header().Set("Link", `<`+rp.directory+`>;rel="index"`)
	cacheControl := cacheImmutable
	if r.Method == http.MethodPost {
		w.Header().Set("Replay-Nonce", rp.nonces.Mint())
		cacheControl = cacheNever
	}

	index, tbs, _, err := rp.readCertificate(r)
	if err != nil {
		writeError(w, err)
		return
	}

	// Every issuer has a landmarks file, even before its first landmark, so
	// a missing file is an error.
	landmarks, lerr := landmark.Read(rp.files)
	if lerr != nil {
		writeError(w, acmeerrors.Internal("couldn't read landmarks: %w", lerr))
		return
	}
	if index >= landmarks.TreeSize() {
		// The landmarker runs at the start of every landmarkInterval, and can
		// take up to landmarkMargin to write the file. If now is within the
		// margin, the run of this interval might not be over, so the client
		// retries at the end of the margin. Otherwise, the client retries at
		// the end of the margin of the next interval.
		now := time.Now()
		next := now.Add(-landmarkMargin).Truncate(landmarkInterval).Add(landmarkInterval + landmarkMargin)
		w.Header().Set("Retry-After", strconv.Itoa(int(next.Sub(now)/time.Second)+1))
		w.Header().Set("Cache-Control", cacheNever)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	l, start, end, ok := landmarks.Subtree(index)
	if !ok {
		// The landmark is not in the file anymore, so it expired, and the
		// certificate must have expired before it.
		writeError(w, errCertificateNotFound)
		return
	}
	inclusion, perr := torchwood.ProveRecordInSubtree(start, end, index, tileHashes{rp.files, l.TreeSize})
	if perr != nil {
		writeError(w, acmeerrors.Internal("couldn't prove inclusion in landmark %d: %w", l.Number, perr))
		return
	}
	proof, perr := (&mtc.Proof{Start: start, End: end, InclusionProof: inclusion}).Bytes()
	if perr != nil {
		writeError(w, acmeerrors.Internal("couldn't encode landmark proof: %w", perr))
		return
	}
	cert, cerr := mtc.Certificate(tbs, proof)
	if cerr != nil {
		writeError(w, acmeerrors.Internal("couldn't assemble certificate: %w", cerr))
		return
	}
	rp.writeCertificate(w, r, cacheControl, cert, func() ([]byte, error) {
		return mtc.LandmarkProperties(rp.caID, l.Number)
	})
}

// tileHashes is a [tlog.HashReader] for the tree of the issuance log at size,
// which must be the size of a checkpoint. It reads the hashes from the tiles
// of the log, and does not check them against a checkpoint.
type tileHashes struct {
	files fs.FS
	size  int64
}

func (th tileHashes) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	tiles := make(map[tlog.Tile][]byte)
	hashes := make([]tlog.Hash, 0, len(indexes))
	for _, index := range indexes {
		t := tlog.TileForIndex(torchwood.TileHeight, index)
		t.W = torchwood.TileWidth
		data, ok := tiles[t]
		if !ok {
			var err error
			data, err = th.readTile(t)
			if err != nil {
				return nil, err
			}
			tiles[t] = data
		}
		t.W = len(data) / tlog.HashSize
		h, err := tlog.HashFromTile(t, data, index)
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, h)
	}
	return hashes, nil
}

// readTile reads the full tile t. If the tile is not full yet, it reads the
// partial tile of the tree of th.size. The CA wrote that partial tile with
// the checkpoint of that size, and magnolia-prune only removes it once there
// is a full tile.
func (th tileHashes) readTile(t tlog.Tile) ([]byte, error) {
	data, err := fs.ReadFile(th.files, "issuance/"+torchwood.TilePath(t))
	if errors.Is(err, fs.ErrNotExist) {
		// A hash at level TileHeight * t.L covers 2^(TileHeight * t.L)
		// entries, so the tree of th.size has th.size >> (TileHeight * t.L)
		// of them. The tile starts at hash t.N * TileWidth of that level.
		w := th.size>>(torchwood.TileHeight*t.L) - t.N*torchwood.TileWidth
		if w <= 0 || w >= torchwood.TileWidth {
			return nil, err
		}
		t.W = int(w)
		data, err = fs.ReadFile(th.files, "issuance/"+torchwood.TilePath(t))
	}
	if err != nil {
		return nil, err
	}
	if len(data) != t.W*tlog.HashSize {
		return nil, fmt.Errorf("tile %s is %d bytes", torchwood.TilePath(t), len(data))
	}
	return data, nil
}

// readCertificate reads the file of the certificate at the <date> and <id> of
// a certificate URL. It returns the index of the certificate, its
// TBSCertificate, and the MTCProof of its standalone certificate up to the
// signatures field.
func (rp *ReadPath) readCertificate(r *http.Request) (index int64, tbs, standalone []byte, err acmeerrors.Error) {
	date := r.PathValue("date")
	day, perr := time.Parse(time.DateOnly, date)
	if perr != nil || day.Format(time.DateOnly) != date {
		return 0, nil, nil, errCertificateNotFound
	}
	// <date> is the notAfter UTC date of the certificate, so the certificate
	// expired by the end of it. Expired certificates are not served, whether
	// or not their files are still there.
	if !time.Now().Before(day.AddDate(0, 0, 1)) {
		return 0, nil, nil, errCertificateNotFound
	}

	// <index> is e.g. 1234567-ABCDEFGH in a URL.
	indexString, token, _ := strings.Cut(r.PathValue("id"), "-")
	index, perr = strconv.ParseInt(indexString, 10, 64)
	if perr != nil || index <= 0 || index >= 1<<48 || strconv.FormatInt(index, 10) != indexString {
		return 0, nil, nil, errCertificateNotFound
	}
	if len(token) != 8 || strings.ContainsFunc(token, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '2' || r > '7')
	}) {
		return 0, nil, nil, errCertificateNotFound
	}

	// The on-disk name is e.g. x001/x234/567-ABCDEFGH.
	file, err := rp.readFile("certs/" + date + "/" + indexPath(index) + "-" + token)
	if err != nil {
		return 0, nil, nil, err
	}

	// The file is the TBSCertificate followed by the MTCProof of the
	// standalone certificate up to the signatures field.
	s := cryptobyte.String(file)
	var t cryptobyte.String
	if !s.ReadASN1Element(&t, asn1.SEQUENCE) {
		return 0, nil, nil, acmeerrors.Internal("malformed certificate file")
	}
	return index, t, s, nil
}

// writeCertificate writes a response with the certificate cert, and with the
// result of properties if the request accepts certificate properties.
func (rp *ReadPath) writeCertificate(w http.ResponseWriter, r *http.Request, cacheControl string, cert []byte, properties func() ([]byte, error)) {
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})

	contentType := chainType
	if acceptsProperties(r) {
		properties, err := properties()
		if err != nil {
			writeError(w, acmeerrors.Internal("couldn't encode certificate properties: %w", err))
			return
		}
		contentType = propertiesType
		body = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties}), body...)
	}

	w.Header().Set("Vary", "Accept")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.Write(body)
}

var errCertificateNotFound = acmeerrors.Custom("certificateNotFound", 404, "certificate does not exist")

// indexPath formats n like a tile index in c2sp.org/tlog-tiles paths, like
// magnolia-ca does in file names.
func indexPath(n int64) string {
	s := fmt.Sprintf("%03d", n%1000)
	for n >= 1000 {
		n /= 1000
		s = fmt.Sprintf("x%03d/", n%1000) + s
	}
	return s
}

// readFile reads a file that makes up a certificate.
func (rp *ReadPath) readFile(name string) ([]byte, acmeerrors.Error) {
	b, err := fs.ReadFile(rp.files, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errCertificateNotFound
	}
	if err != nil {
		return nil, acmeerrors.Internal("couldn't read certificate file: %w", err)
	}
	return b, nil
}

// acceptsProperties reports whether the request lists
// application/pem-certificate-chain-with-properties in its Accept header.
func acceptsProperties(r *http.Request) bool {
	for _, accept := range r.Header.Values("Accept") {
		for v := range strings.SplitSeq(accept, ",") {
			if mediaType, _, err := mime.ParseMediaType(v); err == nil && mediaType == propertiesType {
				return true
			}
		}
	}
	return false
}

func writeError(w http.ResponseWriter, err acmeerrors.Error) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", cacheNever)
	for k, v := range err.Headers() {
		w.Header().Set(k, v)
	}
	w.WriteHeader(err.Status())
	json.MarshalWrite(w, acmeerrors.Render(err))
}

// CheckHealth returns an error if the checkpoint of the issuance log is not
// signed by the CA cosigner, if the checkpoint of the evidence log is not
// signed by the evidence log, or if either is older than maxAge.
func (rp *ReadPath) CheckHealth(maxAge time.Duration) error {
	issuanceOrigin := oidPrefix + rp.caID.String() + ".0.1"
	var errs []error
	if err := rp.checkCheckpoint("issuance/checkpoint", issuanceOrigin, rp.caVerifier, maxAge); err != nil {
		errs = append(errs, fmt.Errorf("issuance log: %w", err))
	}
	if err := rp.checkCheckpoint("evidence/checkpoint", rp.evVerifier.Name(), rp.evVerifier, maxAge); err != nil {
		errs = append(errs, fmt.Errorf("evidence log: %w", err))
	}
	return errors.Join(errs...)
}

func (rp *ReadPath) checkCheckpoint(name, origin string, verifier *torchwood.CosignatureVerifier, maxAge time.Duration) error {
	signedCheckpoint, err := fs.ReadFile(rp.files, name)
	if err != nil {
		return fmt.Errorf("failed to read checkpoint: %w", err)
	}
	n, err := note.Open(signedCheckpoint, note.VerifierList(verifier))
	if err != nil {
		return fmt.Errorf("failed to verify checkpoint: %w", err)
	}
	checkpoint, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return fmt.Errorf("failed to parse checkpoint: %w", err)
	}
	if checkpoint.Origin != origin {
		return fmt.Errorf("origin mismatch: %q != %q", checkpoint.Origin, origin)
	}
	t, err := torchwood.CosignatureTimestamp(n.Sigs[0])
	if err != nil {
		return fmt.Errorf("failed to parse signature timestamp: %w", err)
	}
	if ct := time.Unix(t, 0); time.Since(ct) > maxAge {
		return fmt.Errorf("checkpoint is too old: %v", ct)
	}
	return nil
}
