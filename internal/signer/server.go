package signer

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// maxRequestSize is enough to sign a CRL with a million certificates, in case the
// CA has to revoke all the certificates of a shard. Each one takes about 40 bytes.
const maxRequestSize = 64 << 20

// HeadsRequest is the body of POST /heads. See [Signer.Heads].
type HeadsRequest struct{}

type HeadsResponse struct {
	Heads map[string]Tree `json:"heads"`
}

// UpdateRequest is the body of POST /update. See [Signer.Update].
type UpdateRequest struct {
	Logs []LogUpdate `json:"logs"`
}

type UpdateResponse struct{}

// SignCheckpointRequest is the body of POST /sign-checkpoint. See
// [Signer.SignCheckpoint].
type SignCheckpointRequest struct {
	Key    string `json:"key"`
	Origin string `json:"origin"`
	Tree   Tree   `json:"tree"`
}

type SignCheckpointResponse struct {
	Signature []byte `json:"signature"`
}

// SignSubtreeRequest is the body of POST /sign-subtree. See
// [Signer.SignSubtree].
type SignSubtreeRequest struct {
	Key    string                 `json:"key"`
	Origin string                 `json:"origin"`
	Tree   Tree                   `json:"tree"`
	Start  int64                  `json:"start"`
	End    int64                  `json:"end"`
	Hash   tlog.Hash              `json:"hash"`
	Proof  torchwood.SubtreeProof `json:"proof"`
}

type SignSubtreeResponse struct {
	Signature []byte `json:"signature"`
}

// SignCRLRequest is POST /sign-crl?key=Key, with TBS as the body. See
// [Signer.SignCRL].
type SignCRLRequest struct {
	Key string
	TBS []byte
}

// LogValue replaces the CRL, which can be very large, with its hash.
func (r SignCRLRequest) LogValue() slog.Value {
	return slog.GroupValue(slog.String("key", r.Key), slog.Int("size", len(r.TBS)),
		slog.String("sha256", fmt.Sprintf("%x", sha256.Sum256(r.TBS))))
}

type SignCRLResponse struct {
	Signature []byte `json:"signature"`
}

// Handler returns the HTTP API of the signer.
//
// All the requests are POSTs. The body is JSON, except in a [SignCRLRequest]. The
// errors are plain text, with status 403 for [ErrForbidden], 404 for
// [ErrNotFound], 409 for [ErrConflict], and 422 for [ErrInconsistent].
func (s *Signer) Handler(log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /heads", handler(log, readJSON, func(HeadsRequest) (HeadsResponse, error) {
		heads, err := s.Heads()
		resp := HeadsResponse{make(map[string]Tree)}
		for origin, head := range heads {
			resp.Heads[origin] = Tree(head)
		}
		return resp, err
	}))
	mux.Handle("POST /update", handler(log, readJSON, func(r UpdateRequest) (UpdateResponse, error) {
		return UpdateResponse{}, s.Update(r.Logs)
	}))
	mux.Handle("POST /sign-checkpoint", handler(log, readJSON, func(r SignCheckpointRequest) (SignCheckpointResponse, error) {
		sig, err := s.SignCheckpoint(r.Key, r.Origin, tlog.Tree(r.Tree))
		return SignCheckpointResponse{sig}, err
	}))
	mux.Handle("POST /sign-subtree", handler(log, readJSON, func(r SignSubtreeRequest) (SignSubtreeResponse, error) {
		sig, err := s.SignSubtree(r.Key, r.Origin, tlog.Tree(r.Tree), r.Start, r.End, r.Hash, r.Proof)
		return SignSubtreeResponse{sig}, err
	}))
	mux.Handle("POST /sign-crl", handler(log, readSignCRLRequest, func(r SignCRLRequest) (SignCRLResponse, error) {
		sig, err := s.SignCRL(r.Key, r.TBS)
		return SignCRLResponse{sig}, err
	}))
	return mux
}

func readJSON[Req any](r *http.Request) (req Req, err error) {
	err = json.UnmarshalRead(r.Body, &req, json.RejectUnknownMembers(true))
	return req, err
}

func readSignCRLRequest(r *http.Request) (req SignCRLRequest, err error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return req, err
	}
	if len(query) != 1 || len(query["key"]) != 1 {
		return req, errors.New("the only query parameter must be key")
	}
	req.Key = query.Get("key")
	req.TBS, err = io.ReadAll(r.Body)
	return req, err
}

func handler[Req, Resp any](log *slog.Logger, read func(*http.Request) (Req, error), f func(Req) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)
		req, err := read(r)
		if err != nil {
			log.Warn("invalid request", "path", r.URL.Path, "err", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := f(req)
		if err != nil {
			log.Warn("request failed", "path", r.URL.Path, "request", req, "err", err)
			http.Error(w, err.Error(), errorStatus(err))
			return
		}
		log.Info("request", "path", r.URL.Path, "request", req, "response", resp)
		w.Header().Set("Content-Type", "application/json")
		json.MarshalWrite(w, resp)
	})
}

func errorStatus(err error) int {
	switch {
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrConflict):
		return http.StatusConflict
	case errors.Is(err, ErrInconsistent):
		return http.StatusUnprocessableEntity
	default:
		return http.StatusInternalServerError
	}
}

// Serve serves the HTTP API of the signer on l, only to the client with the
// given certificate.
func (s *Signer) Serve(l net.Listener, log *slog.Logger, cert tls.Certificate, client *x509.Certificate) error {
	srv := &http.Server{
		Handler:      s.Handler(log),
		TLSConfig:    TLSConfig(cert, client),
		ErrorLog:     slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  5 * time.Minute,
		Protocols:    new(http.Protocols),
	}
	srv.Protocols.SetHTTP1(true)
	return srv.ServeTLS(l, "", "")
}

// TLSConfig returns the configuration for both sides of the connection to the
// signer. Each side only accepts the exact certificate of the other, so the
// contents of the certificates, such as names and expiration, don't matter.
func TLSConfig(cert tls.Certificate, peer *x509.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{cert},

		// The default verification is replaced by VerifyConnection. crypto/tls
		// still checks that the peer has the private key.
		ClientAuth:         tls.RequireAnyClientCert,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !cs.PeerCertificates[0].Equal(peer) {
				return errors.New("unexpected peer certificate")
			}
			return nil
		},
	}
}
