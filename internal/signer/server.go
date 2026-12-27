package signer

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// maxRequestSize is enough to update hundreds of logs at once. A proof has at
// most 64 hashes, for less than 4 KiB of JSON.
const maxRequestSize = 1 << 20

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

// Handler returns the HTTP API of the signer.
//
// All the requests are POSTs with a JSON body. The errors are plain text, with
// status 403 for [ErrForbidden], 404 for [ErrNotFound], 409 for [ErrConflict],
// and 422 for [ErrInconsistent].
func (s *Signer) Handler(log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /heads", handler(log, func(HeadsRequest) (HeadsResponse, error) {
		heads, err := s.Heads()
		resp := HeadsResponse{make(map[string]Tree)}
		for origin, head := range heads {
			resp.Heads[origin] = Tree(head)
		}
		return resp, err
	}))
	mux.Handle("POST /update", handler(log, func(r UpdateRequest) (UpdateResponse, error) {
		return UpdateResponse{}, s.Update(r.Logs)
	}))
	mux.Handle("POST /sign-checkpoint", handler(log, func(r SignCheckpointRequest) (SignCheckpointResponse, error) {
		sig, err := s.SignCheckpoint(r.Key, r.Origin, tlog.Tree(r.Tree))
		return SignCheckpointResponse{sig}, err
	}))
	mux.Handle("POST /sign-subtree", handler(log, func(r SignSubtreeRequest) (SignSubtreeResponse, error) {
		sig, err := s.SignSubtree(r.Key, r.Origin, tlog.Tree(r.Tree), r.Start, r.End, r.Hash, r.Proof)
		return SignSubtreeResponse{sig}, err
	}))
	return mux
}

func handler[Req, Resp any](log *slog.Logger, f func(Req) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Req
		body := http.MaxBytesReader(w, r.Body, maxRequestSize)
		if err := json.UnmarshalRead(body, &req, json.RejectUnknownMembers(true)); err != nil {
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
