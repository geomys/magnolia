package signer_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/signer"
	"golang.org/x/mod/sumdb/tlog"
)

func TestUnknownNames(t *testing.T) {
	w := newWorld(t, 0)
	if _, err := w.step("update issuance=1 -> ok"); err != nil {
		t.Fatal(err)
	}
	head := tlog.Tree(w.hash("issuance", tree{1, noFork}))
	for _, tt := range []struct{ key, origin string }{
		{"example.com/ca+00000000", origin("issuance")},
		{"", origin("issuance")},
		{w.keys["ca"].id(), origin("evidence")},
		{w.keys["ca"].id(), ""},
	} {
		if _, err := w.s.SignCheckpoint(tt.key, tt.origin, head); !errors.Is(err, signer.ErrNotFound) {
			t.Errorf("SignCheckpoint(%q, %q): got %v, want ErrNotFound", tt.key, tt.origin, err)
		}
		if _, err := w.s.SignSubtree(tt.key, tt.origin, head, 0, 1, head.Hash, nil); !errors.Is(err, signer.ErrNotFound) {
			t.Errorf("SignSubtree(%q, %q): got %v, want ErrNotFound", tt.key, tt.origin, err)
		}
	}
}

// TestRealFile uses the real SQLite VFS, which the other tests don't.
func TestRealFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signer.db")
	if _, err := signer.Open(path, nil); err == nil {
		t.Fatal("Open succeeded without a database")
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open created a file: %v", err)
	}
	if err := signer.Create(path); err != nil {
		t.Fatal(err)
	}
	s, err := signer.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	head := tlog.Tree{N: 5, Hash: tlog.RecordHash(nil)}
	if err := s.Update([]signer.LogUpdate{{Origin: "example.com", Tree: signer.Tree(head)}}); err != nil {
		t.Fatal(err)
	}

	// The database is locked for as long as a signer has it open.
	if s2, err := signer.Open(path, nil); err == nil {
		s2.Close()
		t.Error("two signers opened the same database")
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(nil); err == nil {
		t.Error("Update succeeded on a closed signer")
	}
	if err := signer.Create(path); err == nil {
		t.Error("Create succeeded on an existing database")
	}
	s, err = signer.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if heads, err := s.Heads(); err != nil || len(heads) != 1 || heads["example.com"] != head {
		t.Errorf("heads after reopening: got %v, %v", heads, err)
	}
}

// TestInvalidTrees checks trees and origins that can't be in a checkpoint. They
// must be rejected before they reach the database, or a client could stop the
// signer.
func TestInvalidTrees(t *testing.T) {
	w := newWorld(t, 0)
	h := tlog.RecordHash(nil)
	valid := torchwood.Checkpoint{Origin: "example.com", Tree: tlog.Tree{N: 1, Hash: h}}.String()
	for _, tt := range []struct {
		name string
		u    signer.LogUpdate
	}{
		{"EmptyOrigin", signer.LogUpdate{Tree: signer.Tree{N: 1, Hash: h}}},
		{"LongOrigin", signer.LogUpdate{Origin: strings.Repeat("a", 256), Tree: signer.Tree{N: 1, Hash: h}}},
		{"NewlineInOrigin", signer.LogUpdate{Origin: "a\nb", Tree: signer.Tree{N: 1, Hash: h}}},
		{"CheckpointInOrigin", signer.LogUpdate{Origin: strings.TrimSuffix(valid, "\n"), Tree: signer.Tree{N: 1, Hash: h}}},
		{"NegativeSize", signer.LogUpdate{Origin: "a", Tree: signer.Tree{N: -1, Hash: h}}},
		{"NegativeOldSize", signer.LogUpdate{Origin: "a", OldSize: -1, Tree: signer.Tree{N: 1, Hash: h}}},
		{"HugeSize", signer.LogUpdate{Origin: "a", Tree: signer.Tree{N: 1<<62 + 1, Hash: h}}},
		{"MaxSize", signer.LogUpdate{Origin: "a", Tree: signer.Tree{N: math.MaxInt64, Hash: h}}},
		{"WrongEmptyHash", signer.LogUpdate{Origin: "a", Tree: signer.Tree{N: 0, Hash: h}}},
		{"ProofFromEmpty", signer.LogUpdate{Origin: "a", Tree: signer.Tree{N: 1, Hash: h}, Proof: tlog.TreeProof{h}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := w.s.Update([]signer.LogUpdate{tt.u})
			if !errors.Is(err, signer.ErrInconsistent) && !errors.Is(err, signer.ErrConflict) {
				t.Errorf("got %v, want ErrInconsistent or ErrConflict", err)
			}
			if err := w.checkHeads(); err != nil {
				t.Error(err)
			}
		})
	}

	// The largest size can't be extended, but it must not hang the signer.
	largest := signer.LogUpdate{Origin: "a", Tree: signer.Tree{N: 1 << 62, Hash: h}}
	if err := w.s.Update([]signer.LogUpdate{largest}); err != nil {
		t.Fatal(err)
	}
	larger := signer.LogUpdate{Origin: "a", OldSize: 1 << 62, Tree: signer.Tree{N: math.MaxInt64, Hash: h}, Proof: make(tlog.TreeProof, 64)}
	if err := w.s.Update([]signer.LogUpdate{larger}); !errors.Is(err, signer.ErrInconsistent) {
		t.Errorf("got %v, want ErrInconsistent", err)
	}
}

// TestWireFormat checks the JSON encoding of the API.
func TestWireFormat(t *testing.T) {
	w := newWorld(t, 0)
	const h1 = "bjQLnP+zepicpUTmu3gKLHiQHT+zNzh2hRGjBhevoB0=" // of an empty entry
	replacer := strings.NewReplacer("KEY", w.keys["ca"].id(), "HASH", h1)
	crlPath := "/sign-crl?key=" + url.QueryEscape(w.keys["ca"].id())
	for _, tt := range []struct {
		path, req string
		code      int
		resp      string // prefix
	}{
		{"/update", `{"logs": [{"origin": "a", "old_size": 0, "tree": {"size": 1, "hash": "HASH"}, "proof": []}]}`, 200, `{}`},
		{"/heads", `{}`, 200, `{"heads":{"a":{"size":1,"hash":"HASH"}}}`},
		{"/sign-checkpoint", `{"key": "KEY", "origin": "a", "tree": {"size": 1, "hash": "HASH"}}`, 200, `{"signature":"`},
		{"/sign-checkpoint", `{"key": "KEY", "origin": "a"}`, 409, ``},
		{"/sign-checkpoint", `{"key": "KEY", "origin": "a", "tree": {"size": 1, "hash": "HASH", "x": 1}}`, 400, ``},
		{"/sign-subtree", `{"key": "KEY", "origin": "a", "tree": {"size": 1, "hash": "HASH"},
			"start": 0, "end": 1, "hash": "HASH", "proof": []}`, 200, `{"signature":"`},
		{crlPath, "\x30\x16\x02\x01\x01\x30\x00\x30\x00\x17\x0d261228000000Z", 200, `{"signature":"`},
		{crlPath, "", 403, ``},
		{crlPath, `{}`, 403, ``},
		{"/sign-subtree", `{"key": "KEY", "origin": "a", "start": 0, "end": 1, "hash": "HASH", "proof": []}`, 409, ``},
	} {
		rec := httptest.NewRecorder()
		w.http.ServeHTTP(rec, httptest.NewRequest("POST", tt.path, strings.NewReader(replacer.Replace(tt.req))))
		if rec.Code != tt.code || !strings.HasPrefix(rec.Body.String(), replacer.Replace(tt.resp)) {
			t.Errorf("%s %s: got %d %s, want %d %s", tt.path, tt.req, rec.Code, rec.Body, tt.code, tt.resp)
		}
	}
}

// FuzzRequests checks that no request can cause a database error, since that
// stops the signer until it is restarted.
func FuzzRequests(f *testing.F) {
	w := newWorld(f, 0)
	if _, err := w.step("update issuance=5 evidence=5 -> ok"); err != nil {
		f.Fatal(err)
	}
	add := func(path string, req any) {
		b, err := json.Marshal(req)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(path, b)
	}
	add("/heads", signer.HeadsRequest{})
	add("/sign-checkpoint", signer.SignCheckpointRequest{Key: w.keys["ca"].id(), Origin: origin("issuance"),
		Tree: w.hash("issuance", tree{5, noFork})})
	v := w.version("issuance", tree{8, noFork})
	proof, err := tlog.ProveTree(8, 5, v)
	if err != nil {
		f.Fatal(err)
	}
	add("/update", signer.UpdateRequest{Logs: []signer.LogUpdate{
		{Origin: origin("issuance"), OldSize: 5, Tree: w.hash("issuance", tree{8, noFork}), Proof: proof},
		{Origin: "new", Tree: signer.Tree{N: 3}}}})
	hash, err := torchwood.SubtreeHash(4, 5, v)
	if err != nil {
		f.Fatal(err)
	}
	subtree, err := torchwood.ProveSubtree(5, 4, 5, v)
	if err != nil {
		f.Fatal(err)
	}
	add("/sign-subtree", signer.SignSubtreeRequest{Key: w.keys["ca"].id(), Origin: origin("issuance"),
		Tree: w.hash("issuance", tree{5, noFork}), Start: 4, End: 5, Hash: hash, Proof: subtree})
	crlPath := "/sign-crl?key=" + url.QueryEscape(w.keys["ca"].id())
	f.Add(crlPath, crlMessages()["crl"])
	f.Fuzz(func(t *testing.T, path string, body []byte) {
		switch path {
		case "/heads", "/update", "/sign-checkpoint", "/sign-subtree", crlPath:
		default:
			return
		}
		rec := httptest.NewRecorder()
		w.http.ServeHTTP(rec, httptest.NewRequest("POST", path, bytes.NewReader(body)))
		if rec.Code >= 500 {
			t.Errorf("status %d: %s", rec.Code, rec.Body)
		}
		if _, err := w.s.Heads(); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(w.violations...); err != nil {
			w.violations = nil
			t.Error(err)
		}
	})
}

func TestInvalidRequests(t *testing.T) {
	w := newWorld(t, 0)
	const valid = `{"logs":[]}`
	crl, crlPath := string(crlMessages()["crl"]), "/sign-crl?key="+url.QueryEscape(w.keys["ca"].id())
	for _, tt := range []struct {
		name, method, path, body string
		status                   int
	}{
		{"Valid", "POST", "/update", valid, 200},
		{"GET", "GET", "/update", valid, 405},
		{"UnknownPath", "POST", "/", valid, 404},
		{"Empty", "POST", "/update", "", 400},
		{"UnknownField", "POST", "/update", `{"logs":[],"x":1}`, 400},
		{"DuplicateField", "POST", "/update", `{"logs":[],"logs":[]}`, 400},
		{"TrailingData", "POST", "/update", valid + "{}", 400},
		{"TooLarge", "POST", "/update", valid + strings.Repeat(" ", 64<<20), 400},
		{"CRLTooLarge", "POST", crlPath, strings.Repeat(" ", 64<<20+1), 400},
		{"CRLWithoutKey", "POST", "/sign-crl", crl, 400},
		{"CRLWithTwoKeys", "POST", crlPath + "&key=x", crl, 400},
		{"CRLUnknownParameter", "POST", crlPath + "&x=1", crl, 400},
		{"CRLInvalidQuery", "POST", crlPath + "&%zz", crl, 400},
		{"CRLValid", "POST", crlPath, crl, 200},
		{"InvalidUTF8", "POST", "/update", "{\"logs\":[{\"origin\":\"\xff\"}]}", 400},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			w.http.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body)))
			if rec.Code != tt.status {
				t.Errorf("got status %d, want %d: %s", rec.Code, tt.status, rec.Body)
			}
		})
	}
}

// newCertificate returns a self-signed certificate that is expired and has no
// names, because the signer only checks that it's the expected one.
func newCertificate(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Unix(1, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, c
}

func TestMutualTLS(t *testing.T) {
	w := newWorld(t, 0)
	serverCert, server := newCertificate(t)
	clientCert, client := newCertificate(t)
	otherCert, other := newCertificate(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go w.s.Serve(l, slog.New(slog.DiscardHandler), serverCert, client)
	url := "https://" + l.Addr().String()

	stolen := clientCert // the client's certificate, without its key
	stolen.PrivateKey = otherCert.PrivateKey
	noCert := signer.TLSConfig(clientCert, server)
	noCert.Certificates = nil
	oldTLS := signer.TLSConfig(clientCert, server)
	oldTLS.MinVersion, oldTLS.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	classical := signer.TLSConfig(clientCert, server)
	classical.CurvePreferences = []tls.CurveID{tls.X25519}
	for _, tt := range []struct {
		name   string
		config *tls.Config
		ok     bool
	}{
		{"Valid", signer.TLSConfig(clientCert, server), true},
		{"NoClientCertificate", noCert, false},
		{"WrongClientCertificate", signer.TLSConfig(otherCert, server), false},
		{"WrongClientKey", signer.TLSConfig(stolen, server), false},
		{"WrongServerCertificate", signer.TLSConfig(clientCert, other), false},
		{"TLS12", oldTLS, false},
		{"ClassicalKeyExchange", classical, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := signer.NewClient(url, tt.config)
			_, err := c.Heads(t.Context())
			if (err == nil) != tt.ok {
				t.Errorf("got %v, want success = %v", err, tt.ok)
			}
		})
	}
}

// TestConcurrentClients races clients that try to extend the same logs with
// different forks. In each round, only one of them can succeed.
func TestConcurrentClients(t *testing.T) {
	w := newWorld(t, 0)
	serverCert, server := newCertificate(t)
	clientCert, client := newCertificate(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go w.s.Serve(l, slog.New(slog.DiscardHandler), serverCert, client)
	c := signer.NewClient("https://"+l.Addr().String(), signer.TLSConfig(clientCert, server))

	const clients, rounds = 8, 10
	logs := []string{"issuance", "evidence"}
	head := tree{0, noFork}
	for range rounds {
		// Every client has a fork that starts at a different entry of the
		// update, except for the first one, which has none.
		var updates [clients][]signer.LogUpdate
		var trees [clients]tree
		for i := range clients {
			trees[i] = tree{head.n + clients, head.fork}
			if head.fork == noFork && i > 0 {
				trees[i].fork = head.n + int64(i)
			}
			for _, log := range logs {
				u := signer.LogUpdate{Origin: origin(log), OldSize: head.n, Tree: w.hash(log, trees[i])}
				if head.n > 0 {
					if u.Proof, err = tlog.ProveTree(trees[i].n, head.n, w.version(log, trees[i])); err != nil {
						t.Fatal(err)
					}
				}
				updates[i] = append(updates[i], u)
			}
		}
		var wg sync.WaitGroup
		var errs, signErrs, crlErrs [clients]error
		for i := range clients {
			wg.Go(func() {
				errs[i] = c.Update(t.Context(), updates[i])
				u := updates[i][i%2]
				_, signErrs[i] = c.SignCheckpoint(t.Context(), w.keys["ca"].id(), u.Origin, tlog.Tree(u.Tree))
				_, crlErrs[i] = c.SignCRL(t.Context(), w.keys["ca"].id(), crlMessages()["crl"])
			})
		}
		wg.Wait()
		if err := errors.Join(crlErrs[:]...); err != nil {
			t.Errorf("couldn't sign a CRL: %v", err)
		}
		winner := -1
		for i, err := range errs {
			switch {
			case err == nil && winner == -1:
				winner = i
			case err == nil:
				t.Fatalf("clients %d and %d both extended the same head", winner, i)
			case !errors.Is(err, signer.ErrConflict):
				t.Errorf("got %v, want ErrConflict", err)
			}
		}
		if winner == -1 {
			t.Fatal("no client succeeded")
		}
		for i, err := range signErrs {
			if trees[i] == trees[winner] && err != nil {
				t.Errorf("couldn't sign the head: %v", err)
			}
			if trees[i] != trees[winner] && !errors.Is(err, signer.ErrConflict) {
				t.Errorf("signing a tree that is not the head: got %v, want ErrConflict", err)
			}
		}
		head = trees[winner].prefix(trees[winner].n)
		heads, err := c.Heads(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, log := range logs {
			if heads[origin(log)] != tlog.Tree(w.hash(log, head)) {
				t.Errorf("head of %q is not from the successful update", log)
			}
		}
	}
	if err := errors.Join(w.violations...); err != nil {
		t.Error(err)
	}
}
