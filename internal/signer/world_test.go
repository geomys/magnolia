package signer_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/signer"
	"geomys.org/magnolia/internal/signer/simdisk"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/tlog"
)

// A tree identifies the contents of a tree. The tree has n entries. The first
// fork of them are those of the main version of the log, and the others are
// unique to that value of fork.
//
// This makes it easy to tell if two trees are consistent without looking at
// their hashes, and so without relying on the code under test.
type tree struct{ n, fork int64 }

const noFork = math.MaxInt64

func (t tree) String() string {
	if t.n <= t.fork {
		return strconv.FormatInt(t.n, 10)
	}
	return fmt.Sprintf("%d~%d", t.n, t.fork)
}

func parseTree(s string) (tree, error) {
	size, fork, forked := strings.Cut(s, "~")
	t := tree{fork: noFork}
	var err error
	if t.n, err = strconv.ParseInt(size, 10, 64); err != nil {
		return t, err
	}
	if forked {
		t.fork, err = strconv.ParseInt(fork, 10, 64)
	}
	return t.prefix(t.n), err
}

// prefix returns the tree with the first n entries of t.
func (t tree) prefix(n int64) tree {
	if n <= t.fork {
		return tree{n, noFork}
	}
	return tree{n, t.fork}
}

// extends returns whether the entries of t start with all the entries of old.
func (t tree) extends(old tree) bool { return old.n <= t.n && t.prefix(old.n) == old }

// A version is the main version or a fork of a log, as a hash reader.
type version struct {
	log    string
	fork   int64
	n      int64
	hashes []tlog.Hash
}

func (v *version) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, x := range indexes {
		out[i] = v.hashes[x]
	}
	return out, nil
}

func (v *version) grow(n int64) {
	for ; v.n < n; v.n++ {
		entry := fmt.Sprintf("%s entry %d", v.log, v.n)
		if v.n >= v.fork {
			entry += fmt.Sprintf(" of fork %d", v.fork)
		}
		h, err := tlog.StoredHashes(v.n, []byte(entry), v)
		if err != nil {
			panic(err)
		}
		v.hashes = append(v.hashes, h...)
	}
}

// An hsmKey is a key on the simulated HSM. It checks the invariants on every
// message it is asked to sign.
type hsmKey struct {
	crypto.Signer
	w    *world
	name string
	log  string // the only log it can sign, or empty for any
	crl  bool   // whether it can sign CRLs
}

func (k *hsmKey) id() string {
	v, err := torchwood.NewCosignatureVerifierFromKey(k.name, k.Public())
	if err != nil {
		panic(err)
	}
	return signer.KeyID(v)
}

func (k *hsmKey) Sign(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.w.disk.Off() {
		return nil, errors.New("the power is out")
	}
	if k.w.failHSM {
		k.w.failHSM = false
		return nil, errors.New("simulated HSM failure")
	}
	if err := k.w.checkSigned(k, msg); err != nil {
		k.w.violations = append(k.w.violations, err)
	}
	return k.Signer.Sign(rand, msg, opts)
}

// A world is a signer, along with its HSM and its disk, and a model of what the
// signer should do.
type world struct {
	t    testing.TB
	disk *simdisk.Disk
	s    *signer.Signer // nil if the signer is not running
	http http.Handler

	keys     map[string]*hsmKey
	versions map[string]*version
	trees    map[string]tree // by origin and hash, for the trees that were generated

	// heads are the expected heads, by log. If maybe is not nil, the outcome of an
	// update is unknown, and maybe are the heads if it succeeded.
	heads, maybe map[string]tree

	fault   string // the fault that is waiting to happen
	faulted bool   // the fault happened during this step
	broken  bool   // the signer returned a database error
	failHSM bool

	// signed is the largest tree each key signed, by key and origin.
	signed     map[string]tree
	violations []error

	// durable is the last result of durableHeads, and durableAt is the number
	// of changes to the disk at that time.
	durable   []map[string]tree
	durableAt int
}

// newWorld returns a world with no logs, and with the keys ca, evidence, and
// ed25519. The evidence key can only sign the evidence log. Only the ca
// key can sign CRLs.
func newWorld(t testing.TB, seed uint64) *world {
	w := &world{
		t: t, disk: simdisk.New(seed),
		keys:     make(map[string]*hsmKey),
		versions: make(map[string]*version), trees: make(map[string]tree),
		heads: make(map[string]tree), signed: make(map[string]tree),
	}
	t.Cleanup(func() {
		w.stop()
		w.disk.Remove()
	})
	if err := signer.Create(w.disk.Path("signer.db")); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"ca", "evidence", "ed25519"} {
		key := &hsmKey{w: w, name: "example.com/" + name, crl: name == "ca"}
		seed := bytes.Repeat([]byte{byte(i)}, 32)
		if name == "ed25519" {
			key.Signer = ed25519.NewKeyFromSeed(seed)
		} else {
			s, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
			if err != nil {
				t.Fatal(err)
			}
			key.Signer = s
		}
		if name == "evidence" {
			key.log = "evidence"
		}
		w.keys[name] = key
	}
	if err := w.start(); err != nil {
		t.Fatal(err)
	}
	return w
}

func origin(log string) string { return "example.com/" + log }

func (w *world) version(log string, t tree) *version {
	name := fmt.Sprintf("%s~%d", log, t.prefix(t.n).fork)
	if w.versions[name] == nil {
		w.versions[name] = &version{log: log, fork: t.fork}
	}
	w.versions[name].grow(t.n)
	return w.versions[name]
}

// hash returns the root hash of a tree, and records it in w.trees.
func (w *world) hash(log string, t tree) signer.Tree {
	h, err := tlog.TreeHash(t.n, w.version(log, t))
	if err != nil {
		w.t.Fatal(err)
	}
	if t.n == 0 {
		h = emptyHash
	}
	w.trees[origin(log)+h.String()] = t
	return signer.Tree{N: t.n, Hash: h}
}

func (w *world) stop() {
	if w.s != nil {
		w.s.Close()
		w.s = nil
	}
}

// start opens the database, and checks that the heads are the expected ones.
func (w *world) start() error {
	w.stop()
	w.broken = false
	var keys []signer.Key
	for _, name := range slices.Sorted(maps.Keys(w.keys)) {
		k, err := torchwood.NewCosignatureSigner(w.keys[name].name, w.keys[name])
		if err != nil {
			return err
		}
		o := signer.AnyOrigin
		if log := w.keys[name].log; log != "" {
			o = origin(log)
		}
		var crlSigner crypto.Signer
		if w.keys[name].crl {
			crlSigner = w.keys[name]
		}
		keys = append(keys, signer.Key{CosignatureSigner: k, Origin: o, CRLSigner: crlSigner})
	}
	s, err := signer.Open(w.disk.Path("signer.db"), keys)
	if err != nil {
		return err
	}
	w.s, w.http = s, s.Handler(slog.New(slog.DiscardHandler))
	return nil
}

// readHeads returns all the heads in the signer.
func (w *world) readHeads(s *signer.Signer) (map[string]tree, error) {
	heads, err := s.Heads()
	if err != nil {
		return nil, err
	}
	out := make(map[string]tree)
	for o, h := range heads {
		t, ok := w.trees[o+h.Hash.String()]
		if !ok || t.n != h.N {
			return nil, fmt.Errorf("head of %q is an unknown tree of size %d", o, h.N)
		}
		out[strings.TrimPrefix(o, "example.com/")] = t
	}
	return out, nil
}

// checkHeads checks that the heads in the signer are the expected ones. If the
// outcome of an update was unknown, it is settled, for all its logs at once.
func (w *world) checkHeads() error {
	got, err := w.readHeads(w.s)
	if err != nil {
		if w.faulted {
			w.broken = true
			return nil
		}
		return fmt.Errorf("couldn't read heads: %w", err)
	}
	if w.maybe != nil && maps.Equal(got, w.maybe) {
		w.heads = w.maybe
	}
	w.maybe = nil
	if !maps.Equal(got, w.heads) {
		return fmt.Errorf("signer has heads %v, expected %v", got, w.heads)
	}
	return nil
}

// checkSigned checks the invariants on a message at the time it is signed:
//
//   - all the trees ever signed for the same log are consistent;
//   - if the power was cut now, the signed tree would be the head.
func (w *world) checkSigned(k *hsmKey, msg []byte) error {
	if bytes.HasPrefix(msg, []byte{0x30}) { // a SEQUENCE
		return w.checkSignedCRL(k, msg)
	}
	m, err := parseMessage(msg)
	if err != nil {
		return err
	}
	if m.name != "" && m.name != k.name {
		return fmt.Errorf("signed as %q with the key of %q", m.name, k.name)
	}
	log := strings.TrimPrefix(m.origin, "example.com/")
	if k.log != "" && k.log != log {
		return fmt.Errorf("signed %q with the key for %q", m.origin, k.log)
	}

	durable, err := w.durableHeads()
	if err != nil {
		return err
	}
	for _, heads := range durable {
		head, ok := heads[log]
		if !ok {
			return fmt.Errorf("signed %q, which is not durable", m.origin)
		}
		signed := head.prefix(m.end)
		if m.timestamp != 0 && (m.end != head.n || m.start != 0) {
			return fmt.Errorf("signed a checkpoint of size %d, but the durable head is %v", m.end, head)
		}
		h, err := torchwood.SubtreeHash(m.start, m.end, w.version(log, head))
		if err != nil || h != m.hash {
			return fmt.Errorf("signed [%d, %d), which is not in the durable head %v (%v)", m.start, m.end, head, err)
		}
		id := k.name + " " + m.origin
		if last, ok := w.signed[id]; ok && !last.extends(signed) && !signed.extends(last) {
			return fmt.Errorf("SPLIT VIEW: %q signed %v and %v of %q", k.name, last, signed, m.origin)
		}
		if signed.n >= w.signed[id].n {
			w.signed[id] = signed
		}
	}
	return nil
}

// durableHeads returns all the heads that the signer could have if the power was
// cut now.
func (w *world) durableHeads() ([]map[string]tree, error) {
	changes, synced := w.disk.Changes()
	if w.durable != nil && synced && changes == w.durableAt {
		return w.durable, nil
	}
	w.durable, w.durableAt = nil, changes
	seeds := []uint64{0}
	if !synced {
		// Lose everything, keep everything, or make a random selection.
		seeds = []uint64{0, 1, 2 + uint64(changes), 3 + uint64(changes)}
	}
	for _, seed := range seeds {
		disk := w.disk.Clone(seed)
		disk.PowerCut()
		s, err := signer.Open(disk.Path("signer.db"), nil)
		if err != nil {
			return nil, fmt.Errorf("database can't be opened after a power cut during a signature: %w", err)
		}
		heads, err := w.readHeads(s)
		s.Close()
		disk.Remove()
		if err != nil {
			return nil, err
		}
		w.durable = append(w.durable, heads)
	}
	return w.durable, nil
}

type message struct {
	name       string // empty for Ed25519
	timestamp  uint64
	origin     string
	start, end int64
	hash       tlog.Hash
}

// parseMessage parses a c2sp.org/tlog-cosignature signed message.
func parseMessage(msg []byte) (m message, err error) {
	if text, ok := strings.CutPrefix(string(msg), "cosignature/v1\n"); ok {
		time, checkpoint, _ := strings.Cut(text, "\n")
		if m.timestamp, err = strconv.ParseUint(strings.TrimPrefix(time, "time "), 10, 64); err != nil {
			return m, err
		}
		c, err := torchwood.ParseCheckpoint(checkpoint)
		m.origin, m.end, m.hash = c.Origin, c.N, c.Hash
		return m, err
	}
	s := cryptobyte.String(msg)
	var label, name, origin, hash []byte
	var start, end uint64
	if !s.ReadBytes(&label, 12) || string(label) != "subtree/v1\n\x00" ||
		!s.ReadUint8LengthPrefixed((*cryptobyte.String)(&name)) ||
		!s.ReadUint64(&m.timestamp) ||
		!s.ReadUint8LengthPrefixed((*cryptobyte.String)(&origin)) ||
		!s.ReadUint64(&start) || !s.ReadUint64(&end) ||
		!s.ReadBytes(&hash, 32) || !s.Empty() {
		return m, errors.New("malformed signed message")
	}
	m.name, m.origin, m.start, m.end, m.hash = string(name), string(origin), int64(start), int64(end), tlog.Hash(hash)
	return m, nil
}

// post makes a request, and returns the name of the result.
func (w *world) post(path string, req, resp any) string {
	body, err := json.Marshal(req)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.postBytes(path, body, resp)
}

func (w *world) postBytes(path string, body []byte, resp any) string {
	r := httptest.NewRequest("POST", path, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	w.http.ServeHTTP(rec, r)
	switch rec.Code {
	case http.StatusOK:
		if err := json.Unmarshal(rec.Body.Bytes(), resp); err != nil {
			w.t.Fatal(err)
		}
		return "ok"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not-found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusUnprocessableEntity:
		return "inconsistent"
	case http.StatusBadRequest:
		return "invalid"
	default:
		return "error"
	}
}
