// Package mirrortest provides an in-memory c2sp.org/tlog-mirror mirror for
// tests.
package mirrortest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/tlogmirror"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A Mirror is an in-memory mirror. It implements add-checkpoint, add-entries
// and sign-subtree, with all the verification of a real mirror.
//
// Like a real mirror, it finishes handling a request even if the client stops
// waiting for the response.
type Mirror struct {
	t      testing.TB
	signer *torchwood.CosignatureSigner
	hc     *http.Client

	mu        sync.Mutex
	logs      map[string]*mirroredLog
	intercept func(r *http.Request) (status int)
}

type mirroredLog struct {
	keys []note.Verifier

	// pending is the pending checkpoint, nil until the first add-checkpoint.
	pending *checkpoint
	// mirror is the mirror checkpoint, nil until the first upload completes.
	mirror *checkpoint
	// entries are the entries of the log and the pending entries. Its length
	// is the next entry.
	entries [][]byte
	// tickets are the checkpoints a ticket was handed out for. A ticket is
	// the only way to upload up to a checkpoint that is no longer pending.
	tickets map[string]*checkpoint
}

// A checkpoint is a checkpoint signed by the log.
type checkpoint struct {
	torchwood.Checkpoint
	text   string
	sigs   []note.Signature
	ticket []byte
}

const submissionPrefix = "http://mirror.example/submit"

// New returns a Mirror with a new ML-DSA-44 cosigner key and the given name.
//
// If the test uses a testing/synctest bubble, New must be called inside it.
func New(t testing.TB, name string) *Mirror {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := torchwood.NewCosignatureSigner(name, key)
	if err != nil {
		t.Fatal(err)
	}
	m := &Mirror{t: t, signer: signer, logs: make(map[string]*mirroredLog)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /submit/add-checkpoint", m.handle(m.addCheckpoint))
	mux.HandleFunc("POST /submit/add-entries", m.handle(m.addEntries))
	mux.HandleFunc("POST /submit/sign-subtree", m.handle(m.signSubtree))
	m.hc = httptest.NewTestServer(t, mux).Client()
	return m
}

// AddLog makes the mirror accept a log, with the keys of its checkpoints.
func (m *Mirror) AddLog(origin string, keys ...note.Verifier) {
	m.t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.logs[origin] != nil {
		m.t.Fatalf("mirror %s: log %q added twice", m.signer.Name(), origin)
	}
	m.logs[origin] = &mirroredLog{keys: keys, tickets: make(map[string]*checkpoint)}
}

// Client returns a client for the mirror, over an in-memory connection.
func (m *Mirror) Client() *tlogmirror.Client {
	m.t.Helper()
	c, err := tlogmirror.NewClient(submissionPrefix, m.signer.Verifier(), m.hc)
	if err != nil {
		m.t.Fatal(err)
	}
	return c
}

// Size returns the size of the mirror checkpoint of a log.
func (m *Mirror) Size(origin string) int64 {
	m.t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.logs[origin]
	if l == nil {
		m.t.Fatalf("mirror %s: unknown log %q", m.signer.Name(), origin)
	}
	if l.mirror == nil {
		return 0
	}
	return l.mirror.N
}

// Entries returns the entries of a log the mirror holds, which can be more
// than those of its mirror checkpoint while an upload is incomplete.
func (m *Mirror) Entries(origin string) [][]byte {
	m.t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.logs[origin]
	if l == nil {
		m.t.Fatalf("mirror %s: unknown log %q", m.signer.Name(), origin)
	}
	return slices.Clone(l.entries)
}

// Intercept sets a function called with each request before it is handled.
// If it returns a non-zero status, the mirror responds with it instead.
//
// f can read the request body, and can block. A nil f removes the function.
func (m *Mirror) Intercept(f func(r *http.Request) (status int)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.intercept = f
}

// Sync brings the mirror to checkpoint, reading the log from tiles, with the
// client calls a synchronizer would make. It returns the size of checkpoint.
//
// tiles must return entry bundles (tiles with level -1) uncompressed.
func (m *Mirror) Sync(t testing.TB, checkpoint []byte, tiles torchwood.TileReader) (size int64) {
	t.Helper()
	ctx := t.Context()
	i := bytes.LastIndex(checkpoint, []byte("\n\n"))
	if i < 0 {
		t.Fatalf("mirror %s: malformed checkpoint", m.signer.Name())
	}
	cp, err := torchwood.ParseCheckpoint(string(checkpoint[:i+1]))
	if err != nil {
		t.Fatalf("mirror %s: %v", m.signer.Name(), err)
	}
	hashes := torchwood.TileHashReaderWithContext(ctx, cp.Tree, tiles)
	c := m.Client()

	// The mirror says where its pending checkpoint is when the guess is wrong.
	old, moved := int64(0), false
	for range 3 {
		var proof tlog.TreeProof
		if old > 0 {
			proof, err = tlog.ProveTree(cp.N, old, hashes)
			if err != nil {
				t.Fatalf("mirror %s: proving %d from %d: %v", m.signer.Name(), cp.N, old, err)
			}
		}
		err = c.AddCheckpoint(ctx, old, proof, checkpoint)
		if conflict, ok := errors.AsType[*tlogmirror.ConflictError](err); ok {
			if conflict.Size > cp.N {
				t.Fatalf("mirror %s: pending checkpoint of %q has size %d, past the checkpoint to sync to, %d",
					m.signer.Name(), cp.Origin, conflict.Size, cp.N)
			}
			old = conflict.Size
			continue
		}
		if err != nil {
			t.Fatalf("mirror %s: add-checkpoint from %d to %d: %v", m.signer.Name(), old, cp.N, err)
		}
		moved = true
		break
	}
	if !moved {
		t.Fatalf("mirror %s: pending checkpoint of %q kept changing", m.signer.Name(), cp.Origin)
	}

	// The entries the mirror is missing might not start at its previous
	// pending checkpoint. If the guess is wrong, the mirror says where they
	// start.
	start, ticket := old, []byte(nil)
	for range 10 {
		_, err := c.AddEntries(ctx, checkpoint, start, ticket, tilePackages(ctx, cp.Tree, start, tiles, hashes))
		if stand, ok := errors.AsType[*tlogmirror.EntriesError](err); ok && stand.Size == cp.N {
			start, ticket = stand.Next, stand.Ticket
			continue
		}
		if err != nil {
			t.Fatalf("mirror %s: add-entries from %d to %d: %v", m.signer.Name(), start, cp.N, err)
		}
		return cp.N
	}
	t.Fatalf("mirror %s: entries of %q kept changing", m.signer.Name(), cp.Origin)
	return 0
}

// Tiles returns a TileReader for a log whose tiles are read by fetch at their
// c2sp.org/tlog-tiles paths, with gzipped entry bundles.
func Tiles(fetch func(ctx context.Context, path string) ([]byte, error)) torchwood.TileReader {
	return fetchedTiles(fetch)
}

type fetchedTiles func(ctx context.Context, path string) ([]byte, error)

func (fetch fetchedTiles) ReadTiles(ctx context.Context, tiles []tlog.Tile) (data [][]byte, err error) {
	for _, t := range tiles {
		b, err := fetch(ctx, torchwood.TilePath(t))
		if err != nil {
			return nil, err
		}
		if t.L == -1 {
			r, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return nil, err
			}
			if b, err = io.ReadAll(r); err != nil {
				return nil, err
			}
		}
		data = append(data, b)
	}
	return data, nil
}

func (fetch fetchedTiles) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

func (fetch fetchedTiles) ReadEndpoint(ctx context.Context, path string) ([]byte, error) {
	return fetch(ctx, path)
}

// tilePackages returns the canonical sequence of entry packages for the
// entries from start to the size of tree, read from tiles.
func tilePackages(ctx context.Context, tree tlog.Tree, start int64, tiles torchwood.TileReader, hashes tlog.HashReader) iter.Seq2[tlogmirror.Package, error] {
	return func(yield func(tlogmirror.Package, error) bool) {
		for pos := start; pos < tree.N; {
			tileStart := pos - pos%torchwood.TileWidth
			end := min(tree.N, tileStart+torchwood.TileWidth)
			p, err := tilePackage(ctx, tree, tileStart, pos, end, tiles, hashes)
			if !yield(p, err) || err != nil {
				return
			}
			pos = end
		}
	}
}

// tilePackage returns the entry package for the entries [start, end) of the
// tile that starts at tileStart.
func tilePackage(ctx context.Context, tree tlog.Tree, tileStart, start, end int64, tiles torchwood.TileReader, hashes tlog.HashReader) (tlogmirror.Package, error) {
	tile := tlog.Tile{H: torchwood.TileHeight, L: -1, N: tileStart / torchwood.TileWidth, W: int(end - tileStart)}
	data, err := tiles.ReadTiles(ctx, []tlog.Tile{tile})
	if err != nil {
		return tlogmirror.Package{}, err
	}
	if len(data) != 1 {
		return tlogmirror.Package{}, fmt.Errorf("got %d tiles, expected one", len(data))
	}
	var p tlogmirror.Package
	bundle := data[0]
	for i := tileStart; i < end; i++ {
		var e []byte
		e, bundle, err = torchwood.ReadTileEntry(bundle)
		if err != nil {
			return tlogmirror.Package{}, fmt.Errorf("entry %d: %w", i, err)
		}
		if i >= start {
			p.Entries = append(p.Entries, e)
		}
	}
	p.Proof, err = torchwood.ProveSubtree(tree.N, tileStart, end, hashes)
	if err != nil {
		return tlogmirror.Package{}, err
	}
	return p, nil
}

// handle returns the handler of an endpoint. It reads the whole request
// before anything else, so that what happens next doesn't depend on the client
// still being there, and it handles one request at a time.
func (m *Mirror) handle(endpoint func(w http.ResponseWriter, r *http.Request, body []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "couldn't read the request: "+err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		intercept := m.intercept
		m.mu.Unlock()
		if intercept != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			if status := intercept(r); status != 0 {
				w.WriteHeader(status)
				return
			}
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		endpoint(w, r, body)
	}
}

var emptyTreeHash, _ = tlog.TreeHash(0, nil)

func (m *Mirror) addCheckpoint(w http.ResponseWriter, r *http.Request, body []byte) {
	head, signed, ok := bytes.Cut(body, []byte("\n\n"))
	if !ok {
		http.Error(w, "missing checkpoint", http.StatusBadRequest)
		return
	}
	lines := strings.Split(string(head), "\n")
	size, ok := strings.CutPrefix(lines[0], "old ")
	old, err := parseSize(size)
	if !ok || err != nil {
		http.Error(w, "malformed old size line", http.StatusBadRequest)
		return
	}
	proof, err := parseHashes(lines[1:])
	if err != nil || len(proof) > maxProofHashes {
		http.Error(w, "malformed consistency proof", http.StatusBadRequest)
		return
	}
	origin, _, _ := strings.Cut(string(signed), "\n")
	l := m.logs[origin]
	if l == nil {
		http.Error(w, "unknown log", http.StatusNotFound)
		return
	}
	n, err := note.Open(signed, note.VerifierList(l.keys...))
	if _, ok := errors.AsType[*note.UnverifiedNoteError](err); ok {
		http.Error(w, "checkpoint is not signed by the log", http.StatusForbidden)
		return
	}
	if _, ok := errors.AsType[*note.InvalidSignatureError](err); ok {
		http.Error(w, "invalid checkpoint signature", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "malformed checkpoint: "+err.Error(), http.StatusBadRequest)
		return
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil || c.Extension != "" {
		http.Error(w, "malformed checkpoint", http.StatusBadRequest)
		return
	}
	if old > c.N {
		http.Error(w, "old size is past the checkpoint", http.StatusBadRequest)
		return
	}

	known := tlog.Tree{N: 0, Hash: emptyTreeHash}
	if l.pending != nil {
		known = l.pending.Tree
	}
	if known.N != old {
		w.Header().Set("Content-Type", "text/x.tlog.size")
		w.WriteHeader(http.StatusConflict)
		fmt.Fprintf(w, "%d\n", known.N)
		return
	}
	switch {
	case c.N == 0 && c.Hash != emptyTreeHash:
		http.Error(w, "wrong hash for the empty tree", http.StatusUnprocessableEntity)
		return
	case old == 0 && len(proof) != 0:
		http.Error(w, "proof from the empty tree is not empty", http.StatusUnprocessableEntity)
		return
	case old != 0 && tlog.CheckTree(proof, c.N, c.Hash, known.N, known.Hash) != nil:
		http.Error(w, "consistency proof doesn't verify", http.StatusUnprocessableEntity)
		return
	}

	l.pending = &checkpoint{Checkpoint: c, text: n.Text, sigs: n.Sigs}
	// The response is empty, because the mirror doesn't cosign until the
	// entries are uploaded.
}

// maxExcessEntries is the maximum number of entries at the start of an upload
// that the mirror already has.
const maxExcessEntries = 8 * torchwood.TileWidth

// maxProofHashes is the maximum number of hashes in any proof of the
// protocol.
const maxProofHashes = 63

func (m *Mirror) addEntries(w http.ResponseWriter, r *http.Request, body []byte) {
	w.Header().Set("Accept-Encoding", "gzip")
	if r.Header.Get("Content-Type") != "application/octet-stream" {
		http.Error(w, "wrong content type", http.StatusUnsupportedMediaType)
		return
	}
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "":
	case "gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err == nil {
			body, err = io.ReadAll(gz)
		}
		if err != nil {
			http.Error(w, "couldn't decompress the request: "+err.Error(), http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "unsupported content encoding "+enc, http.StatusUnsupportedMediaType)
		return
	}

	s := cryptobyte.String(body)
	var origin, ticket cryptobyte.String
	var uploadStart, uploadEnd uint64
	if !s.ReadUint8LengthPrefixed(&origin) || len(origin) == 0 ||
		!s.ReadUint64(&uploadStart) || !s.ReadUint64(&uploadEnd) ||
		!s.ReadUint16LengthPrefixed(&ticket) ||
		uploadStart > uploadEnd || uploadEnd > 1<<62 {
		http.Error(w, "malformed upload header", http.StatusBadRequest)
		return
	}
	start, end := int64(uploadStart), int64(uploadEnd)
	l := m.logs[string(origin)]
	if l == nil {
		http.Error(w, "unknown log", http.StatusNotFound)
		return
	}
	if l.pending == nil {
		http.Error(w, "no pending checkpoint", http.StatusUnprocessableEntity)
		return
	}

	// resolved is the checkpoint the upload ends at.
	var resolved *checkpoint
	switch t := l.tickets[string(ticket)]; {
	case l.mirror != nil && end < l.mirror.N:
	case end == l.pending.N:
		resolved = l.pending
	case l.mirror != nil && end == l.mirror.N:
		resolved = l.mirror
	case t != nil && end == t.N:
		resolved = t
	}
	if resolved == nil {
		m.mirrorInfo(w, http.StatusConflict, l, l.pending)
		return
	}
	next := int64(len(l.entries))
	if start > next || min(end, next)-start > maxExcessEntries {
		if next <= end {
			// The client can retry from the next entry, up to the same
			// checkpoint.
			m.mirrorInfo(w, http.StatusConflict, l, resolved)
		} else {
			m.mirrorInfo(w, http.StatusConflict, l, l.pending)
		}
		return
	}

	// An upload of no entries has no packages, even if it starts mid-tile.
	firstTile := start - start%torchwood.TileWidth
	if start == end {
		firstTile = end
	}
	for tileStart := firstTile; tileStart < end; tileStart += torchwood.TileWidth {
		packageStart := max(start, tileStart)
		packageEnd := min(end, tileStart+torchwood.TileWidth)
		entries, proof, err := readPackage(&s, packageEnd-packageStart)
		if err == errTruncated && packageStart != start {
			// The request is a prefix of the upload, or it was cut short.
			if int64(len(l.entries)) <= resolved.N {
				m.mirrorInfo(w, http.StatusAccepted, l, resolved)
			} else {
				m.mirrorInfo(w, http.StatusAccepted, l, l.pending)
			}
			return
		}
		if err != nil {
			http.Error(w, "entry package at "+strconv.FormatInt(packageStart, 10)+": "+err.Error(), http.StatusBadRequest)
			return
		}
		// The entries already in the log complete the tile, and are
		// authenticated along with the uploaded ones.
		leaves := slices.Concat(l.entries[tileStart:packageStart], entries)
		hash, err := treeHash(leaves)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if torchwood.CheckSubtree(proof, resolved.N, resolved.Hash, tileStart, packageEnd, hash) != nil {
			http.Error(w, "entry package doesn't verify", http.StatusUnprocessableEntity)
			return
		}
		for i, e := range entries {
			if packageStart+int64(i) == int64(len(l.entries)) {
				l.entries = append(l.entries, e)
			}
		}
	}

	l.mirror = resolved
	signed, err := note.Sign(&note.Note{Text: resolved.text, Sigs: resolved.sigs}, m.signer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	io.WriteString(w, m.signatureLines(signed))
}

var errTruncated = errors.New("the request ends before the entry package does")

// readPackage reads an entry package of n entries. It returns errTruncated if
// the request ends first.
func readPackage(s *cryptobyte.String, n int64) (entries [][]byte, proof torchwood.SubtreeProof, err error) {
	for range n {
		var e cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&e) {
			return nil, nil, errTruncated
		}
		entries = append(entries, []byte(e))
	}
	var hashes uint8
	if !s.ReadUint8(&hashes) {
		return nil, nil, errTruncated
	}
	if hashes > maxProofHashes {
		return nil, nil, fmt.Errorf("proof of %d hashes", hashes)
	}
	for range hashes {
		var h tlog.Hash
		if !s.CopyBytes(h[:]) {
			return nil, nil, errTruncated
		}
		proof = append(proof, h)
	}
	return entries, proof, nil
}

// treeHash returns the Merkle Tree Hash of the entries, which is the hash of
// the subtree they make up.
func treeHash(entries [][]byte) (tlog.Hash, error) {
	hashes := torchwood.NewHashReaderOverlay(0, nil)
	for _, e := range entries {
		if err := hashes.AppendRecordHash(tlog.RecordHash(e)); err != nil {
			return tlog.Hash{}, err
		}
	}
	return tlog.TreeHash(int64(len(entries)), hashes)
}

// mirrorInfo responds with a text/x.tlog.mirror-info body, pointing the
// client at the checkpoint c, with a ticket for it.
func (m *Mirror) mirrorInfo(w http.ResponseWriter, status int, l *mirroredLog, c *checkpoint) {
	if c.ticket == nil {
		c.ticket = make([]byte, 16)
		rand.Read(c.ticket)
		l.tickets[string(c.ticket)] = c
	}
	w.Header().Set("Content-Type", "text/x.tlog.mirror-info")
	w.WriteHeader(status)
	fmt.Fprintf(w, "%d\n%d\n%s\n", c.N, len(l.entries), base64.StdEncoding.EncodeToString(c.ticket))
}

// signatureLines returns the signature lines of the mirror in a signed note,
// along with a line by a key that doesn't exist, which clients must ignore.
func (m *Mirror) signatureLines(signed []byte) string {
	i := bytes.LastIndex(signed, []byte("\n\n"))
	var lines strings.Builder
	prefix := "— " + m.signer.Name() + " "
	for line := range strings.Lines(string(signed[i+2:])) {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(line, prefix), "\n"))
		if err != nil || len(sig) < 4 || binary.BigEndian.Uint32(sig) != m.signer.KeyHash() {
			continue
		}
		lines.WriteString(line)
	}
	other := make([]byte, 64)
	rand.Read(other)
	if binary.BigEndian.Uint32(other) == m.signer.KeyHash() {
		other[0] ^= 0xff
	}
	lines.WriteString(prefix + base64.StdEncoding.EncodeToString(other) + "\n")
	return lines.String()
}

func (m *Mirror) signSubtree(w http.ResponseWriter, r *http.Request, body []byte) {
	head, signed, ok := bytes.Cut(body, []byte("\n\n"))
	if !ok {
		http.Error(w, "missing checkpoint", http.StatusBadRequest)
		return
	}
	lines := strings.Split(string(head), "\n")
	if len(lines) < 2 {
		http.Error(w, "missing subtree hash", http.StatusBadRequest)
		return
	}
	bounds, ok := strings.CutPrefix(lines[0], "subtree ")
	startString, endString, ok2 := strings.Cut(bounds, " ")
	start, err := parseSize(startString)
	end, err2 := parseSize(endString)
	if !ok || !ok2 || err != nil || err2 != nil || !torchwood.ValidSubtree(start, end) {
		http.Error(w, "malformed subtree range line", http.StatusBadRequest)
		return
	}
	hashes, err := parseHashes(lines[1:])
	if err != nil || len(hashes) > 1+maxProofHashes {
		http.Error(w, "malformed subtree hash or proof", http.StatusBadRequest)
		return
	}
	hash, proof := hashes[0], torchwood.SubtreeProof(hashes[1:])
	origin, _, _ := strings.Cut(string(signed), "\n")
	if m.logs[origin] == nil {
		http.Error(w, "unknown log", http.StatusNotFound)
		return
	}
	n, err := note.Open(signed, note.VerifierList(m.signer.Verifier()))
	if _, ok := errors.AsType[*note.UnverifiedNoteError](err); ok {
		http.Error(w, "checkpoint is not signed by the mirror", http.StatusForbidden)
		return
	}
	if _, ok := errors.AsType[*note.InvalidSignatureError](err); ok {
		http.Error(w, "invalid checkpoint signature", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "malformed checkpoint: "+err.Error(), http.StatusBadRequest)
		return
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil || c.Extension != "" {
		http.Error(w, "malformed checkpoint", http.StatusBadRequest)
		return
	}
	if len(n.Sigs)+len(n.UnverifiedSigs) != 1 {
		http.Error(w, "checkpoint must have exactly one signature", http.StatusBadRequest)
		return
	}
	if end > c.N {
		http.Error(w, "subtree is past the checkpoint", http.StatusBadRequest)
		return
	}
	if torchwood.CheckSubtree(proof, c.N, c.Hash, start, end, hash) != nil {
		http.Error(w, "subtree consistency proof doesn't verify", http.StatusUnprocessableEntity)
		return
	}
	sig, err := m.signer.SignSubtreeRaw(c.Origin, start, end, hash)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "%s\n", base64.StdEncoding.EncodeToString(sig))
}

// parseSize parses a tree size or entry index in decimal, with no leading
// zeroes.
func parseSize(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || s != strconv.FormatInt(n, 10) {
		return 0, fmt.Errorf("malformed size %q", s)
	}
	return n, nil
}

// parseHashes parses base64 hashes, one per line.
func parseHashes(lines []string) ([]tlog.Hash, error) {
	var hashes []tlog.Hash
	for _, line := range lines {
		h, err := tlog.ParseHash(line)
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, h)
	}
	return hashes, nil
}
