package tlogmirror_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/tlogmirror"
	"geomys.org/magnolia/internal/tlogmirror/mirrortest"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const testOrigin = "example.com/log"
const testMirror = "example.com/mirror"

const tileWidth = torchwood.TileWidth

// A testLog is a log held in memory, with its signer.
type testLog struct {
	t       testing.TB
	signer  *torchwood.CosignatureSigner
	hashes  *torchwood.HashReaderOverlay
	entries [][]byte
}

func newTestSigner(t testing.TB, name string) *torchwood.CosignatureSigner {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	s, err := torchwood.NewCosignatureSigner(name, key)
	fatalIfErr(t, err)
	return s
}

func newTestLog(t testing.TB) *testLog {
	t.Helper()
	return &testLog{t: t, signer: newTestSigner(t, testOrigin), hashes: torchwood.NewHashReaderOverlay(0, nil)}
}

// newTestMirror returns a mirror that accepts the log, and a client for it.
func newTestMirror(t testing.TB, l *testLog) (*mirrortest.Mirror, *tlogmirror.Client) {
	t.Helper()
	m := mirrortest.New(t, testMirror)
	m.AddLog(testOrigin, l.signer.Verifier())
	return m, m.Client()
}

// grow appends n entries to the log.
func (l *testLog) grow(n int) {
	l.t.Helper()
	for range n {
		e := fmt.Appendf(nil, "entry %d of %s", len(l.entries), testOrigin)
		l.entries = append(l.entries, e)
		fatalIfErr(l.t, l.hashes.AppendRecordHash(tlog.RecordHash(e)))
	}
}

func (l *testLog) tree(size int64) tlog.Tree {
	l.t.Helper()
	h, err := tlog.TreeHash(size, l.hashes)
	fatalIfErr(l.t, err)
	return tlog.Tree{N: size, Hash: h}
}

// checkpoint returns a checkpoint of the given size, signed by the log.
func (l *testLog) checkpoint(size int64) []byte {
	l.t.Helper()
	signed, err := note.Sign(&note.Note{
		Text: torchwood.Checkpoint{Origin: testOrigin, Tree: l.tree(size)}.String(),
	}, l.signer)
	fatalIfErr(l.t, err)
	return signed
}

// proof returns the consistency proof from the tree of size old to the one
// of the given size.
func (l *testLog) proof(old, size int64) tlog.TreeProof {
	l.t.Helper()
	if old == 0 {
		return nil
	}
	p, err := tlog.ProveTree(size, old, l.hashes)
	fatalIfErr(l.t, err)
	return p
}

// packages returns the canonical sequence of entry packages for the entries
// [start, end), proven against the tree of size end.
func (l *testLog) packages(start, end int64) []tlogmirror.Package {
	l.t.Helper()
	var pkgs []tlogmirror.Package
	for pos := start; pos < end; {
		tileStart := pos - pos%tileWidth
		packageEnd := min(end, tileStart+tileWidth)
		proof, err := torchwood.ProveSubtree(end, tileStart, packageEnd, l.hashes)
		fatalIfErr(l.t, err)
		pkgs = append(pkgs, tlogmirror.Package{Entries: l.entries[pos:packageEnd], Proof: proof})
		pos = packageEnd
	}
	return pkgs
}

func seq(pkgs []tlogmirror.Package) iter.Seq2[tlogmirror.Package, error] {
	return func(yield func(tlogmirror.Package, error) bool) {
		for _, p := range pkgs {
			if !yield(p, nil) {
				return
			}
		}
	}
}

// upload brings a mirror whose copy of the log has size old to the given
// size, and returns the cosigned checkpoint.
func (l *testLog) upload(c *tlogmirror.Client, old, size int64) []byte {
	l.t.Helper()
	checkpoint := l.checkpoint(size)
	fatalIfErr(l.t, c.AddCheckpoint(l.t.Context(), old, l.proof(old, size), checkpoint))
	cosigned, err := c.AddEntries(l.t.Context(), checkpoint, old, nil, seq(l.packages(old, size)))
	fatalIfErr(l.t, err)
	return cosigned
}

// ReadTiles, SaveTiles, and ReadEndpoint make the log a torchwood.TileReader.

func (l *testLog) ReadTiles(ctx context.Context, tiles []tlog.Tile) (data [][]byte, err error) {
	for _, tile := range tiles {
		if tile.L != -1 {
			b, err := tlog.ReadTileData(tile, l.hashes)
			if err != nil {
				return nil, err
			}
			data = append(data, b)
			continue
		}
		var b []byte
		for _, e := range l.entries[tile.N*tileWidth:][:tile.W] {
			b, err = torchwood.AppendTileEntry(b, e)
			if err != nil {
				return nil, err
			}
		}
		data = append(data, b)
	}
	return data, nil
}

func (l *testLog) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

func (l *testLog) ReadEndpoint(ctx context.Context, path string) ([]byte, error) {
	return nil, errors.New("not a served log")
}

// checkCosigned checks that cosigned is the checkpoint of the given size
// with a valid cosignature by the mirror as its only signature.
func (l *testLog) checkCosigned(c *tlogmirror.Client, size int64, cosigned []byte) {
	l.t.Helper()
	// Verify with a key that didn't go through the client.
	v, err := torchwood.NewCosignatureVerifier(c.Verifier().String())
	fatalIfErr(l.t, err)
	n, err := note.Open(cosigned, note.VerifierList(v))
	if err != nil {
		l.t.Fatalf("cosigned checkpoint doesn't verify: %v", err)
	}
	if len(n.Sigs) != 1 || len(n.UnverifiedSigs) != 0 {
		l.t.Errorf("cosigned checkpoint has %d verified and %d other signatures, expected only the mirror's",
			len(n.Sigs), len(n.UnverifiedSigs))
	}
	cp, err := torchwood.ParseCheckpoint(n.Text)
	fatalIfErr(l.t, err)
	if cp.Origin != testOrigin || cp.Tree != l.tree(size) {
		l.t.Errorf("cosigned checkpoint is for %q at %d, expected %q at %d", cp.Origin, cp.N, testOrigin, size)
	}
}

// checkMirror checks that the mirror checkpoint has the given size, and that
// the mirror holds the entries [0, entries) of the log.
func (l *testLog) checkMirror(m *mirrortest.Mirror, size, entries int64) {
	l.t.Helper()
	if got := m.Size(testOrigin); got != size {
		l.t.Errorf("mirror checkpoint has size %d, expected %d", got, size)
	}
	got := m.Entries(testOrigin)
	if int64(len(got)) != entries {
		l.t.Errorf("mirror holds %d entries, expected %d", len(got), entries)
	}
	for i := range min(len(got), len(l.entries)) {
		if !bytes.Equal(got[i], l.entries[i]) {
			l.t.Fatalf("mirror entry %d is %q, expected %q", i, got[i], l.entries[i])
		}
	}
}

func fatalIfErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestFreshMirror(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		l.grow(5)

		checkpoint := l.checkpoint(5)
		fatalIfErr(t, c.AddCheckpoint(t.Context(), 0, nil, checkpoint))
		// The mirror checkpoint only moves once the entries are uploaded.
		l.checkMirror(m, 0, 0)

		cosigned, err := c.AddEntries(t.Context(), checkpoint, 0, nil, seq(l.packages(0, 5)))
		fatalIfErr(t, err)
		l.checkCosigned(c, 5, cosigned)
		l.checkMirror(m, 5, 5)
	})
}

func TestUploads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)

		// Each step uploads the entries from the previous size.
		for _, size := range []int64{
			5,                // within a tile
			9,                // starting mid-tile
			tileWidth,        // ending at a tile boundary
			tileWidth + 1,    // starting at a tile boundary
			3*tileWidth + 44, // starting mid-tile and spanning tile boundaries
			3*tileWidth + 45,
			5 * tileWidth,
		} {
			old := int64(len(l.entries))
			l.grow(int(size - old))
			cosigned := l.upload(c, old, size)
			l.checkCosigned(c, size, cosigned)
			l.checkMirror(m, size, size)
		}
	})
}

func TestEmptyUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)

		// The empty tree is a tree like any other.
		cosigned := l.upload(c, 0, 0)
		l.checkCosigned(c, 0, cosigned)
		l.checkMirror(m, 0, 0)

		l.grow(5)
		l.upload(c, 0, 5)

		// A new checkpoint of the same tree, with no entries to upload, still
		// gets a cosignature.
		cosigned = l.upload(c, 5, 5)
		l.checkCosigned(c, 5, cosigned)
		l.checkMirror(m, 5, 5)
	})
}

// countRequests makes the mirror count the requests to an endpoint.
func countRequests(m *mirrortest.Mirror, endpoint string) *atomic.Int64 {
	var n atomic.Int64
	m.Intercept(func(r *http.Request) int {
		if strings.HasSuffix(r.URL.Path, "/"+endpoint) {
			n.Add(1)
		}
		return 0
	})
	return &n
}

func TestManyPackages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		l.grow(7)
		l.upload(c, 0, 7)

		// 32 packages fit in a request: one that ends the first tile, and 31
		// whole tiles.
		size := int64(32 * tileWidth)
		l.grow(int(size) - 7)
		requests := countRequests(m, "add-entries")
		cosigned := l.upload(c, 7, size)
		l.checkCosigned(c, size, cosigned)
		l.checkMirror(m, size, size)
		if n := requests.Load(); n != 1 {
			t.Errorf("uploading 32 packages took %d requests, expected 1", n)
		}

		// 66 packages take three requests.
		old, size := size, size+65*tileWidth+3
		l.grow(int(size - old))
		requests = countRequests(m, "add-entries")
		cosigned = l.upload(c, old, size)
		l.checkCosigned(c, size, cosigned)
		l.checkMirror(m, size, size)
		if n := requests.Load(); n != 3 {
			t.Errorf("uploading 66 packages took %d requests, expected 3", n)
		}
	})
}

// TestTicket checks that an upload that takes several requests sends the
// mirror's ticket back, by making the ticket the only thing that lets it
// finish: the pending checkpoint moves on between two requests.
func TestTicket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		size := int64(33*tileWidth + 10)
		l.grow(int(size) + 5)
		checkpoint := l.checkpoint(size)
		fatalIfErr(t, c.AddCheckpoint(t.Context(), 0, nil, checkpoint))

		var requests atomic.Int64
		m.Intercept(func(r *http.Request) int {
			if !strings.HasSuffix(r.URL.Path, "/add-entries") || requests.Add(1) != 2 {
				return 0
			}
			// Another client moves the pending checkpoint before the second
			// request of the upload is handled.
			err := m.Client().AddCheckpoint(t.Context(), size, l.proof(size, size+5), l.checkpoint(size+5))
			if err != nil {
				t.Errorf("couldn't move the pending checkpoint: %v", err)
			}
			return 0
		})
		cosigned, err := c.AddEntries(t.Context(), checkpoint, 0, nil, seq(l.packages(0, size)))
		fatalIfErr(t, err)
		l.checkCosigned(c, size, cosigned)
		l.checkMirror(m, size, size)
		if n := requests.Load(); n != 2 {
			t.Errorf("the upload took %d requests, expected 2", n)
		}

		// Without a ticket, the mirror only takes uploads to its pending
		// checkpoint.
		m.Intercept(nil)
		_, err = c.AddEntries(t.Context(), l.checkpoint(size+2), size, nil, seq(l.packages(size, size+2)))
		if stand, ok := errors.AsType[*tlogmirror.EntriesError](err); !ok || stand.Size != size+5 || stand.Next != size {
			t.Errorf("got %v (%#v), expected the mirror to point at its pending checkpoint", err, err)
		}
	})
}

func TestCheckpointConflict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		l.grow(10)
		l.upload(c, 0, 5)

		for _, old := range []int64{0, 3, 7} {
			err := c.AddCheckpoint(t.Context(), old, l.proof(old, 10), l.checkpoint(10))
			if conflict, ok := errors.AsType[*tlogmirror.ConflictError](err); !ok || conflict.Size != 5 {
				t.Errorf("old size %d: got %v, expected a conflict at size 5", old, err)
			}
		}
		l.checkMirror(m, 5, 5)

		// The size from the conflict is the one that works.
		cosigned := l.upload(c, 5, 10)
		l.checkCosigned(c, 10, cosigned)
	})
}

func TestEntriesConflict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		size := int64(tileWidth + 44)
		l.grow(int(size))
		l.upload(c, 0, 5)

		// The pending checkpoint moves, but no entries are uploaded.
		checkpoint := l.checkpoint(size)
		fatalIfErr(t, c.AddCheckpoint(t.Context(), 5, l.proof(5, size), checkpoint))

		// An upload that starts past the entries the mirror is missing.
		_, err := c.AddEntries(t.Context(), checkpoint, tileWidth, nil, seq(l.packages(tileWidth, size)))
		stand, ok := errors.AsType[*tlogmirror.EntriesError](err)
		if !ok {
			t.Fatalf("got %v, expected an EntriesError", err)
		}
		if stand.Size != size || stand.Next != 5 || len(stand.Ticket) == 0 {
			t.Errorf("got size %d, next entry %d, and a ticket of %d bytes, expected size %d, next entry 5, and a ticket",
				stand.Size, stand.Next, len(stand.Ticket), size)
		}
		l.checkMirror(m, 5, 5)

		// An upload to a checkpoint the mirror doesn't have.
		_, err = c.AddEntries(t.Context(), l.checkpoint(size-1), 5, nil, seq(l.packages(5, size-1)))
		if stand, ok := errors.AsType[*tlogmirror.EntriesError](err); !ok || stand.Size != size || stand.Next != 5 {
			t.Errorf("got %v, expected the mirror to point at size %d and entry 5", err, size)
		}

		// Where the mirror says it stands is what works.
		cosigned, err := c.AddEntries(t.Context(), checkpoint, stand.Next, stand.Ticket, seq(l.packages(stand.Next, size)))
		fatalIfErr(t, err)
		l.checkCosigned(c, size, cosigned)
		l.checkMirror(m, size, size)
	})
}

func TestPackages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		size := int64(2*tileWidth + 44)
		l.grow(int(size))
		checkpoint := l.checkpoint(size)
		fatalIfErr(t, c.AddCheckpoint(t.Context(), 0, nil, checkpoint))
		pkgs := l.packages(0, size)

		// A failing sequence fails the upload.
		errPackage := errors.New("package error")
		_, err := c.AddEntries(t.Context(), checkpoint, 0, nil, func(yield func(tlogmirror.Package, error) bool) {
			if yield(pkgs[0], nil) {
				yield(tlogmirror.Package{}, errPackage)
			}
		})
		if !errors.Is(err, errPackage) {
			t.Errorf("got %v, expected the error of the sequence", err)
		}
		l.checkMirror(m, 0, 0)

		// A package that isn't the canonical one for its position is refused
		// before anything is sent.
		short := tlogmirror.Package{Entries: pkgs[0].Entries[1:], Proof: pkgs[0].Proof}
		_, err = c.AddEntries(t.Context(), checkpoint, 0, nil, seq([]tlogmirror.Package{short}))
		if err == nil {
			t.Error("a short package was accepted")
		}
		if _, ok := errors.AsType[*tlogmirror.StatusError](err); ok {
			t.Errorf("a short package was sent to the mirror: %v", err)
		}
		if _, err := c.AddEntries(t.Context(), checkpoint, 0, nil, seq(nil)); err == nil {
			t.Error("an upload with no packages was accepted")
		}
		l.checkMirror(m, 0, 0)

		// If the sequence ends early, AddEntries uploads the packages it got,
		// and returns an EntriesError with where the mirror stands.
		_, err = c.AddEntries(t.Context(), checkpoint, 0, nil, seq(pkgs[:2]))
		stand, ok := errors.AsType[*tlogmirror.EntriesError](err)
		if !ok {
			t.Fatalf("got %v, expected an EntriesError", err)
		}
		if stand.Size != size || stand.Next != 2*tileWidth {
			t.Errorf("got size %d and next entry %d, expected %d and %d", stand.Size, stand.Next, size, 2*tileWidth)
		}
		l.checkMirror(m, 0, 2*tileWidth)

		// The rest can start with entries the mirror already has.
		cosigned, err := c.AddEntries(t.Context(), checkpoint, tileWidth+7, stand.Ticket, seq(l.packages(tileWidth+7, size)))
		fatalIfErr(t, err)
		l.checkCosigned(c, size, cosigned)
		l.checkMirror(m, size, size)
	})
}

func TestRejected(t *testing.T) {
	expectStatus := func(t *testing.T, err error, status int) {
		t.Helper()
		if e, ok := errors.AsType[*tlogmirror.StatusError](err); !ok || e.StatusCode != status {
			t.Errorf("got %v, expected a StatusError with status %d", err, status)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		size := int64(tileWidth + 44)
		l.grow(int(size))
		l.upload(c, 0, 5)

		// A consistency proof that doesn't verify.
		err := c.AddCheckpoint(t.Context(), 5, l.proof(4, size), l.checkpoint(size))
		expectStatus(t, err, http.StatusUnprocessableEntity)

		// A checkpoint by another log, and one not signed by the log.
		other := newTestLog(t)
		other.grow(5)
		otherCheckpoint, err := note.Sign(&note.Note{
			Text: torchwood.Checkpoint{Origin: "example.com/other", Tree: other.tree(5)}.String(),
		}, other.signer)
		fatalIfErr(t, err)
		expectStatus(t, c.AddCheckpoint(t.Context(), 0, nil, otherCheckpoint), http.StatusNotFound)
		expectStatus(t, c.AddCheckpoint(t.Context(), 5, other.proof(5, 5), other.checkpoint(5)), http.StatusForbidden)

		checkpoint := l.checkpoint(size)
		fatalIfErr(t, c.AddCheckpoint(t.Context(), 5, l.proof(5, size), checkpoint))

		// An entry package with a proof that doesn't verify, and one with
		// the wrong entries.
		pkgs := l.packages(5, size)
		badProof := slices.Clone(pkgs)
		badProof[0].Proof = slices.Clone(badProof[0].Proof)
		badProof[0].Proof[0][0] ^= 1
		_, err = c.AddEntries(t.Context(), checkpoint, 5, nil, seq(badProof))
		expectStatus(t, err, http.StatusUnprocessableEntity)
		badEntry := slices.Clone(pkgs)
		badEntry[0].Entries = slices.Clone(badEntry[0].Entries)
		badEntry[0].Entries[3] = []byte("not the entry")
		_, err = c.AddEntries(t.Context(), checkpoint, 5, nil, seq(badEntry))
		expectStatus(t, err, http.StatusUnprocessableEntity)
		l.checkMirror(m, 5, 5)

		// A response the mirror was made to give.
		m.Intercept(func(r *http.Request) int { return http.StatusServiceUnavailable })
		_, err = c.AddEntries(t.Context(), checkpoint, 5, nil, seq(pkgs))
		expectStatus(t, err, http.StatusServiceUnavailable)
		l.checkMirror(m, 5, 5)
	})
}

// TestContentTypes checks the Content-Type of the requests. The textual ones
// are text/plain, which some mirrors require.
func TestContentTypes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		var mu sync.Mutex
		got := make(map[string]string)
		m.Intercept(func(r *http.Request) (status int) {
			mu.Lock()
			defer mu.Unlock()
			got[path.Base(r.URL.Path)] = r.Header.Get("Content-Type")
			return 0
		})
		l.grow(5)
		cosigned := l.upload(c, 0, 5)
		hash, err := torchwood.SubtreeHash(0, 4, l.hashes)
		fatalIfErr(t, err)
		proof, err := torchwood.ProveSubtree(5, 0, 4, l.hashes)
		fatalIfErr(t, err)
		_, err = c.SignSubtree(t.Context(), cosigned, 0, 4, hash, proof)
		fatalIfErr(t, err)

		mu.Lock()
		defer mu.Unlock()
		want := map[string]string{
			"add-checkpoint": "text/plain",
			"add-entries":    "application/octet-stream",
			"sign-subtree":   "text/plain",
		}
		if !maps.Equal(got, want) {
			t.Errorf("got Content-Types %v, expected %v", got, want)
		}
	})
}

func TestSignSubtree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		_, c := newTestMirror(t, l)
		size := int64(tileWidth + 44)
		l.grow(int(size))
		cosigned := l.upload(c, 0, size)
		v, err := torchwood.NewCosignatureVerifier(c.Verifier().String())
		fatalIfErr(t, err)

		subtree := func(start, end int64) (tlog.Hash, torchwood.SubtreeProof) {
			t.Helper()
			hash, err := torchwood.SubtreeHash(start, end, l.hashes)
			fatalIfErr(t, err)
			proof, err := torchwood.ProveSubtree(size, start, end, l.hashes)
			fatalIfErr(t, err)
			return hash, proof
		}
		for _, st := range [][2]int64{{0, tileWidth}, {tileWidth, size}, {size - 4, size}, {7, 8}, {0, size}} {
			hash, proof := subtree(st[0], st[1])
			sig, err := c.SignSubtree(t.Context(), cosigned, st[0], st[1], hash, proof)
			if err != nil {
				t.Errorf("subtree [%d, %d): %v", st[0], st[1], err)
				continue
			}
			if !v.VerifySubtreeRaw(testOrigin, st[0], st[1], hash, sig) {
				t.Errorf("subtree [%d, %d): signature doesn't verify", st[0], st[1])
			}
			if v.VerifySubtreeRaw(testOrigin, st[0], st[1], tlog.Hash{}, sig) {
				t.Errorf("subtree [%d, %d): signature verifies for another hash", st[0], st[1])
			}
		}

		hash, proof := subtree(tileWidth, size)

		// The mirror only signs subtrees of checkpoints it cosigned.
		_, err = c.SignSubtree(t.Context(), l.checkpoint(size), tileWidth, size, hash, proof)
		if e, ok := errors.AsType[*tlogmirror.StatusError](err); !ok || e.StatusCode != http.StatusForbidden {
			t.Errorf("checkpoint without the mirror's cosignature: got %v, expected a 403", err)
		}

		// A subtree that is not in the checkpoint.
		_, err = c.SignSubtree(t.Context(), cosigned, tileWidth, size, tlog.Hash{1}, proof)
		if e, ok := errors.AsType[*tlogmirror.StatusError](err); !ok || e.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("wrong subtree hash: got %v, expected a 422", err)
		}

		// Ranges that are not subtrees of the checkpoint don't reach the mirror.
		for _, st := range [][2]int64{{tileWidth, size + 1}, {3, 8}, {8, 7}} {
			_, err = c.SignSubtree(t.Context(), cosigned, st[0], st[1], hash, proof)
			if err == nil {
				t.Errorf("[%d, %d) was signed", st[0], st[1])
			}
			if _, ok := errors.AsType[*tlogmirror.StatusError](err); ok {
				t.Errorf("[%d, %d) was sent to the mirror: %v", st[0], st[1], err)
			}
		}
	})
}

// A cannedMirror answers every request to an endpoint with a fixed response,
// for the responses a working mirror never gives.
type cannedMirror struct {
	mu        sync.Mutex
	responses map[string]canned
	requests  int
}

type canned struct {
	status      int // 200 if zero
	contentType string
	body        string
}

func newCannedMirror(t *testing.T, v *torchwood.CosignatureVerifier) (*cannedMirror, *tlogmirror.Client) {
	t.Helper()
	m := &cannedMirror{responses: make(map[string]canned)}
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.requests++
		resp := m.responses[path.Base(r.URL.Path)]
		if resp.contentType != "" {
			w.Header().Set("Content-Type", resp.contentType)
		}
		w.WriteHeader(cmp.Or(resp.status, http.StatusOK))
		fmt.Fprint(w, resp.body)
	}))
	c, err := tlogmirror.NewClient("https://mirror.example/prefix", v, srv.Client())
	fatalIfErr(t, err)
	return m, c
}

// respond sets the response to the requests to an endpoint, and resets the
// count of requests.
func (m *cannedMirror) respond(endpoint string, resp canned) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.responses[endpoint] = resp
	m.requests = 0
}

func (m *cannedMirror) requestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests
}

// signatureLines returns the signature lines of the note signed with the
// signer over the text of the checkpoint.
func signatureLines(t *testing.T, checkpoint []byte, signer note.Signer) string {
	t.Helper()
	text, _, _ := bytes.Cut(checkpoint, []byte("\n\n"))
	signed, err := note.Sign(&note.Note{Text: string(text) + "\n"}, signer)
	fatalIfErr(t, err)
	_, lines, _ := bytes.Cut(signed, []byte("\n\n"))
	return string(lines)
}

func TestUnverifiedResponses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		l.grow(5)
		checkpoint := l.checkpoint(5)
		mirror := newTestSigner(t, testMirror)
		// impostor has the mirror's name, but not its key.
		impostor := newTestSigner(t, testMirror)
		m, c := newCannedMirror(t, mirror.Verifier())
		good := signatureLines(t, checkpoint, mirror)

		// The canned mirror works when it answers like a mirror.
		m.respond("add-entries", canned{body: good})
		cosigned, err := c.AddEntries(t.Context(), checkpoint, 5, nil, seq(nil))
		fatalIfErr(t, err)
		l.checkCosigned(c, 5, cosigned)

		// Lines by other keys are ignored, wherever they are.
		m.respond("add-entries", canned{body: signatureLines(t, checkpoint, impostor) + good + signatureLines(t, checkpoint, l.signer)})
		cosigned, err = c.AddEntries(t.Context(), checkpoint, 5, nil, seq(nil))
		fatalIfErr(t, err)
		l.checkCosigned(c, 5, cosigned)

		corrupted := []byte(good)
		corrupted[len(corrupted)-10] ^= 1
		for name, lines := range map[string]string{
			"no signature":             "",
			"another key":              signatureLines(t, checkpoint, impostor),
			"the log's signature":      signatureLines(t, checkpoint, l.signer),
			"another checkpoint":       signatureLines(t, l.checkpoint(4), mirror),
			"corrupted signature":      string(corrupted),
			"not a signature line":     "cosigned\n",
			"signature and other text": good + "cosigned\n",
			"padding bits":             setPaddingBits(t, good),
		} {
			m.respond("add-entries", canned{body: lines})
			if cosigned, err := c.AddEntries(t.Context(), checkpoint, 5, nil, seq(nil)); err == nil {
				t.Errorf("%s: got a cosigned checkpoint:\n%s", name, cosigned)
			}
		}

		hash, err := torchwood.SubtreeHash(4, 5, l.hashes)
		fatalIfErr(t, err)
		proof, err := torchwood.ProveSubtree(5, 4, 5, l.hashes)
		fatalIfErr(t, err)
		sign := func(s *torchwood.CosignatureSigner, start, end int64, hash tlog.Hash) string {
			t.Helper()
			sig, err := s.SignSubtreeRaw(testOrigin, start, end, hash)
			fatalIfErr(t, err)
			return base64.StdEncoding.EncodeToString(sig) + "\n"
		}

		m.respond("sign-subtree", canned{body: sign(mirror, 4, 5, hash)})
		sig, err := c.SignSubtree(t.Context(), cosigned, 4, 5, hash, proof)
		fatalIfErr(t, err)
		if !mirror.Verifier().VerifySubtreeRaw(testOrigin, 4, 5, hash, sig) {
			t.Error("subtree signature doesn't verify")
		}

		subtreeSig := sign(mirror, 4, 5, hash)
		otherHash, err := torchwood.SubtreeHash(3, 4, l.hashes)
		fatalIfErr(t, err)
		for name, body := range map[string]string{
			"empty":             "",
			"another key":       sign(impostor, 4, 5, hash),
			"another subtree":   sign(mirror, 3, 4, hash),
			"another hash":      sign(mirror, 4, 5, otherHash),
			"not base64":        "signature\n",
			"no newline":        strings.TrimSuffix(sign(mirror, 4, 5, hash), "\n"),
			"more than a line":  sign(mirror, 4, 5, hash) + "\n",
			"a note signature":  good,
			"two signatures":    sign(mirror, 4, 5, hash) + sign(mirror, 4, 5, hash),
			"truncated":         sign(mirror, 4, 5, hash)[:100] + "\n",
			"leading space":     " " + sign(mirror, 4, 5, hash),
			"carriage return":   subtreeSig[:100] + "\r" + subtreeSig[100:],
			"padding bits":      setPaddingBits(t, subtreeSig),
			"another log":       mustSignSubtree(t, mirror, "example.com/other", 4, 5, hash),
			"a checkpoint size": mustSignSubtree(t, mirror, testOrigin, 0, 5, hash),
		} {
			m.respond("sign-subtree", canned{body: body})
			if sig, err := c.SignSubtree(t.Context(), cosigned, 4, 5, hash, proof); err == nil {
				t.Errorf("%s: got a signature: %x", name, sig)
			}
		}
	})
}

// setPaddingBits makes the base64 of a line non-canonical, by setting the
// unused bits of the character before the padding.
func setPaddingBits(t *testing.T, line string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := strings.Index(line, "=")
	if i < 1 || !strings.HasSuffix(line, "=\n") {
		t.Fatalf("line has no base64 padding: %q", line)
	}
	c := strings.IndexByte(alphabet, line[i-1])
	return line[:i-1] + string(alphabet[c|1]) + line[i:]
}

func mustSignSubtree(t *testing.T, s *torchwood.CosignatureSigner, origin string, start, end int64, hash tlog.Hash) string {
	t.Helper()
	sig, err := s.SignSubtreeRaw(origin, start, end, hash)
	fatalIfErr(t, err)
	return base64.StdEncoding.EncodeToString(sig) + "\n"
}

func TestMalformedResponses(t *testing.T) {
	expectStatus := func(t *testing.T, name string, err error, status int) {
		t.Helper()
		if e, ok := errors.AsType[*tlogmirror.StatusError](err); !ok || e.StatusCode != status {
			t.Errorf("%s: got %v, expected a StatusError with status %d", name, err, status)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		// 33 packages, which take two requests.
		size := int64(32*tileWidth + 1)
		l.grow(int(size))
		checkpoint := l.checkpoint(size)
		pkgs := l.packages(0, size)
		m, c := newCannedMirror(t, newTestSigner(t, testMirror).Verifier())

		// An upload only goes on to its next request if the mirror saved
		// exactly what it was sent, towards the same checkpoint.
		info := func(size, next int64) string {
			return fmt.Sprintf("%d\n%d\n%s\n", size, next, base64.StdEncoding.EncodeToString([]byte("ticket")))
		}
		for _, tc := range []struct {
			name       string
			status     int
			size, next int64
			requests   int
		}{
			{"saved everything", http.StatusAccepted, size, 32 * tileWidth, 2},
			{"saved less", http.StatusAccepted, size, 31 * tileWidth, 1},
			{"saved more", http.StatusAccepted, size, size, 1},
			{"another checkpoint", http.StatusAccepted, size + 1, 32 * tileWidth, 1},
			{"conflict", http.StatusConflict, size, 32 * tileWidth, 1},
		} {
			m.respond("add-entries", canned{tc.status, "text/x.tlog.mirror-info", info(tc.size, tc.next)})
			_, err := c.AddEntries(t.Context(), checkpoint, 0, nil, seq(pkgs))
			stand, ok := errors.AsType[*tlogmirror.EntriesError](err)
			if !ok {
				t.Errorf("%s: got %v, expected an EntriesError", tc.name, err)
				continue
			}
			if stand.Size != tc.size || stand.Next != tc.next || string(stand.Ticket) != "ticket" {
				t.Errorf("%s: got size %d, next entry %d, ticket %q", tc.name, stand.Size, stand.Next, stand.Ticket)
			}
			if n := m.requestCount(); n != tc.requests {
				t.Errorf("%s: the upload made %d requests, expected %d", tc.name, n, tc.requests)
			}
		}

		for name, resp := range map[string]canned{
			"no content type":      {http.StatusConflict, "", info(size, 0)},
			"another content type": {http.StatusConflict, "text/x.tlog.size", info(size, 0)},
			"two lines":            {http.StatusConflict, "text/x.tlog.mirror-info", "5\n0\n"},
			"four lines":           {http.StatusConflict, "text/x.tlog.mirror-info", info(size, 0) + "\n"},
			"no final newline":     {http.StatusConflict, "text/x.tlog.mirror-info", strings.TrimSuffix(info(size, 0), "\n")},
			"leading zero":         {http.StatusConflict, "text/x.tlog.mirror-info", "05\n0\n\n"},
			"negative next entry":  {http.StatusConflict, "text/x.tlog.mirror-info", "5\n-1\n\n"},
			"ticket not in base64": {http.StatusAccepted, "text/x.tlog.mirror-info", "5\n0\n?\n"},
			"ticket with a CR":     {http.StatusAccepted, "text/x.tlog.mirror-info", "5\n0\ndGlj\ra2V0\n"},
			"ticket padding bits":  {http.StatusAccepted, "text/x.tlog.mirror-info", "5\n0\ndGlja2V0Lh==\n"},
			"empty":                {http.StatusAccepted, "text/x.tlog.mirror-info", ""},
		} {
			m.respond("add-entries", resp)
			_, err := c.AddEntries(t.Context(), checkpoint, 0, nil, seq(pkgs))
			expectStatus(t, name, err, resp.status)
		}

		// An empty ticket is a ticket.
		m.respond("add-entries", canned{http.StatusConflict, "text/x.tlog.mirror-info", "5\n0\n\n"})
		_, err := c.AddEntries(t.Context(), checkpoint, 0, nil, seq(pkgs))
		if stand, ok := errors.AsType[*tlogmirror.EntriesError](err); !ok || stand.Size != 5 || stand.Next != 0 || len(stand.Ticket) != 0 {
			t.Errorf("empty ticket: got %v", err)
		}

		// Media types are case-insensitive, and can have parameters.
		m.respond("add-entries", canned{http.StatusConflict, "Text/X.Tlog.Mirror-Info; charset=utf-8", "5\n0\n\n"})
		_, err = c.AddEntries(t.Context(), checkpoint, 0, nil, seq(pkgs))
		if stand, ok := errors.AsType[*tlogmirror.EntriesError](err); !ok || stand.Size != 5 {
			t.Errorf("media type with another case and a parameter: got %v", err)
		}

		for _, contentType := range []string{"text/x.tlog.size", "Text/X.Tlog.Size; charset=utf-8"} {
			m.respond("add-checkpoint", canned{http.StatusConflict, contentType, "5\n"})
			err = c.AddCheckpoint(t.Context(), 0, nil, checkpoint)
			if conflict, ok := errors.AsType[*tlogmirror.ConflictError](err); !ok || conflict.Size != 5 {
				t.Errorf("%s: got %v, expected a conflict at size 5", contentType, err)
			}
		}
		for name, resp := range map[string]canned{
			"no content type":      {http.StatusConflict, "", "5\n"},
			"another content type": {http.StatusConflict, "text/plain; charset=utf-8", "5\n"},
			"no newline":           {http.StatusConflict, "text/x.tlog.size", "5"},
			"two lines":            {http.StatusConflict, "text/x.tlog.size", "5\n6\n"},
			"leading zero":         {http.StatusConflict, "text/x.tlog.size", "05\n"},
			"negative":             {http.StatusConflict, "text/x.tlog.size", "-5\n"},
			"not a number":         {http.StatusConflict, "text/x.tlog.size", "five\n"},
			"empty":                {http.StatusConflict, "text/x.tlog.size", ""},
			"a size, but accepted": {http.StatusAccepted, "text/x.tlog.size", "5\n"},
		} {
			m.respond("add-checkpoint", resp)
			expectStatus(t, name, c.AddCheckpoint(t.Context(), 0, nil, checkpoint), resp.status)
		}

		// A witness's cosignatures in an add-checkpoint response are not an error.
		m.respond("add-checkpoint", canned{body: signatureLines(t, checkpoint, newTestSigner(t, "example.com/witness"))})
		fatalIfErr(t, c.AddCheckpoint(t.Context(), 0, nil, checkpoint))
	})
}

// TestAbandoned checks that the fake mirror finishes handling a request even
// if the client stopped waiting for it, like a real mirror.
func TestAbandoned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)
		l.grow(5)
		checkpoint := l.checkpoint(5)
		fatalIfErr(t, c.AddCheckpoint(t.Context(), 0, nil, checkpoint))

		release := make(chan struct{})
		m.Intercept(func(r *http.Request) int {
			<-release
			return 0
		})
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		start := time.Now()
		_, err := c.AddEntries(ctx, checkpoint, 0, nil, seq(l.packages(0, 5)))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v, expected the context deadline", err)
		}
		if d := time.Since(start); d != 3*time.Second {
			t.Errorf("gave up after %v, expected 3s", d)
		}
		l.checkMirror(m, 0, 0)

		close(release)
		synctest.Wait()
		l.checkMirror(m, 5, 5)
	})
}

func TestSync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, c := newTestMirror(t, l)

		// A mirror that never saw the log.
		l.grow(tileWidth + 44)
		size := int64(len(l.entries))
		m.Sync(t, l.checkpoint(size), l)
		l.checkMirror(m, size, size)

		// A mirror already there.
		m.Sync(t, l.checkpoint(size), l)
		l.checkMirror(m, size, size)

		// A mirror behind by entries in the same tile, and by several tiles.
		for _, n := range []int{3, 4 * tileWidth} {
			l.grow(n)
			size = int64(len(l.entries))
			m.Sync(t, l.checkpoint(size), l)
			l.checkMirror(m, size, size)
		}

		// A mirror with a pending checkpoint and none of its entries, synced
		// to a later checkpoint.
		old := size
		l.grow(2*tileWidth + 9)
		size = int64(len(l.entries))
		fatalIfErr(t, c.AddCheckpoint(t.Context(), old, l.proof(old, size), l.checkpoint(size)))
		l.grow(5)
		size = int64(len(l.entries))
		m.Sync(t, l.checkpoint(size), l)
		l.checkMirror(m, size, size)

		// A mirror with a pending checkpoint and some of its entries, synced
		// to that checkpoint.
		old = size
		l.grow(3*tileWidth + 1)
		size = int64(len(l.entries))
		checkpoint := l.checkpoint(size)
		fatalIfErr(t, c.AddCheckpoint(t.Context(), old, l.proof(old, size), checkpoint))
		_, err := c.AddEntries(t.Context(), checkpoint, old, nil, seq(l.packages(old, size)[:2]))
		if _, ok := errors.AsType[*tlogmirror.EntriesError](err); !ok {
			t.Fatalf("got %v, expected an EntriesError", err)
		}
		if got := m.Size(testOrigin); got != old {
			t.Fatalf("mirror checkpoint has size %d after a partial upload, expected %d", got, old)
		}
		m.Sync(t, checkpoint, l)
		l.checkMirror(m, size, size)
	})

	// A mirror of another log is left alone.
	synctest.Test(t, func(t *testing.T) {
		l := newTestLog(t)
		m, _ := newTestMirror(t, l)
		other := newTestLog(t)
		m.AddLog("example.com/other", other.signer.Verifier())
		l.grow(tileWidth + 1)
		m.Sync(t, l.checkpoint(tileWidth+1), l)
		l.checkMirror(m, tileWidth+1, tileWidth+1)
		if got := m.Size("example.com/other"); got != 0 {
			t.Errorf("the other log has size %d", got)
		}
	})
}

func TestNewClient(t *testing.T) {
	v := newTestSigner(t, testMirror).Verifier()
	c, err := tlogmirror.NewClient("https://mirror.example/prefix", v, nil)
	fatalIfErr(t, err)
	if c.Verifier() != v {
		t.Error("Verifier is not the client's")
	}
	for _, prefix := range []string{
		"",
		"mirror.example/prefix",
		"ftp://mirror.example/prefix",
		"https:///prefix",
		"https://mirror.example/prefix/",
		"https://mirror.example/prefix?a=b",
		"https://mirror.example/prefix#a",
		"https://mirror.example/prefix?",
		"https://mirror.example/prefix#",
		"https://user@mirror.example/prefix",
		"https://mirror.example/\x7f",
	} {
		if _, err := tlogmirror.NewClient(prefix, v, nil); err == nil {
			t.Errorf("submission prefix %q was accepted", prefix)
		}
	}
	if _, err := tlogmirror.NewClient("https://mirror.example/prefix", nil, nil); err == nil {
		t.Error("a client with no cosigner key was accepted")
	}
}
