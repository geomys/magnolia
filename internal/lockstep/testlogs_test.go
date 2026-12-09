package lockstep_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/tlogmirror/mirrortest"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

const tileWidth = torchwood.TileWidth

const issuanceOrigin = "example.com/TestLogs/issuance"
const evidenceOrigin = "example.com/TestLogs/evidence"

type TestLogs struct {
	Logs   *lockstep.Logs
	Config testConfig
	t      testing.TB
	l      *slog.LevelVar

	// sequenced records the entries acknowledged by AddLeaf, by index, so
	// that CheckLog can verify that every acknowledged entry is published at
	// that index in both logs. It is shared across reloads.
	sequenced *sequencedEntries
}

type sequencedEntries struct {
	mu sync.Mutex
	m  map[int64]*lockstep.PendingLogEntry
}

// testConfig is a [lockstep.Config] that uses a [lockstep.SQLiteSigner], with
// the database and keys exposed so that tests can inspect and corrupt the
// signer state.
type testConfig struct {
	lockstep.Config
	t               testing.TB
	DBPath          string
	IssuanceSigners []*torchwood.CosignatureSigner
	EvidenceSigners []*torchwood.CosignatureSigner

	// Faults is shared by all the signers built from this config.
	Faults *signerFaults

	// Subtrees records the calls to SubtreesSigned.
	Subtrees *subtreesHook

	// Mirrors are the fake mirrors behind the cosigner mirrors of
	// Config.Mirrors, in the same order.
	Mirrors []*testMirror
}

// mirrorSet returns a copy of the mirror set of the config, to modify and
// set as Config.Mirrors.
func (c *testConfig) mirrorSet() *lockstep.MirrorSet {
	set := &lockstep.MirrorSet{}
	if c.Config.Mirrors != nil {
		set.Cosigners = slices.Clone(c.Config.Mirrors.Cosigners)
		set.Followers = slices.Clone(c.Config.Mirrors.Followers)
	}
	return set
}

// testMirror is a fake cosigner mirror, with the [lockstep.Mirror] for it.
type testMirror struct {
	*lockstep.Mirror
	Fake *mirrortest.Mirror
}

// addMirror adds a fake cosigner mirror, which has neither log, to the config.
func (c *testConfig) addMirror(name string) *testMirror {
	fake := mirrortest.New(c.t, name)
	var keys []note.Verifier
	for _, s := range c.IssuanceSigners {
		keys = append(keys, s.Verifier())
	}
	fake.AddLog(c.IssuanceOrigin, keys...)
	m := &testMirror{Mirror: lockstep.NewMirror(fake.Client()), Fake: fake}
	c.Mirrors = append(c.Mirrors, m)
	set := c.mirrorSet()
	set.Cosigners = append(set.Cosigners, m.Mirror)
	c.Config.Mirrors, c.MirrorCosignature = set, true
	return m
}

// addFollower adds a fake follower mirror, which has neither log, to the
// config.
func (c *testConfig) addFollower(name string) *testMirror {
	fake := mirrortest.New(c.t, name)
	var keys []note.Verifier
	for _, s := range c.IssuanceSigners {
		keys = append(keys, s.Verifier())
	}
	fake.AddLog(c.IssuanceOrigin, keys...)
	m := &testMirror{Mirror: lockstep.NewMirror(fake.Client()), Fake: fake}
	set := c.mirrorSet()
	set.Followers = append(set.Followers, m.Mirror)
	c.Config.Mirrors = set
	return m
}

// subtreesHook is the [lockstep.Config.SubtreesSigned] hook of the test
// configs. It records the signed subtrees it is called with, unless Err is set,
// in which case it returns Err.
type subtreesHook struct {
	mu    sync.Mutex
	calls [][]*lockstep.SignedSubtree
	Err   error
}

func (h *subtreesHook) SubtreesSigned(ctx context.Context, subtrees []*lockstep.SignedSubtree) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.Err != nil {
		return h.Err
	}
	h.calls = append(h.calls, subtrees)
	return nil
}

func (h *subtreesHook) SetErr(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Err = err
}

// Calls returns the subtrees of each successful call to SubtreesSigned.
func (h *subtreesHook) Calls() [][]*lockstep.SignedSubtree {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.calls)
}

func (h *subtreesHook) recorded(st *lockstep.SignedSubtree) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, call := range h.calls {
		if slices.Contains(call, st) {
			return true
		}
	}
	return false
}

func newTestConfig(t testing.TB) testConfig {
	t.Helper()
	hook := &subtreesHook{}
	return testConfig{
		Config: lockstep.Config{
			Logger:         slog.New(testLogHandler(t)),
			Backend:        NewMemoryBackend(t),
			IssuanceOrigin: issuanceOrigin,
			EvidenceOrigin: evidenceOrigin,
			SubtreesSigned: hook.SubtreesSigned,
		},
		t:               t,
		DBPath:          newTestDB(t),
		IssuanceSigners: []*torchwood.CosignatureSigner{newTestSigner(t, issuanceOrigin)},
		EvidenceSigners: []*torchwood.CosignatureSigner{newTestSigner(t, evidenceOrigin)},
		Faults:          &signerFaults{},
		Subtrees:        hook,
	}
}

// build returns the [lockstep.Config] with a new signer, and verifiers for the
// current database and keys.
func (c testConfig) build() lockstep.Config {
	t := c.t
	t.Helper()
	s, err := lockstep.NewSQLiteSigner(context.Background(), c.DBPath, c.Logger,
		c.IssuanceOrigin, c.IssuanceSigners, c.EvidenceOrigin, c.EvidenceSigners)
	fatalIfErr(t, err)
	t.Cleanup(func() { s.Close() })
	config := c.Config
	config.Signer = &faultySigner{s, c.Faults}
	config.IssuanceVerifiers = verifiers(c.IssuanceSigners)
	config.EvidenceVerifiers = verifiers(c.EvidenceSigners)
	return config
}

func newTestDB(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lock.db")
	conn, err := sqlite.OpenConn(path, sqlite.OpenReadWrite|sqlite.OpenCreate)
	fatalIfErr(t, err)
	defer conn.Close()
	fatalIfErr(t, sqlitex.ExecuteTransient(conn,
		"CREATE TABLE locks (origin TEXT PRIMARY KEY, body BLOB NOT NULL) STRICT", nil))
	return path
}

// lockRow returns the signer database row holding both checkpoints.
func lockRow(t testing.TB, path string) []byte {
	t.Helper()
	conn, err := sqlite.OpenConn(path, sqlite.OpenReadWrite)
	fatalIfErr(t, err)
	defer conn.Close()
	var body []byte
	fatalIfErr(t, sqlitex.Execute(conn, "SELECT body FROM locks WHERE origin = ?", &sqlitex.ExecOptions{
		Args: []any{issuanceOrigin},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			body = make([]byte, stmt.GetLen("body"))
			stmt.GetBytes("body", body)
			return nil
		},
	}))
	if body == nil {
		t.Fatal("lock row not found")
	}
	return body
}

// setLockRow overwrites the signer database row holding both checkpoints.
func setLockRow(t testing.TB, path string, b []byte) {
	t.Helper()
	conn, err := sqlite.OpenConn(path, sqlite.OpenReadWrite)
	fatalIfErr(t, err)
	defer conn.Close()
	fatalIfErr(t, sqlitex.Execute(conn, "UPDATE locks SET body = ? WHERE origin = ?",
		&sqlitex.ExecOptions{Args: []any{b, issuanceOrigin}}))
	if conn.Changes() != 1 {
		t.Fatal("lock row not found")
	}
}

type signerFaults struct {
	// UpdateCallback, if set, is called before every Update. If apply is
	// false, the update is not performed. The returned error is returned by
	// Update in any case.
	UpdateCallback func() (apply bool, err error)

	// UpdateResult, if set, replaces the checkpoints and subtree signatures
	// returned by successful updates, which are still applied.
	UpdateResult func(u lockstep.CheckpointUpdate, issuance, evidence []byte,
		subtrees [][]lockstep.SubtreeSignature) ([]byte, []byte, [][]lockstep.SubtreeSignature)
}

type faultySigner struct {
	lockstep.CheckpointSigner
	faults *signerFaults
}

func (s *faultySigner) Update(ctx context.Context, u lockstep.CheckpointUpdate) (issuance, evidence []byte, subtrees [][]lockstep.SubtreeSignature, err error) {
	var finalErr error
	if s.faults.UpdateCallback != nil {
		apply, err := s.faults.UpdateCallback()
		finalErr = err
		if !apply {
			return nil, nil, nil, finalErr
		}
	}
	issuance, evidence, subtrees, err = s.CheckpointSigner.Update(ctx, u)
	if err != nil {
		return nil, nil, nil, err
	}
	if finalErr != nil {
		return nil, nil, nil, finalErr
	}
	if s.faults.UpdateResult != nil {
		issuance, evidence, subtrees = s.faults.UpdateResult(u, issuance, evidence, subtrees)
	}
	return issuance, evidence, subtrees, nil
}

// failUpdate returns an UpdateCallback that fails every update. If persist is
// true, the update is applied anyway, simulating an error after the write went
// through, such as a response timeout.
func failUpdate(persist bool) func() (apply bool, err error) {
	return func() (apply bool, err error) {
		return persist, errors.New("signer update error")
	}
}

func verifiers(signers []*torchwood.CosignatureSigner) []*torchwood.CosignatureVerifier {
	var verifiers []*torchwood.CosignatureVerifier
	for _, s := range signers {
		verifiers = append(verifiers, s.Verifier())
	}
	return verifiers
}

func newTestSigner(t testing.TB, name string) *torchwood.CosignatureSigner {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	s, err := torchwood.NewCosignatureSigner(name, key)
	fatalIfErr(t, err)
	t.Logf("%s key: %x", name, key.Bytes())
	return s
}

func NewEmptyTestLogs(t testing.TB) *TestLogs {
	t.Helper()
	return NewEmptyTestLogsWithConfig(t, newTestConfig(t))
}

func NewEmptyTestLogsWithConfig(t testing.TB, config testConfig) *TestLogs {
	t.Helper()
	logLevel := &slog.LevelVar{}
	logLevel.Set(slog.LevelDebug)
	config.Logger = slog.New(&levelHandler{config.Logger.Handler(), logLevel})
	fatalIfErr(t, lockstep.CreateLogs(t.Context(), config.build(), nil))
	tl := &TestLogs{t: t, Config: config, l: logLevel,
		sequenced: &sequencedEntries{m: make(map[int64]*lockstep.PendingLogEntry)}}
	tl.CheckLog(0)
	logs, size, err := lockstep.LoadLogs(context.Background(), config.build())
	fatalIfErr(t, err)
	if size != 0 {
		t.Fatalf("LoadLogs returned size %d for new logs", size)
	}
	tl.Logs = logs
	tl.CheckLog(0)
	return tl
}

func testLogHandler(t testing.TB) slog.Handler {
	return slog.NewTextHandler(writerFunc(func(p []byte) (n int, err error) {
		t.Logf("%s", p)
		return len(p), nil
	}), &slog.HandlerOptions{
		AddSource: true,
		Level:     slog.LevelDebug,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.SourceKey {
				src := a.Value.Any().(*slog.Source)
				a.Value = slog.StringValue(fmt.Sprintf("%s:%d", filepath.Base(src.File), src.Line))
			}
			return a
		},
	})
}

// levelHandler filters a handler by a level that can be changed after the
// Config is copied into the Logs.
type levelHandler struct {
	slog.Handler
	level *slog.LevelVar
}

func (h *levelHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= h.level.Level() && h.Handler.Enabled(ctx, l)
}

func (h *levelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &levelHandler{h.Handler.WithAttrs(attrs), h.level}
}

func (h *levelHandler) WithGroup(name string) slog.Handler {
	return &levelHandler{h.Handler.WithGroup(name), h.level}
}

type writerFunc func(p []byte) (n int, err error)

func (f writerFunc) Write(p []byte) (n int, err error) {
	return f(p)
}

func (tl *TestLogs) Quiet() {
	tl.l.Set(slog.LevelWarn)
}

func ReloadLogs(t testing.TB, tl *TestLogs) *TestLogs {
	t.Helper()
	logs, size, err := lockstep.LoadLogs(context.Background(), tl.Config.build())
	fatalIfErr(t, err)
	if ic, _ := tl.lockCheckpoints(); size != ic.N {
		t.Fatalf("LoadLogs returned size %d, the lock checkpoint has size %d", size, ic.N)
	}
	return &TestLogs{t: t,
		Logs:      logs,
		Config:    tl.Config,
		l:         tl.l,
		sequenced: tl.sequenced,
	}
}

// SyncMirror stands in for the synchronizer. It uploads the missing entries
// of the issuance log to the mirror, up to the checkpoint committed to the
// signer, and tells the sequencer.
func (tl *TestLogs) SyncMirror(m *testMirror) {
	t := tl.t
	t.Helper()
	ib, _, err := lockstep.SplitLockCheckpoints(lockRow(t, tl.Config.DBPath))
	fatalIfErr(t, err)
	m.Synced(m.Fake.Sync(t, ib, mirrortest.Tiles(func(ctx context.Context, path string) ([]byte, error) {
		return tl.Config.Backend.Fetch(ctx, "issuance/"+path)
	})))
}

// CheckMirror verifies that the mirror holds exactly the first size entries
// of the issuance log.
func (tl *TestLogs) CheckMirror(m *testMirror, size int64) {
	t := tl.t
	t.Helper()
	name := m.Client().Verifier().Name()
	if got := m.Fake.Size(tl.Config.IssuanceOrigin); got != size {
		t.Errorf("mirror %s has size %d, expected %d", name, got, size)
		return
	}
	entries := m.Fake.Entries(tl.Config.IssuanceOrigin)
	if int64(len(entries)) != size {
		t.Errorf("mirror %s has %d entries, expected %d", name, len(entries), size)
		return
	}
	tl.sequenced.mu.Lock()
	defer tl.sequenced.mu.Unlock()
	for i, e := range tl.sequenced.m {
		if i < size && !bytes.Equal(entries[i], e.IssuanceLeaf) {
			t.Errorf("mirror %s has the wrong entry %d", name, i)
		}
	}
}

// logSide describes one of the two logs, for test helpers that operate on
// each of them in turn.
type logSide struct {
	name    string
	prefix  string
	origin  string
	signers []*torchwood.CosignatureSigner
	leaf    func(*lockstep.PendingLogEntry) []byte
}

func (tl *TestLogs) sides() [2]logSide {
	return [2]logSide{
		{"issuance", "issuance/", tl.Config.IssuanceOrigin, tl.Config.IssuanceSigners,
			func(e *lockstep.PendingLogEntry) []byte { return e.IssuanceLeaf }},
		{"evidence", "evidence/", tl.Config.EvidenceOrigin, tl.Config.EvidenceSigners,
			func(e *lockstep.PendingLogEntry) []byte { return e.EvidenceLeaf }},
	}
}

// lockCheckpoints returns the issuance and evidence checkpoints committed to
// the signer database.
func (tl *TestLogs) lockCheckpoints() (ic, ec torchwood.Checkpoint) {
	t := tl.t
	t.Helper()
	ib, eb, err := lockstep.SplitLockCheckpoints(lockRow(t, tl.Config.DBPath))
	fatalIfErr(t, err)
	ic = openCheckpoint(t, tl.Config.IssuanceOrigin, tl.Config.IssuanceSigners, ib)
	ec = openCheckpoint(t, tl.Config.EvidenceOrigin, tl.Config.EvidenceSigners, eb)
	return ic, ec
}

// CheckLog verifies the state of both logs. If size is not negative, the lock
// checkpoints must be for trees of that size. The checkpoints in object storage
// may lag behind the lock checkpoints, but must be consistent with them, and
// both published trees are fully verified against their checkpoint and data
// tiles. Every entry acknowledged by a wait function must be published at its
// index in both logs.
//
// It returns the sizes of the published issuance and evidence trees.
func (tl *TestLogs) CheckLog(size int64) (published [2]int64) {
	t := tl.t
	t.Helper()

	ic, ec := tl.lockCheckpoints()
	if ic.N != ec.N {
		t.Errorf("lock checkpoints are out of lockstep: issuance %d, evidence %d", ic.N, ec.N)
	}
	if size >= 0 && ic.N != size {
		t.Errorf("expected size %d, got %d", size, ic.N)
	}

	for i, side := range tl.sides() {
		lockCheckpoint := [2]torchwood.Checkpoint{ic, ec}[i]
		published[i] = tl.checkSide(side, lockCheckpoint)
	}
	return published
}

func (tl *TestLogs) checkSide(side logSide, lockCheckpoint torchwood.Checkpoint) int64 {
	t := tl.t
	t.Helper()
	ctx := context.Background()

	b, err := tl.Config.Backend.Fetch(ctx, side.prefix+"checkpoint")
	fatalIfErr(t, err)
	c := openCheckpoint(t, side.origin, side.signers, b)

	if c.N > lockCheckpoint.N {
		t.Errorf("%s checkpoint in object storage (%d) is newer than lock checkpoint (%d)", side.name, c.N, lockCheckpoint.N)
	}
	if c.N == lockCheckpoint.N && c.Hash != lockCheckpoint.Hash {
		t.Errorf("%s checkpoint and lock checkpoint have different hash", side.name)
	}

	entries := make(map[int64][]byte)
	if c.N == 0 {
		expected := sha256.Sum256([]byte{})
		if c.Hash != expected {
			t.Errorf("empty %s log should have empty string hash", side.name)
		}
	} else {
		tree := tlog.Tree{N: c.N, Hash: c.Hash}
		var indexes []int64
		for n := int64(0); n < c.N; n++ {
			indexes = append(indexes, tlog.StoredHashIndex(0, n))
		}
		// tlog.TileHashReader checks the inclusion of every hash in the
		// provided tree, so this checks the validity of the whole Merkle tree.
		leafHashes, err := tlog.TileHashReader(tree, &tileReader{tl, side.prefix}).ReadHashes(indexes)
		fatalIfErr(t, err)

		lastTile := tlog.TileForIndex(torchwood.TileHeight, tlog.StoredHashIndex(0, c.N-1))
		lastTile.L = -1
		for n := int64(0); n <= lastTile.N; n++ {
			tile := tlog.Tile{H: torchwood.TileHeight, L: -1, N: n, W: tileWidth}
			if n == lastTile.N {
				tile = lastTile
			}
			b, err := tl.Config.Backend.Fetch(ctx, side.prefix+torchwood.TilePath(tile))
			fatalIfErr(t, err)
			r, err := gzip.NewReader(bytes.NewReader(b))
			fatalIfErr(t, err)
			b, err = io.ReadAll(r)
			fatalIfErr(t, err)

			for i := 0; i < tile.W; i++ {
				e, rest, err := torchwood.ReadTileEntry(b)
				if err != nil {
					t.Fatalf("invalid %s data tile %v: %v", side.name, tile, err)
				}
				b = rest

				idx := n*tileWidth + int64(i)
				got := tlog.RecordHash(e)
				if exp := leafHashes[idx]; got != exp {
					t.Errorf("%s tile leaf entry %d hashes to %v, level 0 hash is %v", side.name, idx, got, exp)
				}
				if len(e) == 0 {
					t.Errorf("empty %s entry at index %d", side.name, idx)
				}
				entries[idx] = e
			}
			if len(b) != 0 {
				t.Errorf("invalid %s data tile %v: trailing data", side.name, tile)
			}
		}
	}

	tl.sequenced.mu.Lock()
	defer tl.sequenced.mu.Unlock()
	for idx, pe := range tl.sequenced.m {
		if idx >= c.N {
			t.Errorf("acknowledged entry %d is not published in the %s log (size %d)", idx, side.name, c.N)
			continue
		}
		if !bytes.Equal(entries[idx], side.leaf(pe)) {
			t.Errorf("acknowledged entry %d does not match the published %s entry", idx, side.name)
		}
	}

	return c.N
}

func openCheckpoint(t testing.TB, origin string, signers []*torchwood.CosignatureSigner, b []byte) torchwood.Checkpoint {
	t.Helper()
	var noteVerifiers []note.Verifier
	for _, v := range verifiers(signers) {
		noteVerifiers = append(noteVerifiers, v)
	}
	n, err := note.Open(b, note.VerifierList(noteVerifiers...))
	fatalIfErr(t, err)
	if len(n.Sigs) != len(signers) {
		t.Errorf("checkpoint has %d signatures, want %d", len(n.Sigs), len(signers))
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	fatalIfErr(t, err)
	if c.Origin != origin {
		t.Errorf("origin line is %q, expected %q", c.Origin, origin)
	}
	if c.Extension != "" {
		t.Errorf("unexpected extension %q", c.Extension)
	}
	return c
}

// signCheckpoint signs an arbitrary tree head, to craft corrupted state.
func signCheckpoint(t testing.TB, origin string, signers []*torchwood.CosignatureSigner, tree tlog.Tree) []byte {
	t.Helper()
	var ss []note.Signer
	for _, s := range signers {
		ss = append(ss, s)
	}
	b, err := note.Sign(&note.Note{Text: torchwood.Checkpoint{
		Origin: origin, Tree: tree,
	}.String()}, ss...)
	fatalIfErr(t, err)
	return b
}

func (tl *TestLogs) StartSequencer() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	tl.t.Cleanup(func() {
		// Wait for the sequencer to exit, or it might log (or error) after the
		// test is complete.
		cancel()
		<-done
	})
	go func() {
		defer close(done)
		err := tl.Logs.RunSequencer(ctx, 50*time.Millisecond)
		if err != nil && !errors.Is(err, context.Canceled) {
			tl.t.Errorf("RunSequencer returned an error: %v", err)
		}
	}()
}

// checkEntry checks the result of AddLeaf for e, and if it succeeded, records
// the entry for CheckLog.
func (tl *TestLogs) checkEntry(t testing.TB, e *lockstep.PendingLogEntry, expectSuccess bool,
	se lockstep.SequencedEntry, err error) {
	t.Helper()
	if !expectSuccess {
		if err == nil {
			t.Error("expected an error")
		}
		return
	}
	if err != nil {
		t.Error(err)
		return
	}
	if se.Leaf != e {
		t.Error("SequencedEntry.Leaf is not the submitted entry")
	}
	tl.checkSubtree(se)
	tl.sequenced.mu.Lock()
	defer tl.sequenced.mu.Unlock()
	if prev, ok := tl.sequenced.m[se.Index]; ok && prev != e {
		t.Errorf("index %d was assigned to two different entries", se.Index)
	}
	tl.sequenced.m[se.Index] = e
}

// checkSubtree verifies that se is included in its signed subtree. It also
// verifies that the subtree is cosigned by the issuance signers, and by one
// of the mirrors if there are any, and that it was passed to SubtreesSigned.
func (tl *TestLogs) checkSubtree(se lockstep.SequencedEntry) {
	t := tl.t
	t.Helper()
	st := se.Subtree
	if st == nil {
		t.Errorf("entry %d has no subtree", se.Index)
		return
	}
	if se.Index < st.Start || se.Index >= st.End {
		t.Errorf("entry %d is not in its subtree [%d, %d)", se.Index, st.Start, st.End)
	}
	if err := torchwood.CheckRecordInSubtree(se.Proof, st.Start, st.End, st.Hash,
		se.Index, tlog.RecordHash(se.Leaf.IssuanceLeaf)); err != nil {
		t.Errorf("invalid inclusion proof for entry %d in subtree [%d, %d): %v", se.Index, st.Start, st.End, err)
	}
	signers := tl.Config.IssuanceSigners
	want := len(signers)
	if len(tl.Config.Mirrors) > 0 {
		want++
	}
	if len(st.Signatures) != want {
		t.Errorf("subtree [%d, %d) has %d signatures, want %d", st.Start, st.End, len(st.Signatures), want)
		return
	}
	for i, s := range signers {
		sig := st.Signatures[i]
		if sig.Cosigner != s.Name() || sig.KeyHash != s.KeyHash() ||
			!s.Verifier().VerifySubtreeRaw(tl.Config.IssuanceOrigin, st.Start, st.End, st.Hash, sig.Signature) {
			t.Errorf("invalid signature from %q on subtree [%d, %d)", s.Name(), st.Start, st.End)
		}
	}
	if len(tl.Config.Mirrors) > 0 {
		sig := st.Signatures[len(signers)]
		if !slices.ContainsFunc(tl.Config.Mirrors, func(m *testMirror) bool {
			v := m.Client().Verifier()
			return sig.Cosigner == v.Name() && sig.KeyHash == v.KeyHash() &&
				v.VerifySubtreeRaw(tl.Config.IssuanceOrigin, st.Start, st.End, st.Hash, sig.Signature)
		}) {
			t.Errorf("invalid mirror signature from %q on subtree [%d, %d)", sig.Cosigner, st.Start, st.End)
		}
	}
	if !tl.Config.Subtrees.recorded(st) {
		t.Errorf("subtree [%d, %d) of entry %d was not passed to SubtreesSigned", st.Start, st.End, se.Index)
	}
}

// testEntry returns an entry whose leaves are determined by seed, with
// different contents for the two logs so that a mix-up would be detected.
func testEntry(seed uint64) *lockstep.PendingLogEntry {
	var s [32]byte
	binary.BigEndian.PutUint64(s[:], seed)
	r := mathrand.NewChaCha8(s)
	leaf := func(prefix string) []byte {
		b := make([]byte, len(prefix)+1+int(r.Uint64()%64))
		copy(b, prefix)
		r.Read(b[len(prefix):])
		return b
	}
	return &lockstep.PendingLogEntry{
		IssuanceLeaf: leaf("issuance:"),
		EvidenceLeaf: leaf("evidence:"),
	}
}

// testPaddedEntry is like testEntry, but with leaves the size of a typical
// certificate, for benchmarks that care about how much data the logs move.
func testPaddedEntry(seed uint64) *lockstep.PendingLogEntry {
	e := testEntry(seed)
	e.IssuanceLeaf = append(e.IssuanceLeaf, bytes.Repeat([]byte("A"), 1500)...)
	e.EvidenceLeaf = append(e.EvidenceLeaf, bytes.Repeat([]byte("B"), 500)...)
	return e
}

// addEntry is like addEntryWithSeed, with a random seed.
func addEntry(t testing.TB, tl *TestLogs) func() (lockstep.SequencedEntry, error) {
	t.Helper()
	return addEntryWithSeed(t, tl, mathrand.Uint64())
}

// addEntryWithSeed submits testEntry(seed), expecting it to be sequenced.
// See [TestLogs.submit].
func addEntryWithSeed(t testing.TB, tl *TestLogs, seed uint64) func() (lockstep.SequencedEntry, error) {
	t.Helper()
	return tl.submit(t, testEntry(seed), true)
}

// addEntryExpectFailure is like addEntryExpectFailureWithSeed, with a random
// seed.
func addEntryExpectFailure(t testing.TB, tl *TestLogs) func() (lockstep.SequencedEntry, error) {
	t.Helper()
	return addEntryExpectFailureWithSeed(t, tl, mathrand.Uint64())
}

// addEntryExpectFailureWithSeed submits testEntry(seed), expecting AddLeaf to
// fail. See [TestLogs.submit].
func addEntryExpectFailureWithSeed(t testing.TB, tl *TestLogs, seed uint64) func() (lockstep.SequencedEntry, error) {
	t.Helper()
	return tl.submit(t, testEntry(seed), false)
}

// submit calls AddLeaf for e in the background, and returns once AddLeaf is
// waiting for the pool to be sequenced, or has failed, so that the next
// Sequence call includes e. It must be called in a synctest bubble.
//
// The returned function waits for AddLeaf to return, and checks its result
// with checkEntry. If the test doesn't call it, it's called at cleanup.
func (tl *TestLogs) submit(t testing.TB, e *lockstep.PendingLogEntry, expectSuccess bool) func() (lockstep.SequencedEntry, error) {
	t.Helper()
	type result struct {
		se  lockstep.SequencedEntry
		err error
	}
	done := make(chan result, 1)
	go func() {
		se, err := tl.Logs.AddLeaf(context.Background(), e)
		done <- result{se, err}
	}()
	synctest.Wait()
	var r *result
	wait := func() (lockstep.SequencedEntry, error) {
		t.Helper()
		if r == nil {
			res := <-done
			r = &res
			tl.checkEntry(t, e, expectSuccess, r.se, r.err)
		}
		return r.se, r.err
	}
	t.Cleanup(func() { wait() })
	return wait
}

type tileReader struct {
	tl     *TestLogs
	prefix string
}

func (r *tileReader) Height() int {
	return torchwood.TileHeight
}

func (r *tileReader) ReadTiles(tiles []tlog.Tile) (data [][]byte, err error) {
	for _, t := range tiles {
		b, err := r.tl.Config.Backend.Fetch(context.Background(), r.prefix+torchwood.TilePath(t))
		if err != nil {
			return nil, err
		}
		data = append(data, b)
	}
	return data, nil
}

func (r *tileReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

type MemoryBackend struct {
	t   testing.TB
	mu  sync.Mutex
	m   map[string][]byte
	imm map[string]bool
	del map[string]bool

	uploads atomic.Uint64

	UploadCallback func(key string, data []byte) (apply bool, err error)
}

func NewMemoryBackend(t testing.TB) *MemoryBackend {
	return &MemoryBackend{
		t: t, m: make(map[string][]byte), imm: make(map[string]bool), del: make(map[string]bool),
	}
}

func (b *MemoryBackend) Upload(ctx context.Context, key string, data []byte, opts *lockstep.UploadOptions) error {
	b.uploads.Add(1)
	if len(data) == 0 {
		b.t.Errorf("uploaded key %q with empty data", key)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var finalErr error
	if b.UploadCallback != nil {
		apply, err := b.UploadCallback(key, data)
		finalErr = err
		if !apply {
			return finalErr
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.imm[key] && !bytes.Equal(b.m[key], data) {
		b.t.Errorf("immutable key %q was modified", key)
	}
	if b.del[key] {
		b.t.Errorf("deleted key %q was re-uploaded", key)
	}
	b.m[key] = data
	b.imm[key] = opts != nil && opts.Immutable
	return finalErr
}

// failUpload returns an UploadCallback that fails uploads of keys with the
// given prefix. If persist is true, the upload is applied anyway, simulating
// an error after the write went through, such as a response timeout.
func failUpload(prefix string, persist bool) func(key string, data []byte) (apply bool, err error) {
	return func(key string, data []byte) (apply bool, err error) {
		if strings.HasPrefix(key, prefix) {
			return persist, fmt.Errorf("%s upload error", prefix)
		}
		return true, nil
	}
}

func (b *MemoryBackend) Fetch(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.m[key]
	if !ok {
		return nil, fmt.Errorf("key %q not found", key)
	}
	if b.del[key] {
		b.t.Errorf("deleted key %q was fetched", key)
		return nil, fmt.Errorf("key %q not found", key)
	}
	return data, nil
}

func (b *MemoryBackend) Discard(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[key]; !ok {
		b.t.Errorf("deleted missing key %q", key)
		return fmt.Errorf("key %q not found", key)
	}
	if b.del[key] {
		b.t.Errorf("deleted key %q was deleted again", key)
		return fmt.Errorf("key %q not found", key)
	}
	b.del[key] = true
	return nil
}

func (b *MemoryBackend) Metrics() []prometheus.Collector { return nil }

func fatalIfErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
