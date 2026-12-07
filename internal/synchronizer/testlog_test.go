package synchronizer_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/synchronizer"
	"geomys.org/magnolia/internal/tlogmirror"
	"geomys.org/magnolia/internal/tlogmirror/mirrortest"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	issuanceOrigin = "example.com/synchronizer/issuance"
	evidenceOrigin = "example.com/synchronizer/evidence"

	// period is the sequencing period of the test logs. The sequencer signs
	// a checkpoint every period, so a short one makes the tests slow.
	period = time.Second
)

// logKeys are the keys of a pair of test logs.
type logKeys struct {
	issuance, evidence *torchwood.CosignatureSigner
}

func newKeys(t testing.TB) logKeys {
	t.Helper()
	signer := func(name string) *torchwood.CosignatureSigner {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		s, err := torchwood.NewCosignatureSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return logKeys{signer(issuanceOrigin), signer(evidenceOrigin)}
}

// newFake returns a fake mirror that accepts the issuance log signed by keys.
// It must be called inside the synctest bubble.
func newFake(t testing.TB, keys logKeys, name string) *mirrortest.Mirror {
	t.Helper()
	fake := mirrortest.New(t, name)
	fake.AddLog(issuanceOrigin, keys.issuance.Verifier())
	return fake
}

// A memoryBackend is a [lockstep.Backend] that keeps the files in memory.
type memoryBackend struct {
	mu sync.Mutex
	m  map[string][]byte
	// If missing is not nil, Fetch calls it with the key. If missing returns
	// true, Fetch behaves as if the key didn't exist.
	missing func(key string) bool
}

func (b *memoryBackend) Upload(ctx context.Context, key string, data []byte, opts *lockstep.UploadOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[key] = bytes.Clone(data)
	return nil
}

func (b *memoryBackend) Fetch(ctx context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.m[key]
	if !ok || b.missing != nil && b.missing(key) {
		return nil, &fs.PathError{Op: "open", Path: key, Err: fs.ErrNotExist}
	}
	return data, nil
}

func (b *memoryBackend) Discard(ctx context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, key)
	return nil
}

func (b *memoryBackend) Metrics() []prometheus.Collector { return nil }

// setMissing sets the function that makes Fetch fail.
func (b *memoryBackend) setMissing(missing func(key string) bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.missing = missing
}

// A testLog is a pair of logs with a running sequencer.
type testLog struct {
	t       testing.TB
	name    string
	keys    logKeys
	db      string
	backend *memoryBackend
	signer  *lockstep.SQLiteSigner
	logs    *lockstep.Logs
	// mirrors are the cosigner mirrors of the sequencer, and followers are
	// its follower mirrors.
	mirrors, followers []*lockstep.Mirror
	stop               func()

	mu sync.Mutex
	// next numbers the entries, to make each different.
	next int
	// entries are the issuance log entries that AddLeaf returned, by index.
	entries map[int64][]byte
}

// newTestLog creates a pair of logs and starts its sequencer, which submits
// to mirrors, if any. It must be called inside the synctest bubble.
func newTestLog(t testing.TB, name string, keys logKeys, mirrors ...*lockstep.Mirror) *testLog {
	t.Helper()
	return newTestLogWithFollowers(t, name, keys, mirrors, nil)
}

// newTestLogWithFollowers is like newTestLog, with follower mirrors too.
func newTestLogWithFollowers(t testing.TB, name string, keys logKeys, mirrors, followers []*lockstep.Mirror) *testLog {
	t.Helper()
	tl := &testLog{
		t: t, name: name, keys: keys,
		db:        filepath.Join(t.TempDir(), "lock.db"),
		backend:   &memoryBackend{m: make(map[string][]byte)},
		entries:   make(map[int64][]byte),
		followers: followers,
	}
	if err := lockstep.CreateSQLiteLockDatabase(tl.db); err != nil {
		t.Fatal(err)
	}
	tl.load(true, mirrors...)
	return tl
}

// reload stops the sequencer, and loads the logs again as a new process
// would, with the given mirrors.
func (tl *testLog) reload(mirrors ...*lockstep.Mirror) {
	tl.t.Helper()
	tl.stop()
	tl.load(false, mirrors...)
}

func (tl *testLog) load(create bool, mirrors ...*lockstep.Mirror) {
	t := tl.t
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	signer, err := lockstep.NewSQLiteSigner(context.Background(), tl.db, logger,
		issuanceOrigin, []*torchwood.CosignatureSigner{tl.keys.issuance},
		evidenceOrigin, []*torchwood.CosignatureSigner{tl.keys.evidence})
	if err != nil {
		t.Fatal(err)
	}
	config := lockstep.Config{
		Logger:            logger,
		Backend:           tl.backend,
		Signer:            signer,
		IssuanceOrigin:    issuanceOrigin,
		IssuanceVerifiers: []*torchwood.CosignatureVerifier{tl.keys.issuance.Verifier()},
		EvidenceOrigin:    evidenceOrigin,
		EvidenceVerifiers: []*torchwood.CosignatureVerifier{tl.keys.evidence.Verifier()},
		CosignerMirrors:   mirrors,
		FollowerMirrors:   tl.followers,
	}
	if create {
		if err := lockstep.CreateLogs(context.Background(), config, nil); err != nil {
			t.Fatal(err)
		}
	}
	logs, _, err := lockstep.LoadLogs(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	tl.signer, tl.logs, tl.mirrors = signer, logs, mirrors

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := logs.RunSequencer(ctx, period); !errors.Is(err, context.Canceled) {
			t.Errorf("RunSequencer: %v", err)
		}
	}()
	var once sync.Once
	tl.stop = func() {
		once.Do(func() {
			cancel()
			<-done
			signer.Close()
		})
	}
	t.Cleanup(tl.stop)
}

// add adds an entry to the logs, and waits for it to be sequenced.
func (tl *testLog) add() error {
	tl.mu.Lock()
	n := tl.next
	tl.next++
	tl.mu.Unlock()
	padding := strings.Repeat("x", n%100)
	leaf := &lockstep.PendingLogEntry{
		IssuanceLeaf: fmt.Appendf(nil, "%s issuance entry %d %s", tl.name, n, padding),
		EvidenceLeaf: fmt.Appendf(nil, "%s evidence entry %d", tl.name, n),
	}
	se, err := tl.logs.AddLeaf(context.Background(), leaf)
	if err != nil {
		return err
	}
	// Every signed subtree has a cosignature from one of the mirrors.
	if sigs := se.Subtree.Signatures; len(tl.mirrors) > 0 {
		var mirrors []string
		for _, m := range tl.mirrors {
			mirrors = append(mirrors, m.Client().Verifier().Name())
		}
		if len(sigs) != 2 || !slices.Contains(mirrors, sigs[1].Cosigner) {
			tl.t.Errorf("entry %d: got %d subtree signatures, expected one by the CA and one by a mirror", se.Index, len(sigs))
		}
	} else if len(sigs) != 1 {
		tl.t.Errorf("entry %d: got %d subtree signatures, expected one by the CA", se.Index, len(sigs))
	}
	tl.mu.Lock()
	defer tl.mu.Unlock()
	tl.entries[se.Index] = leaf.IssuanceLeaf
	return nil
}

// grow adds n entries to the logs at once, and waits for them to be
// sequenced.
func (tl *testLog) grow(n int64) {
	tl.t.Helper()
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if err := tl.add(); err != nil {
				tl.t.Errorf("AddLeaf: %v", err)
			}
		})
	}
	wg.Wait()
}

// growTo adds entries until the logs have the given size.
func (tl *testLog) growTo(size int64) {
	tl.t.Helper()
	tl.grow(size - tl.size())
	if got := tl.size(); got != size {
		tl.t.Fatalf("the logs have size %d, expected %d", got, size)
	}
}

// checkpoint returns the latest issuance checkpoint, from the signer.
func (tl *testLog) checkpoint() []byte {
	tl.t.Helper()
	cp, _, err := tl.signer.Checkpoints(context.Background())
	if err != nil {
		tl.t.Fatal(err)
	}
	return cp
}

// size returns the size of the latest issuance checkpoint.
func (tl *testLog) size() int64 {
	tl.t.Helper()
	return parseCheckpoint(tl.t, tl.checkpoint()).N
}

func parseCheckpoint(t testing.TB, signed []byte) torchwood.Checkpoint {
	t.Helper()
	i := bytes.LastIndex(signed, []byte("\n\n"))
	if i < 0 {
		t.Fatal("malformed checkpoint")
	}
	cp, err := torchwood.ParseCheckpoint(string(signed[:i+1]))
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// tiles returns the tiles of the issuance log, with the entry bundles
// uncompressed.
func (tl *testLog) tiles() torchwood.TileReader {
	return mirrortest.Tiles(func(ctx context.Context, path string) ([]byte, error) {
		return tl.backend.Fetch(ctx, "issuance/"+path)
	})
}

// The methods below change a mirror like a client other than the
// synchronizer could, using the checkpoints and tiles of the log.

// complete brings the mirror to checkpoint, with all its entries.
func (tl *testLog) complete(fake *mirrortest.Mirror, checkpoint []byte) {
	tl.t.Helper()
	fake.Sync(tl.t, checkpoint, tl.tiles())
}

// pend makes checkpoint the pending checkpoint of the mirror, without
// uploading any entries.
func (tl *testLog) pend(fake *mirrortest.Mirror, checkpoint []byte) {
	t := tl.t
	t.Helper()
	cp := parseCheckpoint(t, checkpoint)
	hashes := torchwood.TileHashReaderWithContext(t.Context(), cp.Tree, tl.tiles())
	c := fake.Client()
	for old := int64(0); ; {
		var proof tlog.TreeProof
		if old > 0 {
			var err error
			proof, err = tlog.ProveTree(cp.N, old, hashes)
			if err != nil {
				t.Fatal(err)
			}
		}
		err := c.AddCheckpoint(t.Context(), old, proof, checkpoint)
		if conflict, ok := errors.AsType[*tlogmirror.ConflictError](err); ok && conflict.Size != old {
			old = conflict.Size
			continue
		}
		if err != nil {
			t.Fatalf("add-checkpoint from %d to %d: %v", old, cp.N, err)
		}
		return
	}
}

// upload uploads the given number of entry packages towards checkpoint,
// starting at the entry start. The packages must not complete the upload. It
// returns the next entry of the mirror.
func (tl *testLog) upload(fake *mirrortest.Mirror, checkpoint []byte, start int64, packages int) (next int64) {
	t := tl.t
	t.Helper()
	cp := parseCheckpoint(t, checkpoint)
	prefix := func(yield func(tlogmirror.Package, error) bool) {
		var n int
		for p, err := range tlogmirror.PackagesFromTiles(t.Context(), cp.Tree, start, tl.tiles()) {
			if n == packages || !yield(p, err) {
				return
			}
			n++
		}
	}
	_, err := fake.Client().AddEntries(t.Context(), checkpoint, start, nil, prefix)
	stand, ok := errors.AsType[*tlogmirror.EntriesError](err)
	if !ok {
		t.Fatalf("add-entries of %d packages from %d to %d: %v", packages, start, cp.N, err)
	}
	return stand.Next
}

// checkSynced verifies that the mirror holds exactly the first size entries
// of the issuance log, and that it was handed back as such.
func (tl *testLog) checkSynced(m *lockstep.Mirror, fake *mirrortest.Mirror, size int64) {
	t := tl.t
	t.Helper()
	name := m.Client().Verifier().Name()
	if got, behind := m.Behind(); behind || got != size {
		t.Errorf("mirror %s is at size %d (behind: %v), expected %d and not behind", name, got, behind, size)
	}
	tl.checkMirror(fake, size)
}

// checkMirror verifies that the mirror holds exactly the first size entries
// of the issuance log.
func (tl *testLog) checkMirror(fake *mirrortest.Mirror, size int64) {
	t := tl.t
	t.Helper()
	if got := fake.Size(issuanceOrigin); got != size {
		t.Errorf("the mirror checkpoint has size %d, expected %d", got, size)
	}
	entries := fake.Entries(issuanceOrigin)
	if int64(len(entries)) != size {
		t.Errorf("the mirror has %d entries, expected %d", len(entries), size)
		return
	}
	tl.mu.Lock()
	defer tl.mu.Unlock()
	for i, e := range tl.entries {
		if i < size && !bytes.Equal(entries[i], e) {
			t.Errorf("the mirror has the wrong entry %d", i)
		}
	}
}

// checkBehind verifies that the mirror was not handed back.
func checkBehind(t testing.TB, m *lockstep.Mirror) {
	t.Helper()
	if size, behind := m.Behind(); !behind {
		t.Errorf("mirror %s was handed back at size %d", m.Client().Verifier().Name(), size)
	}
}

// synchronize starts a synchronizer for the mirrors, reading the log of tl.
func (tl *testLog) synchronize(mirrors ...*lockstep.Mirror) *synchronizer.Synchronizer {
	tl.t.Helper()
	return startSynchronizer(tl.t, synchronizer.Config{
		Mirrors: mirrors,
		Signer:  tl.signer,
		Backend: tl.backend,
	})
}

// startSynchronizer starts a synchronizer, which is stopped at the end of
// the test. The Logger of c is set.
func startSynchronizer(t testing.TB, c synchronizer.Config) *synchronizer.Synchronizer {
	t.Helper()
	c.Logger = slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug}))
	s, err := synchronizer.New(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Run(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Run: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return s
}

// A checkpointFunc is a [synchronizer.CheckpointReader].
type checkpointFunc func(ctx context.Context) (first, second []byte, err error)

func (f checkpointFunc) Checkpoints(ctx context.Context) (first, second []byte, err error) {
	return f(ctx)
}

// syncMetrics are the metrics of a synchronizer for one mirror.
type syncMetrics struct {
	size     float64 // mirror_sync_tree_size
	uploaded float64 // mirror_sync_uploaded_entries_total
	errors   float64 // mirror_sync_errors_total
	syncs    uint64  // the count of mirror_sync_duration_seconds
	duration time.Duration
}

func metricsOf(t testing.TB, s *synchronizer.Synchronizer, m *lockstep.Mirror) syncMetrics {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(s.Metrics()...)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var got syncMetrics
	for _, f := range families {
		for _, metric := range f.GetMetric() {
			var mirror string
			for _, l := range metric.GetLabel() {
				if l.GetName() == "mirror" {
					mirror = l.GetValue()
				}
			}
			if mirror != m.Client().Verifier().Name() {
				continue
			}
			switch f.GetName() {
			case "mirror_sync_tree_size":
				got.size = metric.GetGauge().GetValue()
			case "mirror_sync_uploaded_entries_total":
				got.uploaded = metric.GetCounter().GetValue()
			case "mirror_sync_errors_total":
				got.errors = metric.GetCounter().GetValue()
			case "mirror_sync_duration_seconds":
				got.syncs = metric.GetSummary().GetSampleCount()
				got.duration = time.Duration(metric.GetSummary().GetSampleSum() * float64(time.Second))
			default:
				t.Errorf("unexpected metric %s", f.GetName())
			}
		}
	}
	return got
}

// A requestLog records the requests to a fake mirror, and can run a function
// when one arrives.
type requestLog struct {
	mu       sync.Mutex
	times    map[string][]time.Time // by endpoint
	hooks    []*requestHook
	inHook   bool
	response func(endpoint string) (status int)
}

type requestHook struct {
	endpoint string
	nth      int
	f        func()
}

// logRequests starts recording the requests to the mirror.
func logRequests(fake *mirrortest.Mirror) *requestLog {
	l := &requestLog{times: make(map[string][]time.Time)}
	fake.Intercept(func(r *http.Request) (status int) {
		endpoint := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		l.mu.Lock()
		// A hook makes requests of its own, and they are not recorded.
		if l.inHook {
			l.mu.Unlock()
			return 0
		}
		l.times[endpoint] = append(l.times[endpoint], time.Now())
		var hook *requestHook
		for _, h := range l.hooks {
			if h.endpoint == endpoint && h.nth == len(l.times[endpoint]) {
				hook = h
				l.inHook = true
			}
		}
		response := l.response
		l.mu.Unlock()
		if hook != nil {
			hook.f()
			l.mu.Lock()
			l.inHook = false
			l.mu.Unlock()
		}
		if response != nil {
			return response(endpoint)
		}
		return 0
	})
	return l
}

// before runs f when the nth request to the endpoint, counting from one,
// reaches the mirror, before the mirror handles it. Only one client can be
// making requests besides f.
func (l *requestLog) before(endpoint string, nth int, f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hooks = append(l.hooks, &requestHook{endpoint, nth, f})
}

// respond sets a function that picks the status of each response. If it
// returns zero, the mirror handles the request. A nil function removes it.
func (l *requestLog) respond(response func(endpoint string) (status int)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.response = response
}

// count returns the number of requests to the endpoint, or to all endpoints
// if it is empty.
func (l *requestLog) count(endpoint string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if endpoint != "" {
		return len(l.times[endpoint])
	}
	var n int
	for _, t := range l.times {
		n += len(t)
	}
	return n
}

// requestTimes returns the times of the requests to the endpoint.
func (l *requestLog) requestTimes(endpoint string) []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.times[endpoint])
}

func down(endpoint string) (status int) { return http.StatusServiceUnavailable }

// bubble runs f in a synctest bubble.
func bubble(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, f)
}
