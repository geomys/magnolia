// Package synchronizer brings the mirrors that fell behind back to the latest
// checkpoint of the issuance log.
//
// A pool extends a tree, and the sequencer only submits the pool to the
// cosigner mirrors that hold exactly that tree, see [lockstep.Mirror]. A
// cosigner mirror is behind when the process starts, when a submission to it
// fails, and when it misses a pool. A follower mirror is behind every time
// the log grows.
//
// The synchronizer reads the missing entries from the tiles of the log,
// uploads them to the mirror, and hands the mirror back with
// [lockstep.Mirror.Synced].
package synchronizer

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/tlogmirror"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/mod/sumdb/tlog"
)

// A CheckpointReader has the latest signed checkpoints of a pair of logs. It
// is implemented by [lockstep.CheckpointSigner].
type CheckpointReader interface {
	Checkpoints(ctx context.Context) (first, second []byte, err error)
}

// A Fetcher reads the files of a pair of logs. It is implemented by
// [lockstep.Backend].
type Fetcher interface {
	Fetch(ctx context.Context, key string) ([]byte, error)
}

type Config struct {
	Logger *slog.Logger

	// Signer has the latest checkpoint of the issuance log, as its first
	// checkpoint. The sequencer extends the tree of this checkpoint. The
	// published checkpoint can be older.
	Signer CheckpointReader

	// Backend has the tiles of the issuance log, under "issuance/".
	Backend Fetcher
}

// A Synchronizer keeps a set of mirrors current. It must be made with [New].
type Synchronizer struct {
	c Config

	size     *prometheus.GaugeVec
	uploaded *prometheus.CounterVec
	duration *prometheus.SummaryVec
	errors   *prometheus.CounterVec

	mu sync.Mutex
	// stop ends the work of the last call to Start, and waits for it. It is
	// nil before the first call.
	stop func()
	// names are the names of the mirrors of the last call to Start.
	names map[string]bool
}

// New returns a Synchronizer, which does nothing until [Synchronizer.Start].
func New(c Config) (*Synchronizer, error) {
	switch {
	case c.Logger == nil:
		return nil, errors.New("missing Logger")
	case c.Signer == nil:
		return nil, errors.New("missing Signer")
	case c.Backend == nil:
		return nil, errors.New("missing Backend")
	}
	return &Synchronizer{
		c: c,
		size: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "mirror_sync_tree_size",
			Help: "Tree size each mirror reached with its last sync.",
		}, []string{"mirror"}),
		uploaded: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mirror_sync_uploaded_entries_total",
			Help: "Number of entries sent to each mirror to bring it to the latest tree.",
		}, []string{"mirror"}),
		duration: prometheus.NewSummaryVec(prometheus.SummaryOpts{
			Name:       "mirror_sync_duration_seconds",
			Help:       "Time each mirror stayed behind, until it reached the latest tree.",
			Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
			MaxAge:     1 * time.Minute,
			AgeBuckets: 6,
		}, []string{"mirror"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mirror_sync_errors_total",
			Help: "Number of failed attempts to bring each mirror to the latest tree.",
		}, []string{"mirror"}),
	}, nil
}

// Metrics returns the metrics to register for the synchronizer.
func (s *Synchronizer) Metrics() []prometheus.Collector {
	return []prometheus.Collector{s.size, s.uploaded, s.duration, s.errors}
}

// Start keeps mirrors current until ctx is done, or until the next call to
// Start. Each mirror is handled independently, so one that doesn't respond
// doesn't hold back the others. The mirrors are the cosigners and the
// followers of the [lockstep.MirrorSet] of the sequencer.
//
// Start first ends the work of the previous call, and waits for its uploads
// to stop. If that interrupts the sync of a mirror that is also in mirrors,
// the sync starts again.
func (s *Synchronizer) Start(ctx context.Context, mirrors []*lockstep.Mirror) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop != nil {
		s.stop()
	}

	// Delete the metrics of mirrors that are gone.
	names := make(map[string]bool)
	for _, m := range mirrors {
		names[m.Client().Verifier().Name()] = true
	}
	for name := range s.names {
		if !names[name] {
			s.size.DeleteLabelValues(name)
			s.uploaded.DeleteLabelValues(name)
			s.duration.DeleteLabelValues(name)
			s.errors.DeleteLabelValues(name)
		}
	}
	s.names = names

	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, m := range mirrors {
		wg.Go(func() { s.run(ctx, m) })
	}
	s.stop = func() {
		cancel()
		wg.Wait()
	}
}

// retryDelays are the waits after each consecutive failed attempt to sync a
// mirror. The last one applies to all the attempts that follow.
//
// The first is short because an attempt can fail for reading the checkpoint
// from the signer a moment before the sequencer writes its tiles.
var retryDelays = []time.Duration{
	10 * time.Millisecond,
	100 * time.Millisecond,
	100 * time.Millisecond,
	100 * time.Millisecond,
	100 * time.Millisecond,
	100 * time.Millisecond,
	1 * time.Second,
	5 * time.Second,
	15 * time.Second,
	30 * time.Second,
}

// syncTimeout is how long it can take to bring a mirror to one checkpoint.
// The mirror keeps the uploaded entries, so the next attempt resumes after
// them.
const syncTimeout = 5 * time.Minute

// run keeps m current. It only returns once ctx is done.
func (s *Synchronizer) run(ctx context.Context, m *lockstep.Mirror) {
	name := m.Client().Verifier().Name()
	log := s.c.Logger.With("mirror", name)
	for {
		known, err := m.WaitBehind(ctx)
		if err != nil {
			if ctx.Err() == nil {
				panic(fmt.Sprintf("synchronizer: WaitBehind failed before the context was done: %v", err))
			}
			return
		}
		start := time.Now()
		var failures int
		for {
			cp, err := s.latest(ctx)
			if err == nil {
				err = s.sync(ctx, m, cp, known)
			}
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errAhead) {
				// Someone else submitted a newer checkpoint to the mirror.
				// That is not a failure if the signer has the same checkpoint
				// by now.
				if latest, err := s.latest(ctx); err == nil && latest.tree.N > cp.tree.N {
					continue
				}
			}
			if err != nil {
				// The latest checkpoint is signed before its tiles are
				// written, so the tiles can be missing for a moment.
				if failures == 0 && errors.Is(err, fs.ErrNotExist) {
					log.DebugContext(ctx, "the tiles of the latest checkpoint are not there yet", "err", err)
				} else {
					msg := "couldn't sync mirror"
					switch {
					case errors.Is(err, errAhead):
						msg = "mirror has a checkpoint newer than the latest"
					case refused(err):
						msg = "mirror disagrees about the issuance log"
					}
					log.ErrorContext(ctx, msg, "failures", failures+1, "err", err)
					s.errors.WithLabelValues(name).Inc()
				}
				delay := retryDelays[min(failures, len(retryDelays)-1)]
				failures++
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return
				}
				continue
			}
			known, failures = cp.tree.N, 0
			s.size.WithLabelValues(name).Set(float64(known))
			// The sequencer does not submit to the mirror while we're syncing
			// it, so there is more to upload if the log grew in the meantime.
			if latest, err := s.latest(ctx); err != nil || latest.tree.N != known {
				continue
			}
			break
		}
		m.Synced(known)
		elapsed := time.Since(start)
		s.duration.WithLabelValues(name).Observe(elapsed.Seconds())
		log.InfoContext(ctx, "synced mirror", "tree_size", known, "elapsed", elapsed)
	}
}

// A checkpoint is a checkpoint of the issuance log signed by the CA.
type checkpoint struct {
	signed []byte
	tree   tlog.Tree
}

// latest returns the latest checkpoint of the issuance log. Its signatures
// are not verified, since it comes from the signer and the mirror verifies
// them.
func (s *Synchronizer) latest(ctx context.Context) (checkpoint, error) {
	signed, _, err := s.c.Signer.Checkpoints(ctx)
	if err != nil {
		return checkpoint{}, fmt.Errorf("couldn't get the latest checkpoint: %w", err)
	}
	i := bytes.LastIndex(signed, []byte("\n\n"))
	if i < 0 {
		return checkpoint{}, errors.New("malformed latest checkpoint: no signatures")
	}
	cp, err := torchwood.ParseCheckpoint(string(signed[:i+1]))
	if err != nil {
		return checkpoint{}, fmt.Errorf("malformed latest checkpoint: %w", err)
	}
	return checkpoint{signed: signed, tree: cp.Tree}, nil
}

// errAhead means the mirror has a newer checkpoint than the target of the
// sync.
var errAhead = errors.New("the mirror is ahead")

// maxTries is how many times a request to a mirror is made. A request
// expects the mirror to be at a certain size. If the mirror is elsewhere, it
// answers with where it is, and the request is made again from there. A
// mirror moves when anyone else submits to it.
const maxTries = 4

// sync brings m to the checkpoint cp. m is expected to be at size known,
// which is -1 if the size is unknown. sync can handle m not being at the
// expected size.
func (s *Synchronizer) sync(ctx context.Context, m *lockstep.Mirror, cp checkpoint, known int64) error {
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	c := m.Client()
	name := c.Verifier().Name()
	tiles := tileReader{s.c.Backend}
	hashes := torchwood.TileHashReaderWithContext(ctx, cp.tree, tiles)

	// Move the pending checkpoint of the mirror to cp. A mirror of unknown
	// size is most likely to be at the latest tree, or not far from it. If
	// its pending checkpoint has a different size, the mirror answers with
	// that size, and the request is made again from there.
	old := known
	if old < 0 || old > cp.tree.N {
		old = cp.tree.N
	}
	var err error
	for range maxTries {
		err = addCheckpoint(ctx, c, cp, old, hashes)
		conflict, ok := errors.AsType[*tlogmirror.ConflictError](err)
		if !ok {
			break
		}
		if conflict.Size > cp.tree.N {
			return fmt.Errorf("%w: its pending checkpoint has size %d, past size %d", errAhead, conflict.Size, cp.tree.N)
		}
		old = conflict.Size
	}
	if err != nil {
		return fmt.Errorf("add-checkpoint to size %d: %w", cp.tree.N, err)
	}

	// Upload the missing entries. They might not start at the previous
	// pending checkpoint of the mirror. If they start elsewhere, or if the
	// mirror only saved part of an upload, the mirror answers with its next
	// entry, and the upload is made again from there.
	start, ticket := old, []byte(nil)
	for tries := 0; tries < maxTries; {
		packages := s.countEntries(name, tlogmirror.PackagesFromTiles(ctx, cp.tree, start, tiles))
		_, err = c.AddEntries(ctx, cp.signed, start, ticket, packages)
		if err == nil {
			return nil
		}
		stand, ok := errors.AsType[*tlogmirror.EntriesError](err)
		if !ok {
			return fmt.Errorf("add-entries from %d to size %d: %w", start, cp.tree.N, err)
		}
		if stand.Size > cp.tree.N {
			return fmt.Errorf("%w: it accepts uploads up to size %d, past size %d", errAhead, stand.Size, cp.tree.N)
		}
		if stand.Size < cp.tree.N || stand.Next > cp.tree.N {
			return fmt.Errorf("add-entries from %d to size %d: %w", start, cp.tree.N, err)
		}
		// If the mirror saved part of the upload, that is progress, and it
		// doesn't count as a try.
		if stand.Next <= start {
			tries++
		}
		start, ticket = stand.Next, stand.Ticket
	}
	return fmt.Errorf("add-entries to size %d: the mirror is still missing entry %d after %d tries", cp.tree.N, start, maxTries)
}

// addCheckpoint submits cp to a mirror. The pending checkpoint of the mirror
// is expected to have size old.
func addCheckpoint(ctx context.Context, c *tlogmirror.Client, cp checkpoint, old int64, hashes tlog.HashReader) error {
	var proof tlog.TreeProof
	if old > 0 {
		var err error
		proof, err = tlog.ProveTree(cp.tree.N, old, hashes)
		if err != nil {
			return fmt.Errorf("couldn't prove that the tree of size %d extends the tree of size %d: %w", cp.tree.N, old, err)
		}
	}
	return c.AddCheckpoint(ctx, old, proof, cp.signed)
}

// countEntries counts the entries of the packages as sent to the mirror,
// whether or not the mirror goes on to accept them.
func (s *Synchronizer) countEntries(mirror string, packages iter.Seq2[tlogmirror.Package, error]) iter.Seq2[tlogmirror.Package, error] {
	uploaded := s.uploaded.WithLabelValues(mirror)
	return func(yield func(tlogmirror.Package, error) bool) {
		for p, err := range packages {
			uploaded.Add(float64(len(p.Entries)))
			if !yield(p, err) {
				return
			}
		}
	}
}

// refused reports whether err is the mirror refusing a proof, which is
// evidence that it holds a tree that is not a prefix of ours.
func refused(err error) bool {
	e, ok := errors.AsType[*tlogmirror.StatusError](err)
	return ok && e.StatusCode == http.StatusUnprocessableEntity
}

// maxDataTileSize is the maximum size of an entry bundle: 256 entries of the
// maximum size, each with a two-byte length prefix.
const maxDataTileSize = torchwood.TileWidth * (2 + 65535)

// A tileReader reads the tiles of the issuance log from a backend, where the
// entry bundles are compressed.
type tileReader struct {
	backend Fetcher
}

func (r tileReader) ReadTiles(ctx context.Context, tiles []tlog.Tile) (data [][]byte, err error) {
	for _, t := range tiles {
		b, err := r.ReadEndpoint(ctx, torchwood.TilePath(t))
		if err != nil {
			return nil, err
		}
		if t.L == -1 {
			gz, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return nil, fmt.Errorf("couldn't decompress %s: %w", torchwood.TilePath(t), err)
			}
			b, err = io.ReadAll(io.LimitReader(gz, maxDataTileSize+1))
			if err != nil {
				return nil, fmt.Errorf("couldn't decompress %s: %w", torchwood.TilePath(t), err)
			}
			if len(b) > maxDataTileSize {
				return nil, fmt.Errorf("%s is larger than %d bytes", torchwood.TilePath(t), maxDataTileSize)
			}
		}
		data = append(data, b)
	}
	return data, nil
}

func (r tileReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

func (r tileReader) ReadEndpoint(ctx context.Context, path string) ([]byte, error) {
	b, err := r.backend.Fetch(ctx, "issuance/"+path)
	if err != nil {
		return nil, fmt.Errorf("couldn't read %s: %w", path, err)
	}
	return b, nil
}
