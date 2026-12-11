package lockstep

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	mathrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/acmeerrors"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
	"golang.org/x/sync/errgroup"
)

type Config struct {
	Logger  *slog.Logger
	Backend Backend
	Signer  CheckpointSigner

	PoolSize int

	IssuanceOrigin    string
	IssuanceVerifiers []*torchwood.CosignatureVerifier
	EvidenceOrigin    string
	EvidenceVerifiers []*torchwood.CosignatureVerifier

	// StagingReplicas are backends on other machines to which bundles of new
	// tiles are uploaded before signing a pool. At least one upload must
	// succeed before signing continues.
	//
	// Staging bundles are never discarded from the replicas, and might be
	// orphaned if the pool fails signing.
	StagingReplicas []Backend

	// Mirrors are the mirrors of the issuance log, until they are replaced
	// with [Logs.SetMirrors]. If nil, there are no mirrors.
	Mirrors *MirrorSet

	// MirrorCosignature is whether the subtrees of every pool are cosigned
	// by one of the cosigner mirrors. It must be set if Mirrors has
	// cosigners.
	//
	// If it is set and no cosigner mirror is up-to-date, or there are none,
	// sequencing is skipped, waiting for synchronization or for
	// [Logs.SetMirrors].
	MirrorCosignature bool

	// SubtreesSigned, if not nil, is called once for each non-empty sequenced
	// pool, with the subtree(s) covering the new entries.
	//
	// It's called before the corresponding AddLeaf calls return.
	//
	// Any non-nil error will be returned by those AddLeaf calls.
	SubtreesSigned func(ctx context.Context, subtrees []*SignedSubtree) error
}

func (c *Config) validate() error {
	if c.IssuanceOrigin == "" || c.EvidenceOrigin == "" {
		return errors.New("log origins must not be empty")
	}
	if c.IssuanceOrigin == c.EvidenceOrigin {
		return errors.New("issuance and evidence logs must have different origins")
	}
	if len(c.IssuanceVerifiers) == 0 || len(c.EvidenceVerifiers) == 0 {
		return errors.New("logs must have at least one verifier")
	}
	return c.validateMirrors(c.Mirrors)
}

// validateMirrors checks that s can be the mirrors of the issuance log.
func (c *Config) validateMirrors(s *MirrorSet) error {
	if s == nil {
		return nil
	}
	if len(s.Cosigners) > 0 && !c.MirrorCosignature {
		return errors.New("there are cosigner mirrors, but MirrorCosignature is not set")
	}
	// Subtree signatures are told apart by the name of their cosigner.
	names := make(map[string]bool)
	for _, v := range c.IssuanceVerifiers {
		names[v.Name()] = true
	}
	for _, m := range s.Cosigners {
		name := m.c.Verifier().Name()
		if names[name] {
			return fmt.Errorf("mirror %q has the name of another cosigner", name)
		}
		names[name] = true
	}
	return nil
}

type Logs struct {
	c Config

	// mirrors is the current set of mirrors. It is never nil.
	mirrors atomic.Pointer[MirrorSet]

	// issuanceLog and evidenceLog are owned by sequencePool.
	issuanceLog tlogState
	evidenceLog tlogState

	// poolGate is acquired by AddLeaf before poolMu, while the sequencer
	// takes poolMu directly, so that sequencing doesn't have to queue behind
	// multiple AddLeaf calls under load. It's a one-slot channel so that
	// it can be selected with a context and a timeout.
	poolGate chan struct{}
	// poolMu is held by AddLeaf while adding to currentPool, and by
	// RunSequencer while rotating it. This guarantees that AddLeaf will
	// never add to a pool that already started sequencing.
	poolMu      sync.Mutex
	currentPool *pool
}

type tlogState struct {
	tree tlog.Tree
	// edgeTiles is a map from level to the right-most tile of that level.
	//
	// The map's contents must not be modified, as it might be still in use by
	// an edgeTilesHashReader after sequencing has completed.
	edgeTiles map[int]tileWithBytes
}

func hashTreeHead(n int64, r tlog.HashReader) (tlog.Tree, error) {
	rootHash, err := tlog.TreeHash(n, r)
	if err != nil {
		return tlog.Tree{}, acmeerrors.Internal("couldn't compute tree hash: %w", err)
	}
	return tlog.Tree{N: n, Hash: rootHash}, nil
}

type tileWithBytes struct {
	tlog.Tile
	B []byte
}

func (t tileWithBytes) Path() string {
	return torchwood.TilePath(t.Tile)
}

func (t tileWithBytes) String() string {
	return fmt.Sprintf("%s#%d", torchwood.TilePath(t.Tile), len(t.B))
}

var ErrLogExists = errors.New("checkpoints already exist, refusing to initialize logs")

// CreateLogs creates the logs, with first as their first entry if not nil.
func CreateLogs(ctx context.Context, config Config, first *PendingLogEntry) error {
	if err := config.validate(); err != nil {
		return err
	}
	_, _, err := config.Signer.Checkpoints(ctx)
	if err == nil {
		return ErrLogExists
	}
	if !errors.Is(err, ErrLogNotFound) {
		return fmt.Errorf("couldn't fetch checkpoints from signer: %w", err)
	}
	if _, err := config.Backend.Fetch(ctx, "issuance/checkpoint"); err == nil {
		return fmt.Errorf("issuance checkpoint missing from signer but present in object storage")
	}
	if _, err := config.Backend.Fetch(ctx, "evidence/checkpoint"); err == nil {
		return fmt.Errorf("evidence checkpoint missing from signer but present in object storage")
	}

	ic, ec, err := config.Signer.Create(ctx)
	if err != nil {
		return fmt.Errorf("couldn't create checkpoints: %w", err)
	}
	if _, err := openCheckpoint(config.IssuanceOrigin, config.IssuanceVerifiers, ic); err != nil {
		return fmt.Errorf("couldn't open created issuance checkpoint: %w", err)
	}
	if _, err := openCheckpoint(config.EvidenceOrigin, config.EvidenceVerifiers, ec); err != nil {
		return fmt.Errorf("couldn't open created evidence checkpoint: %w", err)
	}
	if err := config.Backend.Upload(ctx, "issuance/checkpoint", ic, optsCheckpoint); err != nil {
		return fmt.Errorf("couldn't upload issuance checkpoint: %w", err)
	}
	if err := config.Backend.Upload(ctx, "evidence/checkpoint", ec, optsCheckpoint); err != nil {
		return fmt.Errorf("couldn't upload evidence checkpoint: %w", err)
	}

	config.Logger.InfoContext(ctx, "created logs",
		"issuance", config.IssuanceOrigin, "evidence", config.EvidenceOrigin)

	if first == nil {
		return nil
	}
	if err := checkLeaf(first); err != nil {
		return err
	}
	config.Mirrors, config.MirrorCosignature = nil, false
	ls, _, err := LoadLogs(ctx, config)
	if err != nil {
		return fmt.Errorf("couldn't load created logs: %w", err)
	}
	// Nothing else can be using these new logs, so the leaf can go straight
	// into the first pool.
	p := ls.currentPool
	p.pendingLeaves = append(p.pendingLeaves, first)
	if err := ls.sequence(ctx); err != nil {
		return fmt.Errorf("couldn't sequence first entry: %w", err)
	}
	// sequence replaces currentPool, and only returns fatal errors.
	if p.err != nil {
		return fmt.Errorf("couldn't sequence first entry: %w", p.err)
	}
	return nil
}

// LoadLogs loads the logs created with [CreateLogs], and returns them with
// their size, the number of entries in each log at the time of loading.
func LoadLogs(ctx context.Context, config Config) (logs *Logs, size int64, err error) {
	if err := config.validate(); err != nil {
		return nil, 0, err
	}

	// Load the checkpoints from the signer. If we crashed during
	// serialization, the ones from the signer are going to be the latest.
	latestIssuance, latestEvidence, err := config.Signer.Checkpoints(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't fetch checkpoints from signer: %w", err)
	}
	config.Logger.DebugContext(ctx, "loaded checkpoints from signer",
		"issuance", latestIssuance, "evidence", latestEvidence)
	ic, err := openCheckpoint(config.IssuanceOrigin, config.IssuanceVerifiers, latestIssuance)
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't open issuance checkpoint from signer: %w", err)
	}
	ec, err := openCheckpoint(config.EvidenceOrigin, config.EvidenceVerifiers, latestEvidence)
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't open evidence checkpoint from signer: %w", err)
	}

	// Load the checkpoints from the object storage backend, verify them, and
	// compare them to the lock checkpoint.
	issuanceCheckpoint, err := config.Backend.Fetch(ctx, "issuance/checkpoint")
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't fetch issuance checkpoint from object storage: %w", err)
	}
	config.Logger.DebugContext(ctx, "loaded issuance checkpoint from object storage", "checkpoint", issuanceCheckpoint)
	ic1, err := openCheckpoint(config.IssuanceOrigin, config.IssuanceVerifiers, issuanceCheckpoint)
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't open issuance checkpoint from object storage: %w", err)
	}
	evidenceCheckpoint, err := config.Backend.Fetch(ctx, "evidence/checkpoint")
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't fetch evidence checkpoint from object storage: %w", err)
	}
	config.Logger.DebugContext(ctx, "loaded evidence checkpoint from object storage", "checkpoint", evidenceCheckpoint)
	ec1, err := openCheckpoint(config.EvidenceOrigin, config.EvidenceVerifiers, evidenceCheckpoint)
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't open evidence checkpoint from object storage: %w", err)
	}

	switch {
	case ic.N != ec.N:
		return nil, 0, fmt.Errorf("issuance and evidence checkpoints have different sizes: %d != %d", ic.N, ec.N)
	case ic1.N == ic.N && ic1.Hash != ic.Hash:
		return nil, 0, fmt.Errorf("issuance checkpoint hash mismatch: %x != %x", ic1.Hash, ic.Hash)
	case ec1.N == ec.N && ec1.Hash != ec.Hash:
		return nil, 0, fmt.Errorf("evidence checkpoint hash mismatch: %x != %x", ec1.Hash, ec.Hash)
	case ic1.N > ic.N:
		return nil, 0, fmt.Errorf("issuance checkpoint in object storage is newer than lock checkpoint: %d > %d", ic1.N, ic.N)
	case ec1.N > ec.N:
		return nil, 0, fmt.Errorf("evidence checkpoint in object storage is newer than lock checkpoint: %d > %d", ec1.N, ec.N)
	case ic1.N < ic.N || ec1.N < ec.N:
		// It's possible that we crashed between committing a new checkpoint to
		// the lock backend and uploading it to the object storage backend.
		// Apply the staged tiles before continuing.
		config.Logger.WarnContext(ctx, "checkpoint in object storage is older than lock checkpoint",
			"size", ic.N, "old_issuance_size", ic1.N, "old_evidence_size", ec1.N)
		stagedUploads, err := fetchAndDecompress(ctx, config.Backend, stagingPath(ic.Tree, ec.Tree))
		if err != nil {
			return nil, 0, fmt.Errorf("couldn't fetch staged uploads: %w", err)
		}
		if err := applyStagedUploads(ctx, config.Backend, stagedUploads); err != nil {
			return nil, 0, fmt.Errorf("couldn't apply staged uploads: %w", err)
		}
	}

	// Fetch the tiles on the right edge, and verify them against the checkpoint.
	logNames := [2]string{"issuance", "evidence"}
	edgeTiles := [2]map[int]tileWithBytes{make(map[int]tileWithBytes), make(map[int]tileWithBytes)}
	for i, c := range [...]torchwood.Checkpoint{ic, ec} {
		edgeTiles, logName := edgeTiles[i], logNames[i]
		pathPrefix := logName + "/"
		if c.N == 0 {
			continue
		}
		// Fetch the right-most edge tiles by reading the last leaf.
		// TileHashReader will fetch and verify the right tiles as a
		// side-effect.
		if _, err := tlog.TileHashReader(c.Tree, &tileReader{
			fetch: func(key string) ([]byte, error) {
				return config.Backend.Fetch(ctx, pathPrefix+key)
			},
			saveTiles: func(tiles []tlog.Tile, data [][]byte) {
				for i, tile := range tiles {
					if t, ok := edgeTiles[tile.L]; !ok || t.N < tile.N || (t.N == tile.N && t.W < tile.W) {
						edgeTiles[tile.L] = tileWithBytes{tile, data[i]}
					}
				}
			}}).ReadHashes([]int64{tlog.StoredHashIndex(0, c.N-1)}); err != nil {
			return nil, 0, fmt.Errorf("couldn't fetch %s right edge tiles: %w", logName, err)
		}

		// Fetch the right-most data tile.
		dataTile := edgeTiles[0]
		dataTile.L = -1
		dataTile.B, err = fetchAndDecompress(ctx, config.Backend, pathPrefix+dataTile.Path())
		if err != nil {
			return nil, 0, fmt.Errorf("couldn't fetch %s right edge data tile: %w", logName, err)
		}
		edgeTiles[-1] = dataTile

		// Verify the data tile against the level 0 tile.
		b := edgeTiles[-1].B
		start := torchwood.TileWidth * dataTile.N
		for i := start; i < start+int64(dataTile.W); i++ {
			e, rest, err := torchwood.ReadTileEntry(b)
			if err != nil {
				return nil, 0, fmt.Errorf("invalid %s data tile %v: %w", logName, dataTile.Tile, err)
			}
			b = rest

			got := tlog.RecordHash(e)
			exp, err := tlog.HashFromTile(edgeTiles[0].Tile, edgeTiles[0].B, tlog.StoredHashIndex(0, i))
			if err != nil {
				return nil, 0, fmt.Errorf("couldn't extract hash for %s leaf %d: %w", logName, i, err)
			}
			if got != exp {
				return nil, 0, fmt.Errorf("%s tile leaf entry %d hashes to %v, level 0 hash is %v", logName, i, got, exp)
			}
		}
		if len(b) != 0 {
			return nil, 0, fmt.Errorf("%s data tile %v has %d trailing bytes", logName, dataTile.Tile, len(b))
		}
	}

	config.Logger.InfoContext(ctx, "loaded logs",
		"issuance", config.IssuanceOrigin,
		"evidence", config.EvidenceOrigin,
		"size", ic.N)

	ls := &Logs{
		c: config,
		issuanceLog: tlogState{
			tree:      ic.Tree,
			edgeTiles: edgeTiles[0],
		},
		evidenceLog: tlogState{
			tree:      ec.Tree,
			edgeTiles: edgeTiles[1],
		},
		poolGate:    make(chan struct{}, 1),
		currentPool: newPool(),
	}
	if config.Mirrors == nil {
		config.Mirrors = &MirrorSet{}
	}
	ls.mirrors.Store(config.Mirrors)
	return ls, ic.N, nil
}

// SetMirrors replaces the mirrors of the issuance log. The pools that are
// sequenced after SetMirrors returns use s, which must not be modified.
//
// A [Mirror] that is also in the previous set keeps its state.
func (ls *Logs) SetMirrors(s *MirrorSet) error {
	if s == nil {
		return errors.New("missing mirror set")
	}
	if err := ls.c.validateMirrors(s); err != nil {
		return err
	}
	ls.mirrors.Store(s)
	return nil
}

func openCheckpoint(origin string, verifiers []*torchwood.CosignatureVerifier, b []byte) (torchwood.Checkpoint, error) {
	noteVerifiers := make([]note.Verifier, len(verifiers))
	for i, v := range verifiers {
		noteVerifiers[i] = v
	}
	n, err := note.Open(b, note.VerifierList(noteVerifiers...))
	if err != nil {
		return torchwood.Checkpoint{}, fmt.Errorf("couldn't verify checkpoint signature: %w", err)
	}
	if len(n.Sigs) != len(verifiers) {
		return torchwood.Checkpoint{}, fmt.Errorf("expected %d cosignatures, got %d", len(verifiers), len(n.Sigs))
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return torchwood.Checkpoint{}, fmt.Errorf("couldn't parse checkpoint: %w", err)
	}

	if c.Origin != origin {
		return torchwood.Checkpoint{}, fmt.Errorf("checkpoint name is %q, not %q", c.Origin, origin)
	}
	if c.Extension != "" {
		return torchwood.Checkpoint{}, fmt.Errorf("unexpected checkpoint extension %q", c.Extension)
	}

	return c, nil
}

// verifySubtree checks that sigs contains exactly one valid subtree
// cosignature on st from each verifier, and nothing else.
func verifySubtree(origin string, verifiers []*torchwood.CosignatureVerifier, st Subtree, sigs []SubtreeSignature) error {
	if len(sigs) != len(verifiers) {
		return fmt.Errorf("got %d signatures on subtree [%d, %d), expected %d", len(sigs), st.Start, st.End, len(verifiers))
	}
	for _, v := range verifiers {
		i := slices.IndexFunc(sigs, func(sig SubtreeSignature) bool {
			return sig.Cosigner == v.Name() && sig.KeyHash == v.KeyHash()
		})
		if i < 0 {
			return fmt.Errorf("missing signature from %q on subtree [%d, %d)", v.Name(), st.Start, st.End)
		}
		if !v.VerifySubtreeRaw(origin, st.Start, st.End, st.Hash, sigs[i].Signature) {
			return fmt.Errorf("invalid signature from %q on subtree [%d, %d)", v.Name(), st.Start, st.End)
		}
	}
	return nil
}

// coveringSubtrees returns the one or two non-empty subtrees that cover the
// entries [start, end), as described in draft-ietf-plants-merkle-tree-certs,
// Section 4.5, with their hashes and consistency proofs to the tree of size end.
func coveringSubtrees(start, end int64, r tlog.HashReader) ([]Subtree, error) {
	var ranges [][2]int64
	switch end {
	case start:
	case start + 1:
		ranges = [][2]int64{{start, end}}
	default:
		// Two or more entries are always covered by two non-empty subtrees.
		leftStart, mid, err := torchwood.CoverInterval(start, end)
		if err != nil {
			return nil, err
		}
		ranges = [][2]int64{{leftStart, mid}, {mid, end}}
	}
	var subtrees []Subtree
	for _, st := range ranges {
		h, err := torchwood.SubtreeHash(st[0], st[1], r)
		if err != nil {
			return nil, err
		}
		p, err := torchwood.ProveSubtree(end, st[0], st[1], r)
		if err != nil {
			return nil, err
		}
		subtrees = append(subtrees, Subtree{Start: st[0], End: st[1], Hash: h, Proof: p})
	}
	return subtrees, nil
}

type tileReader struct {
	fetch     func(key string) ([]byte, error)
	saveTiles func(tiles []tlog.Tile, data [][]byte)
}

func (r *tileReader) Height() int {
	return torchwood.TileHeight
}

func (r *tileReader) ReadTiles(tiles []tlog.Tile) (data [][]byte, err error) {
	for _, t := range tiles {
		b, err := r.fetch(torchwood.TilePath(t))
		if err != nil {
			return nil, err
		}
		data = append(data, b)
	}
	return data, nil
}

func (r *tileReader) SaveTiles(tiles []tlog.Tile, data [][]byte) { r.saveTiles(tiles, data) }

type pool struct {
	pendingLeaves []*PendingLogEntry
	// deadline is the earliest Deadline of pendingLeaves, or zero if none of
	// them has one.
	deadline time.Time

	// done is closed when the pool has been sequenced and
	// the results below are ready.
	done chan struct{}

	err acmeerrors.Error
	// firstLeafIndex is the 0-based index of pendingLeaves[0] in the tree, and
	// every following entry is sequenced contiguously.
	firstLeafIndex int64
	// subtrees are the issuance log subtrees covering the leaves.
	subtrees []*SignedSubtree
	// issuanceHashes serves from memory the hashes needed to prove the
	// inclusion of the leaves in the subtrees.
	issuanceHashes tlog.HashReader
}

type PendingLogEntry struct {
	IssuanceLeaf []byte
	EvidenceLeaf []byte

	// Deadline, if not zero, is the time by which the sequencing of the entry
	// must start. If the entry is still pending after Deadline, the sequencer
	// fails the pool of the entry. None of the entries of that pool are added
	// to the logs, and their AddLeaf calls return an error.
	//
	// Sequencing takes at most [sequenceTimeout].
	Deadline time.Time
}

func newPool() *pool { return &pool{done: make(chan struct{})} }

// ErrPoolFull is returned by [Logs.AddLeaf] if the leaf was not added
// because the pool was full.
var ErrPoolFull = acmeerrors.Custom("poolFull", 503, "the pool is full, try again later")

type SequencedEntry struct {
	Index   int64
	Leaf    *PendingLogEntry
	Subtree *SignedSubtree
	Proof   torchwood.RecordInSubtreeProof
}

type SignedSubtree struct {
	Start, End int64
	Hash       tlog.Hash
	// Signatures are one for each of [Config.IssuanceVerifiers], in order,
	// followed by one from Mirrors.Cosigners, if [Config.MirrorCosignature] is set.
	Signatures []SubtreeSignature
	// Mirrors are the mirrors the pool of the subtree was sequenced with.
	Mirrors *MirrorSet
}

const maxLeafSize = 65535

// AddLeaf adds leaf to the current pool, waits until the pool is sequenced,
// and returns the sequenced leaf.
func (ls *Logs) AddLeaf(ctx context.Context, leaf *PendingLogEntry) (SequencedEntry, error) {
	if err := checkLeaf(leaf); err != nil {
		return SequencedEntry{}, err
	}

	select {
	case ls.poolGate <- struct{}{}:
	case <-ctx.Done():
		return SequencedEntry{}, acmeerrors.Internal("context canceled while queued for the pool: %w", ctx.Err())
	}
	ls.poolMu.Lock()
	if testingOnlyPauseAddLeaf != nil {
		testingOnlyPauseAddLeaf()
	}
	p := ls.currentPool
	n := len(p.pendingLeaves)
	var err error
	switch {
	case ctx.Err() != nil:
		err = acmeerrors.Internal("context canceled while queued for the pool: %w", ctx.Err())
	case p.err != nil:
		err = p.err
	case ls.c.PoolSize > 0 && n >= ls.c.PoolSize:
		err = ErrPoolFull
	default:
		p.pendingLeaves = append(p.pendingLeaves, leaf)
		if !leaf.Deadline.IsZero() && (p.deadline.IsZero() || leaf.Deadline.Before(p.deadline)) {
			p.deadline = leaf.Deadline
		}
	}
	ls.poolMu.Unlock()
	<-ls.poolGate
	if err != nil {
		return SequencedEntry{}, err
	}

	select {
	case <-ctx.Done():
		return SequencedEntry{}, acmeerrors.Internal("context canceled while waiting for sequencing: %w", ctx.Err())
	case <-p.done:
	}
	if p.err != nil {
		return SequencedEntry{}, p.err
	}
	idx := p.firstLeafIndex + int64(n)
	var st *SignedSubtree
	for _, st = range p.subtrees {
		if st.Start <= idx && idx < st.End {
			break
		}
	}
	proof, err := torchwood.ProveRecordInSubtree(st.Start, st.End, idx, p.issuanceHashes)
	if err != nil {
		return SequencedEntry{}, acmeerrors.Internal("couldn't compute inclusion proof for leaf %d: %w", idx, err)
	}
	return SequencedEntry{Index: idx, Leaf: leaf, Subtree: st, Proof: proof}, nil
}

func checkLeaf(leaf *PendingLogEntry) error {
	if len(leaf.IssuanceLeaf) > maxLeafSize || len(leaf.EvidenceLeaf) > maxLeafSize {
		return acmeerrors.Internal("leaf too large: issuance %d, evidence %d", len(leaf.IssuanceLeaf), len(leaf.EvidenceLeaf))
	}
	if len(leaf.IssuanceLeaf) == 0 || len(leaf.EvidenceLeaf) == 0 {
		return acmeerrors.Internal("leaf cannot be empty: issuance %d, evidence %d", len(leaf.IssuanceLeaf), len(leaf.EvidenceLeaf))
	}
	return nil
}

func (ls *Logs) RunSequencer(ctx context.Context, period time.Duration) (err error) {
	// If the sequencer stops, return errors for all pending and future leaves.
	defer func() {
		ls.poolMu.Lock()
		defer ls.poolMu.Unlock()
		ls.currentPool.err = acmeerrors.Internal("sequencer stopped: %w", err)
		close(ls.currentPool.done)
	}()

	// Randomly stagger the sequencers to avoid conflicting for resources.
	if !testing.Testing() {
		time.Sleep(time.Duration(mathrand.Int64N(int64(period))))
	}

	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := ls.sequence(ctx); err != nil {
				return err
			}
		}
	}
}

// sequenceTimeout is the maximum time a whole sequencing can take, but
// non-fatal network operations (staging bundle and checkpoint uploads) are
// subject to strictTimeout, as we'd rather fail a pool than accumulate backlog.
const sequenceTimeout = 15 * time.Second
const strictTimeout = 1 * time.Second

var errFatal = errors.New("fatal sequencing error")

func (ls *Logs) sequence(ctx context.Context) error {
	// If all mirrors are behind, leave the pool where it is.
	// Hopefully they will be synchronized before one of the future rounds,
	// and before the pool expires.
	mirrors := ls.mirrors.Load()
	allMirrorsAreBehind := ls.updateCurrentMirrors(mirrors) == 0 && ls.c.MirrorCosignature

	ls.poolMu.Lock()
	p := ls.currentPool
	n := len(p.pendingLeaves)
	expired := !p.deadline.IsZero() && time.Now().After(p.deadline)
	if n > 0 && allMirrorsAreBehind && !expired {
		ls.poolMu.Unlock()
		ls.c.Logger.WarnContext(ctx, "no mirror is current, pool not sequenced",
			"tree_size", ls.issuanceLog.tree.N, "entries", n)
		return nil
	}
	ls.currentPool = newPool()
	ls.poolMu.Unlock()

	// A pool expires even if a mirror is current. The checkpoint with an entry
	// must be signed at most sequenceTimeout after the Deadline of the entry.
	if expired {
		p.err = acmeerrors.Internal("pool was not sequenced by the deadline of one of its entries, %v",
			p.deadline.UTC().Format(time.RFC3339))
		close(p.done)
		ls.c.Logger.ErrorContext(ctx, "pool expired, not sequenced",
			"tree_size", ls.issuanceLog.tree.N, "entries", n, "deadline", p.deadline)
		return nil
	}

	if testingOnlyPoolSwapped != nil {
		testingOnlyPoolSwapped()
	}

	return ls.sequencePool(ctx, p, mirrors)
}

func (ls *Logs) sequencePool(ctx context.Context, p *pool, mirrors *MirrorSet) (err acmeerrors.Error) {
	if ls.issuanceLog.tree.N != ls.evidenceLog.tree.N {
		return acmeerrors.Internal("%w: issuance and evidence log tree sizes do not match: %d != %d", errFatal, ls.issuanceLog.tree.N, ls.evidenceLog.tree.N)
	}
	oldTree := ls.issuanceLog.tree
	oldSize := oldTree.N
	start := time.Now()
	seqLog := ls.c.Logger.With("old_tree_size", oldSize,
		"entries", len(p.pendingLeaves), "start", start)
	defer func() {
		if err != nil {
			p.err = err
			seqLog.ErrorContext(ctx, "pool sequencing failed",
				"elapsed", time.Since(start), "err", err)

			// Non-fatal errors are delivered to the requests waiting on this
			// pool, but do not break the sequencer loop.
			if !errors.Is(err, errFatal) {
				err = nil
			}
		}

		close(p.done)
	}()

	ctx, cancel := context.WithTimeout(ctx, sequenceTimeout)
	defer cancel()

	var tileUploads []*uploadAction
	// 0: issuanceLog, 1: evidenceLog
	var newStates [2]tlogState
	var proofs [2]tlog.TreeProof
	var issuanceSubtrees []Subtree
	var issuanceHashes tlog.HashReader
	pendingLeaf := [2]func(p *PendingLogEntry) []byte{
		func(p *PendingLogEntry) []byte { return p.IssuanceLeaf },
		func(p *PendingLogEntry) []byte { return p.EvidenceLeaf },
	}
	pathPrefix := [2]string{"issuance/", "evidence/"}
	for i, l := range []*tlogState{&ls.issuanceLog, &ls.evidenceLog} {
		newState := &newStates[i]
		pendingLeaf := pendingLeaf[i]
		pathPrefix := pathPrefix[i]

		edgeTiles := maps.Clone(l.edgeTiles)
		var dataTile []byte
		// Load the current partial data tile, if any.
		if t, ok := edgeTiles[-1]; ok && t.W < torchwood.TileWidth {
			dataTile = bytes.Clone(t.B)
		}
		hashReader := torchwood.NewHashReaderOverlay(l.tree.N, l.edgeTilesHashReader())
		n := l.tree.N
		for _, pl := range p.pendingLeaves {
			leaf := pendingLeaf(pl)
			var e error
			dataTile, e = torchwood.AppendTileEntry(dataTile, leaf)
			if e != nil {
				return acmeerrors.Internal("couldn't append leaf to data tile: %w", e)
			}

			// Compute the new tree hashes and add them to the hashReader overlay
			// (we will use them later to insert more leaves and finally to produce
			// the new tiles).
			if err := hashReader.AppendRecordHash(tlog.RecordHash(leaf)); err != nil {
				return acmeerrors.Internal("couldn't compute new hashes for leaf %d: %w", n, err)
			}

			n++

			// If the data tile is full, stage it.
			if n%torchwood.TileWidth == 0 {
				tile := tlog.TileForIndex(torchwood.TileHeight, tlog.StoredHashIndex(0, n-1))
				tile.L = -1
				edgeTiles[-1] = tileWithBytes{tile, dataTile}

				gzipData, err := compress(dataTile)
				if err != nil {
					return acmeerrors.Internal("couldn't compress data tile: %w", err)
				}
				ls.c.Logger.DebugContext(ctx, "staging full data tile", "tree_size", n,
					"tile", tile, "size", len(dataTile), "gzip_size", len(gzipData))

				tileUploads = append(tileUploads, &uploadAction{
					pathPrefix + torchwood.TilePath(tile), gzipData, optsDataTile})
				dataTile = nil
			}
		}

		// Stage leftover partial data tile, if any.
		if n != l.tree.N && n%torchwood.TileWidth != 0 {
			tile := tlog.TileForIndex(torchwood.TileHeight, tlog.StoredHashIndex(0, n-1))
			tile.L = -1
			edgeTiles[-1] = tileWithBytes{tile, dataTile}
			gzipData, err := compress(dataTile)
			if err != nil {
				return acmeerrors.Internal("couldn't compress data tile: %w", err)
			}
			ls.c.Logger.DebugContext(ctx, "staging partial data tile", "tree_size", n,
				"tile", tile, "size", len(dataTile), "gzip_size", len(gzipData))
			tileUploads = append(tileUploads, &uploadAction{
				pathPrefix + torchwood.TilePath(tile), gzipData, optsDataTile})
		}

		// Produce and stage new tree tiles.
		tiles := tlog.NewTiles(torchwood.TileHeight, l.tree.N, n)
		for _, tile := range tiles {
			data, err := tlog.ReadTileData(tile, hashReader)
			if err != nil {
				return acmeerrors.Internal("couldn't generate tile %v: %w", tile, err)
			}
			// Assuming NewTilesForSize produces tiles in order, this tile should
			// always be further right than the one in edgeTiles, but double check.
			if t0, ok := edgeTiles[tile.L]; !ok || t0.N < tile.N || (t0.N == tile.N && t0.W < tile.W) {
				edgeTiles[tile.L] = tileWithBytes{tile, data}
			}
			ls.c.Logger.DebugContext(ctx, "staging tree tile", "old_tree_size", oldSize,
				"tree_size", n, "tile", tile, "size", len(data))
			tileUploads = append(tileUploads, &uploadAction{
				pathPrefix + torchwood.TilePath(tile), data, optsHashTile})
		}

		tree, err := hashTreeHead(n, hashReader)
		if err != nil {
			return acmeerrors.Internal("couldn't compute tree head: %w", err)
		}
		if l.tree.N > 0 {
			proofs[i], err = tlog.ProveTree(n, l.tree.N, hashReader)
			if err != nil {
				return acmeerrors.Internal("couldn't compute consistency proof: %w", err)
			}
		}
		if i == 0 {
			issuanceSubtrees, err = coveringSubtrees(l.tree.N, n, hashReader)
			if err != nil {
				return acmeerrors.Internal("couldn't compute covering subtrees: %w", err)
			}
			issuanceHashes = hashReader
		}

		newState.tree = tree
		newState.edgeTiles = edgeTiles
	}
	if newStates[0].tree.N != newStates[1].tree.N {
		return acmeerrors.Internal("tree sizes do not match: %d != %d", newStates[0].tree.N, newStates[1].tree.N)
	}
	newSize := newStates[0].tree.N

	if testingOnlyPauseSequencing != nil {
		testingOnlyPauseSequencing()
	}

	// Upload tiles to staging, where they can be recovered by [LoadLogs] if we
	// crash right after updating the lock database. See also
	// https://github.com/FiloSottile/sunlight/issues/11.
	//
	// The staging bundle also goes to the replicas, so that the entries are on
	// another machine by the time the checkpoint that commits to them is signed.
	stagedUploads, err := marshalStagedUploads(tileUploads)
	if err != nil {
		return acmeerrors.Internal("couldn't marshal staged uploads: %w", err)
	}
	stagingPath := stagingPath(newStates[0].tree, newStates[1].tree)
	// Don't upload an empty staging bundle, as it would overwrite the previous
	// one, which has the same path. Note that [LoadLogs] might end up
	// re-uploading the tiles from the previous one, which is harmless.
	if len(tileUploads) > 0 {
		gzipData, err := compress(stagedUploads)
		if err != nil {
			return acmeerrors.Internal("couldn't compress staged uploads: %w", err)
		}
		ls.c.Logger.DebugContext(ctx, "uploading staged tiles", "old_tree_size", oldSize,
			"tree_size", newSize, "path", stagingPath, "size", len(stagedUploads), "gzip_size", len(gzipData))
		ctxStrict, cancel := context.WithTimeout(ctx, strictTimeout)
		defer cancel()
		if err := ls.c.Backend.Upload(ctxStrict, stagingPath, gzipData, optsStaging); err != nil {
			return acmeerrors.Internal("couldn't upload staged tiles: %w", err)
		}
		if err := ls.replicateStaging(ctx, stagingPath, gzipData); err != nil {
			return acmeerrors.Internal("couldn't upload staged tiles to a replica: %w", err)
		}
	}

	issuanceCheckpoint, evidenceCheckpoint, subtreeSignatures, e := ls.c.Signer.Update(ctx, CheckpointUpdate{
		OldSize:       oldSize,
		First:         newStates[0].tree,
		FirstProof:    proofs[0],
		FirstSubtrees: issuanceSubtrees,
		Second:        newStates[1].tree,
		SecondProof:   proofs[1],
	})
	if e != nil {
		// This is a critical error, since we don't know the state of the
		// checkpoints in the signer at this point. Bail and let [LoadLogs] get
		// us to a good state after restart.
		return acmeerrors.Internal("%w: couldn't update checkpoints: %w", errFatal, e)
	}
	// Check the signer output before publishing it.
	if c, err := openCheckpoint(ls.c.IssuanceOrigin, ls.c.IssuanceVerifiers, issuanceCheckpoint); err != nil {
		return acmeerrors.Internal("%w: couldn't open issuance checkpoint from signer: %w", errFatal, err)
	} else if c.Tree != newStates[0].tree {
		return acmeerrors.Internal("%w: signer returned issuance checkpoint for %d %v, expected %d %v", errFatal,
			c.N, c.Hash, newStates[0].tree.N, newStates[0].tree.Hash)
	}
	if c, err := openCheckpoint(ls.c.EvidenceOrigin, ls.c.EvidenceVerifiers, evidenceCheckpoint); err != nil {
		return acmeerrors.Internal("%w: couldn't open evidence checkpoint from signer: %w", errFatal, err)
	} else if c.Tree != newStates[1].tree {
		return acmeerrors.Internal("%w: signer returned evidence checkpoint for %d %v, expected %d %v", errFatal,
			c.N, c.Hash, newStates[1].tree.N, newStates[1].tree.Hash)
	}
	if len(subtreeSignatures) != len(issuanceSubtrees) {
		return acmeerrors.Internal("%w: signer returned %d subtree signatures, expected %d", errFatal,
			len(subtreeSignatures), len(issuanceSubtrees))
	}
	var signedSubtrees []*SignedSubtree
	for i, st := range issuanceSubtrees {
		if err := verifySubtree(ls.c.IssuanceOrigin, ls.c.IssuanceVerifiers, st, subtreeSignatures[i]); err != nil {
			return acmeerrors.Internal("%w: couldn't verify issuance subtree signatures from signer: %w", errFatal, err)
		}
		signedSubtrees = append(signedSubtrees, &SignedSubtree{
			Start: st.Start, End: st.End, Hash: st.Hash, Signatures: subtreeSignatures[i],
			Mirrors: mirrors})
	}

	// At this point the pool is fully serialized: new entries were persisted to
	// object storage (in staging) and the checkpoint was committed to the
	// signer. If we were to crash after this, recovery would be clean from
	// signer and object storage.
	p.firstLeafIndex = oldTree.N
	p.subtrees = signedSubtrees
	p.issuanceHashes = issuanceHashes
	ls.issuanceLog = newStates[0]
	ls.evidenceLog = newStates[1]

	// Use applyStagedUploads instead of going over tileUploads directly, to
	// exercise the same code path as [LoadLogs].
	if err := applyStagedUploads(ctx, ls.c.Backend, stagedUploads); err != nil {
		// This is also fatal, since we can't continue leaving behind missing
		// tiles. The next run of sequence would not upload them again, while
		// [LoadLogs] will retry uploading them from the staging bundle.
		return acmeerrors.Internal("%w: couldn't upload a tile: %w", errFatal, err)
	}

	ctxStrict, cancel := context.WithTimeout(ctx, strictTimeout)
	defer cancel()
	if err := ls.c.Backend.Upload(ctxStrict, "issuance/checkpoint", issuanceCheckpoint, optsCheckpoint); err != nil {
		// Return an error so we don't produce certificates that, although
		// safely serialized, wouldn't be part of a publicly visible tree.
		return acmeerrors.Internal("couldn't upload issuance checkpoint to object storage: %w", err)
	}
	if err := ls.c.Backend.Upload(ctxStrict, "evidence/checkpoint", evidenceCheckpoint, optsCheckpoint); err != nil {
		return acmeerrors.Internal("couldn't upload evidence checkpoint to object storage: %w", err)
	}

	// Once the checkpoint is uploaded to object storage, we can safely delete the
	// staging bundle, if any. No need to fail the sequencing if this fails.
	if len(tileUploads) > 0 {
		if err := ls.c.Backend.Discard(ctx, stagingPath); err != nil {
			ls.c.Logger.ErrorContext(ctx, "staging bundle discard failed",
				"tree_size", newSize, "err", err)
		}
	}

	if ls.c.MirrorCosignature && len(p.pendingLeaves) > 0 {
		leaves := make([][]byte, len(p.pendingLeaves))
		for i, e := range p.pendingLeaves {
			leaves[i] = e.IssuanceLeaf
		}
		packages, err := entryPackages(newSize, leaves, issuanceHashes)
		if err != nil {
			return acmeerrors.Internal("couldn't prepare entries for the mirrors: %w", err)
		}
		sigs, err := ls.cosign(ctx, mirrors, &submission{
			oldSize: oldSize, newSize: newSize,
			checkpoint: issuanceCheckpoint, proof: proofs[0],
			packages: packages, subtrees: issuanceSubtrees,
		})
		if err != nil {
			// Like for a checkpoint upload failure, the entries are in the
			// logs, but can't be made into certificates.
			return acmeerrors.Internal("couldn't get subtrees cosigned by a mirror: %w", err)
		}
		for i, st := range signedSubtrees {
			st.Signatures = append(st.Signatures, sigs[i])
		}
	}

	if ls.c.SubtreesSigned != nil && len(signedSubtrees) > 0 {
		if err := ls.c.SubtreesSigned(ctx, signedSubtrees); err != nil {
			return acmeerrors.Internal("couldn't process signed subtrees: %w", err)
		}
	}

	seqLog.Info("sequenced pool", "tree_size", newSize,
		"tiles", len(tileUploads), "elapsed", time.Since(start))

	return nil
}

// replicateStaging uploads a staging bundle to all the replicas at once, each
// subject to strictTimeout, and returns as soon as one of them has stored it,
// canceling the uploads to the others.
func (ls *Logs) replicateStaging(ctx context.Context, path string, data []byte) error {
	if len(ls.c.StagingReplicas) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, strictTimeout)
	defer cancel()
	results := make(chan error, len(ls.c.StagingReplicas))
	for i, b := range ls.c.StagingReplicas {
		go func() {
			err := b.Upload(ctx, path, data, optsStaging)
			if err != nil {
				err = fmt.Errorf("replica %d: %w", i, err)
			}
			results <- err
		}()
	}
	var errs []error
	for range len(ls.c.StagingReplicas) {
		err := <-results
		if err == nil {
			// The uploads that failed before this one don't fail the pool,
			// so this is the only trace they leave.
			for _, err := range errs {
				ls.c.Logger.WarnContext(ctx, "staging bundle upload to replica failed, but another replica stored it",
					"path", path, "err", err)
			}
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

var testingOnlyPauseSequencing func()
var testingOnlyPauseAddLeaf func()
var testingOnlyPoolSwapped func()

type uploadAction struct {
	key  string
	data []byte
	opts *UploadOptions
}

func marshalStagedUploads(uploads []*uploadAction) ([]byte, acmeerrors.Error) {
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, u := range uploads {
		opts, err := json.Marshal(u.opts)
		if err != nil {
			return nil, acmeerrors.Internal("couldn't marshal upload options: %w", err)
		}
		if err := writer.WriteHeader(&tar.Header{
			Name:       u.key,
			Size:       int64(len(u.data)),
			PAXRecords: map[string]string{"MAGNOLIA.opts": string(opts)},
		}); err != nil {
			return nil, acmeerrors.Internal("error writing tar header: %w", err)
		}
		if _, err := writer.Write(u.data); err != nil {
			return nil, acmeerrors.Internal("error writing tar data: %w", err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, acmeerrors.Internal("error closing tar writer: %w", err)
	}
	return buffer.Bytes(), nil
}

func applyStagedUploads(ctx context.Context, backend Backend, stagedUploads []byte) error {
	g, gctx := errgroup.WithContext(ctx)
	reader := tar.NewReader(bytes.NewReader(stagedUploads))
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return acmeerrors.Internal("error reading tar header: %w", err)
		}
		key := header.Name
		optsBytes, ok := header.PAXRecords["MAGNOLIA.opts"]
		if !ok {
			return acmeerrors.Internal("missing MAGNOLIA.opts in tar header")
		}
		opts := &UploadOptions{}
		if err := json.Unmarshal([]byte(optsBytes), opts); err != nil {
			return acmeerrors.Internal("couldn't unmarshal upload options: %w", err)
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			return acmeerrors.Internal("error reading tar data: %w", err)
		}
		g.Go(func() error {
			return backend.Upload(gctx, key, data, opts)
		})
	}
	return g.Wait()
}

// stagingPath returns the path of the staging bundle for the tiles produced by
// a sequencing that reaches tree1 and tree2.
//
// The path only depends on the new trees, because that's all [LoadLogs] knows
// when restoring, but the bundle contents also depend on the size the trees
// were extended from. This means the bundle is not immutable. However, any
// bundle at a path is good enough to recover from: the tree size only grows,
// and since they land at the same final tree hashes, every later bundle is a
// subset of the previous bundles.
func stagingPath(tree1, tree2 tlog.Tree) string {
	// We don't segment the path like in [torchwood.TilePath], because old
	// staging bundles are deleted from the local backend (where it would be
	// important not to make a directory listing too long).
	return fmt.Sprintf("staging/%d-%s-%s", tree1.N, hex.EncodeToString(tree1.Hash[:]), hex.EncodeToString(tree2.Hash[:]))
}

// edgeTilesHashReader returns hashes from l.edgeTiles.
//
// It captures the current edgeTiles map and uses it even after l is updated.
func (l *tlogState) edgeTilesHashReader() tlog.HashReaderFunc {
	edgeTiles := l.edgeTiles
	return func(indexes []int64) ([]tlog.Hash, error) {
		list := make([]tlog.Hash, 0, len(indexes))
		for _, id := range indexes {
			t := edgeTiles[tlog.TileForIndex(torchwood.TileHeight, id).L]
			h, err := tlog.HashFromTile(t.Tile, t.B, id)
			if err != nil {
				return nil, fmt.Errorf("index %d not in edge tiles: %w", id, err)
			}
			list = append(list, h)
		}
		return list, nil
	}
}

func compress(data []byte) ([]byte, error) {
	b := &bytes.Buffer{}
	w := gzip.NewWriter(b)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

const maxCompressRatio = 100
const maxDataTileSize = torchwood.TileWidth * (2 + maxLeafSize)

func fetchAndDecompress(ctx context.Context, backend Backend, key string) ([]byte, error) {
	data, err := backend.Fetch(ctx, key)
	if err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	maxSize := max(int64(len(data))*maxCompressRatio, maxDataTileSize)
	b, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxSize {
		return nil, acmeerrors.Internal("decompressed data hit maximum size of %d bytes", maxSize)
	}
	return b, nil
}
