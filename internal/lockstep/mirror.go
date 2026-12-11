package lockstep

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"sync"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/tlogmirror"
	"golang.org/x/mod/sumdb/tlog"
)

// A MirrorSet is set of mirrors of an issuance log at a point in time.
type MirrorSet struct {
	// Cosigners are the mirrors whose subtree cosignatures go in standalone
	// certificates. Each pool is submitted to all up-to-date cosigners, and
	// its subtrees are cosigned by the first one to finish.
	Cosigners []*Mirror

	// Followers are mirrors that are only meant to be kept up to date, not
	// to be used for cosignatures, such as the CA's own. The sequencer never
	// submits to them or waits for them, but only marks them as behind when
	// the issuance log grows.
	Followers []*Mirror
}

// A Mirror is a c2sp.org/tlog-mirror mirror.
//
// If a cosigner mirror is current, it's submitted to and kept current by the
// sequencer. If it falls behind, the sequencer ignores it until [Mirror.Synced]
// catches it up.
//
// The sequencer never submits to a follower mirror. A follower mirror falls
// behind every time the issuance log grows.
type Mirror struct {
	c *tlogmirror.Client

	mu     sync.Mutex
	state  mirrorState
	size   int64         // -1 if unknown, previous if in flight
	behind chan struct{} // closed if state is mirrorBehind
}

type mirrorState int

const (
	mirrorBehind mirrorState = iota
	mirrorCurrent
	mirrorInFlight
)

// NewMirror returns a Mirror. It starts with an unknown size.
func NewMirror(c *tlogmirror.Client) *Mirror {
	m := &Mirror{c: c, size: -1, behind: make(chan struct{})}
	close(m.behind)
	return m
}

// Client returns the client of the mirror.
func (m *Mirror) Client() *tlogmirror.Client { return m.c }

// Behind reports whether the mirror is behind, and need to be [Mirror.Synced]
//
// size is the last known size, or -1 if not known.
func (m *Mirror) Behind() (size int64, behind bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.size, m.state == mirrorBehind
}

// WaitBehind blocks until the mirror is behind, or ctx is done. It returns
// the last known size, or -1 if not known.
func (m *Mirror) WaitBehind(ctx context.Context) (size int64, err error) {
	for {
		m.mu.Lock()
		size, behind, wait := m.size, m.state == mirrorBehind, m.behind
		m.mu.Unlock()
		if behind {
			return size, nil
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// Synced asserts the mirror's copy of the issuance log was brought to size,
// which is presumed to be current. (If it's not, the mirror will be marked as
// behind again.)
func (m *Mirror) Synced(size int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != mirrorBehind {
		return
	}
	m.state, m.size = mirrorCurrent, size
	m.behind = make(chan struct{})
}

// updateCurrent marks the mirror as behind if it was current but doesn't hold
// the tree of the given size. It reports whether the mirror is current now.
func (m *Mirror) updateCurrent(size int64) (current bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == mirrorCurrent && m.size != size {
		m.state = mirrorBehind
		close(m.behind)
	}
	return m.state == mirrorCurrent
}

// claim marks the mirror as busy, if it is current.
func (m *Mirror) claim(size int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != mirrorCurrent || m.size != size {
		return false
	}
	m.state = mirrorInFlight
	return true
}

// release ends a submission. size is the new size of the mirror, or -1 if the
// submission failed.
func (m *Mirror) release(size int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if size < 0 {
		m.state, m.size = mirrorBehind, -1
		close(m.behind)
	} else {
		m.state, m.size = mirrorCurrent, size
	}
}

// mirrorTimeout is how long a submission to a single mirror can take.
// It has to leave time for the rest of the sequencing within [sequenceTimeout].
const mirrorTimeout = 10 * time.Second

// A submission brings a mirror from one tree of the issuance log to the next,
// and gets the mirror to cosign the subtrees covering the new entries.
type submission struct {
	oldSize, newSize int64
	// checkpoint is the signed checkpoint of the new tree.
	checkpoint []byte
	// proof is the consistency proof from the old tree to the new tree.
	proof tlog.TreeProof
	// packages are the entry packages for the entries [oldSize, newSize).
	packages []tlogmirror.Package
	subtrees []Subtree
}

// entryPackages returns the canonical sequence of c2sp.org/tlog-mirror entry
// packages for the last len(leaves) entries of the tree of size end.
//
// The first package might start in the middle of a tile. Its proof is for the
// subtree that starts with the tile. r can hash that subtree, because the
// hashes of a partial tile are all on the right edge of the tree.
func entryPackages(end int64, leaves [][]byte, r tlog.HashReader) ([]tlogmirror.Package, error) {
	start := end - int64(len(leaves))
	var packages []tlogmirror.Package
	for tileStart := start - start%torchwood.TileWidth; tileStart < end; tileStart += torchwood.TileWidth {
		packageStart, packageEnd := max(start, tileStart), min(end, tileStart+torchwood.TileWidth)
		proof, err := torchwood.ProveSubtree(end, tileStart, packageEnd, r)
		if err != nil {
			return nil, fmt.Errorf("couldn't prove subtree [%d, %d): %w", tileStart, packageEnd, err)
		}
		packages = append(packages, tlogmirror.Package{
			Entries: leaves[packageStart-start : packageEnd-start],
			Proof:   proof,
		})
	}
	return packages, nil
}

func packageSeq(packages []tlogmirror.Package) iter.Seq2[tlogmirror.Package, error] {
	return func(yield func(tlogmirror.Package, error) bool) {
		for _, p := range packages {
			if !yield(p, nil) {
				return
			}
		}
	}
}

// updateCurrentMirrors marks the mirrors that fell behind, and returns how many
// cosigner mirrors are current now.
func (ls *Logs) updateCurrentMirrors(set *MirrorSet) (current int) {
	for _, m := range set.Followers {
		m.updateCurrent(ls.issuanceLog.tree.N)
	}
	var n int
	for _, m := range set.Cosigners {
		if m.updateCurrent(ls.issuanceLog.tree.N) {
			n++
		}
	}
	return n
}

// cosign submits s to every current mirror in set.Cosigners, and returns the
// cosignatures on s.subtrees, in order, by the first mirror to finish.
//
// The other submissions carry on regardless of ctx, each subject to
// mirrorTimeout, so the other mirrors have a chance to be current for the next
// sequencing.
func (ls *Logs) cosign(ctx context.Context, set *MirrorSet, s *submission) ([]SubtreeSignature, error) {
	type result struct {
		sigs []SubtreeSignature
		err  error
	}
	results := make(chan result, len(set.Cosigners))
	var started int
	for _, m := range set.Cosigners {
		if !m.claim(s.oldSize) {
			continue
		}
		started++
		go func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mirrorTimeout)
			defer cancel()
			name := m.c.Verifier().Name()
			sigs, err := ls.submit(ctx, m, s)
			if err != nil {
				msg := "submission to mirror failed"
				if disagrees(err, s.newSize) {
					msg = "mirror disagrees about the issuance log"
				}
				ls.c.Logger.ErrorContext(ctx, msg, "mirror", name,
					"old_tree_size", s.oldSize, "tree_size", s.newSize, "err", err)
				m.release(-1)
				results <- result{err: fmt.Errorf("%s: %w", name, err)}
				return
			}
			m.release(s.newSize)
			results <- result{sigs: sigs}
		}()
	}
	if started == 0 {
		return nil, errors.New("no mirror is current")
	}
	var errs []error
	for range started {
		select {
		case r := <-results:
			if r.err == nil {
				return r.sigs, nil
			}
			errs = append(errs, r.err)
		case <-ctx.Done():
			return nil, errors.Join(append(errs, ctx.Err())...)
		}
	}
	return nil, errors.Join(errs...)
}

// submit brings m, which must be at s.oldSize, to s.newSize, and returns its
// cosignatures on s.subtrees.
func (ls *Logs) submit(ctx context.Context, m *Mirror, s *submission) ([]SubtreeSignature, error) {
	if err := m.c.AddCheckpoint(ctx, s.oldSize, s.proof, s.checkpoint); err != nil {
		return nil, fmt.Errorf("add-checkpoint: %w", err)
	}
	cosigned, err := m.c.AddEntries(ctx, s.checkpoint, s.oldSize, nil, packageSeq(s.packages))
	if err != nil {
		return nil, fmt.Errorf("add-entries: %w", err)
	}
	v := m.c.Verifier()
	var sigs []SubtreeSignature
	for _, st := range s.subtrees {
		sig, err := m.c.SignSubtree(ctx, cosigned, st.Start, st.End, st.Hash, st.Proof)
		if err != nil {
			return nil, fmt.Errorf("sign-subtree: %w", err)
		}
		sigs = append(sigs, SubtreeSignature{Cosigner: v.Name(), KeyHash: v.KeyHash(), Signature: sig})
	}
	return sigs, nil
}

// disagrees reports whether err, from a submission that reaches size, is
// evidence that the mirror holds a tree that is not a prefix of ours, rather
// than of the mirror being behind or unavailable.
func disagrees(err error, size int64) bool {
	if e, ok := errors.AsType[*tlogmirror.StatusError](err); ok {
		return e.StatusCode == http.StatusUnprocessableEntity
	}
	if e, ok := errors.AsType[*tlogmirror.ConflictError](err); ok {
		return e.Size > size
	}
	if e, ok := errors.AsType[*tlogmirror.EntriesError](err); ok {
		return e.Size > size || e.Next > size
	}
	return false
}
