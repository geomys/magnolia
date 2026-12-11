package lockstep_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"geomys.org/magnolia/internal/lockstep"
)

// newMirroredTestLogs returns empty logs with a fake cosigner mirror for each
// name, all synced, so that the first pool is submitted to them.
func newMirroredTestLogs(t testing.TB, names ...string) (*TestLogs, []*testMirror) {
	t.Helper()
	config := newTestConfig(t)
	for _, name := range names {
		config.addMirror(name)
	}
	tl := NewEmptyTestLogsWithConfig(t, config)
	for _, m := range tl.Config.Mirrors {
		tl.SyncMirror(m)
	}
	return tl, tl.Config.Mirrors
}

func mirrorDown(r *http.Request) (status int) { return http.StatusServiceUnavailable }

// checkCurrent verifies that the sequencer knows the mirror to have size.
func checkCurrent(t testing.TB, m *testMirror, size int64) {
	t.Helper()
	if got, behind := m.Behind(); behind || got != size {
		t.Errorf("mirror %s has size %d (behind: %v), expected %d and not behind",
			m.Client().Verifier().Name(), got, behind, size)
	}
}

// checkBehind verifies that the sequencer is not submitting to the mirror,
// and that the last known size of the mirror is size, or -1 if unknown.
func checkBehind(t testing.TB, m *testMirror, size int64) {
	t.Helper()
	got, behind := m.Behind()
	if !behind {
		t.Errorf("the sequencer is still submitting to mirror %s", m.Client().Verifier().Name())
	}
	if got != size {
		t.Errorf("mirror %s has size %d, expected %d", m.Client().Verifier().Name(), got, size)
	}
}

// TestMirrorCosign verifies that every pool is uploaded to the mirrors and
// that its subtrees are cosigned by one of them, without anything else
// bringing the mirrors up to date along the way.
func TestMirrorCosign(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tl, mirrors := newMirroredTestLogs(t, "example.com/mirror1", "example.com/mirror2")
		var requests atomic.Int64
		for _, m := range mirrors {
			m.Fake.Intercept(func(r *http.Request) (status int) {
				requests.Add(1)
				return 0
			})
		}

		// The pools start at the beginning of a tile, in the middle of one, and
		// at its end, and they end in the same tile, in the next one, and at
		// the end of one. The subtree signatures are checked for each entry.
		size := int64(0)
		for _, n := range []int64{5, tileWidth, 3*tileWidth - 5, 1, 2 * tileWidth, tileWidth - 1, 2} {
			for range n {
				addEntry(t, tl)
			}
			fatalIfErr(t, tl.Logs.Sequence(t.Context()))
			size += n
			tl.CheckLog(size)

			// Sequencing only waits for the first mirror. The other gets the
			// next pool if it is done by then, like after a sequencing period.
			synctest.Wait()
			for _, m := range mirrors {
				tl.CheckMirror(m, size)
				checkCurrent(t, m, size)
			}
		}

		// An empty pool has nothing for the mirrors.
		before := requests.Load()
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		synctest.Wait()
		if n := requests.Load() - before; n != 0 {
			t.Errorf("got %d requests to the mirrors for an empty pool, expected 0", n)
		}
		for _, m := range mirrors {
			checkCurrent(t, m, size)
		}
	})
}

// TestMirrorWait verifies that a pool with entries is not sequenced, and
// nothing is signed, until a mirror is current.
func TestMirrorWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestConfig(t)
		m := config.addMirror("example.com/mirror")
		tl := NewEmptyTestLogsWithConfig(t, config)
		checkBehind(t, m, -1)

		// An empty pool doesn't need a mirror.
		before := lockRow(t, tl.Config.DBPath)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		if bytes.Equal(before, lockRow(t, tl.Config.DBPath)) {
			t.Error("an empty pool was not sequenced")
		}

		wait := addEntry(t, tl)
		before = lockRow(t, tl.Config.DBPath)
		for range 3 {
			fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		}
		if !bytes.Equal(before, lockRow(t, tl.Config.DBPath)) {
			t.Error("a checkpoint was signed while the pool was waiting for a mirror")
		}
		tl.CheckLog(0)

		tl.SyncMirror(m)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		if se, err := wait(); err != nil {
			t.Error(err)
		} else if se.Index != 0 {
			t.Errorf("got index %d, expected 0", se.Index)
		}
		tl.CheckLog(1)
		tl.CheckMirror(m, 1)
	})
}

// TestDeadline verifies that a pool fails, without anything being signed, if
// one of its entries is still pending after its deadline, and that a pool that
// waits for a mirror is sequenced if the mirror is synced before the deadline.
func TestDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestConfig(t)
		m := config.addMirror("example.com/mirror")
		tl := NewEmptyTestLogsWithConfig(t, config)
		entry := func(seed uint64, deadline time.Duration) *lockstep.PendingLogEntry {
			e := testEntry(seed)
			e.Deadline = time.Now().Add(deadline)
			return e
		}
		checkExpired := func(wait func() (lockstep.SequencedEntry, error)) {
			t.Helper()
			if _, err := wait(); err == nil || !strings.Contains(err.Error(), "deadline") {
				t.Errorf("got error %v, expected a missed deadline", err)
			}
		}
		checkIndex := func(wait func() (lockstep.SequencedEntry, error), index int64) {
			t.Helper()
			if se, err := wait(); err != nil {
				t.Error(err)
			} else if se.Index != index {
				t.Errorf("got index %d, expected %d", se.Index, index)
			}
		}

		// The pool fails after its earliest deadline, with all its entries.
		waits := []func() (lockstep.SequencedEntry, error){
			tl.submit(t, entry(1, 2*time.Hour), false),
			tl.submit(t, entry(2, time.Hour), false),
			addEntryExpectFailure(t, tl),
		}
		time.Sleep(time.Hour + time.Minute)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		for _, wait := range waits {
			checkExpired(wait)
		}
		tl.CheckLog(0)

		// Until its deadline, a pool waits for a mirror.
		wait := tl.submit(t, entry(3, time.Hour), true)
		time.Sleep(59 * time.Minute)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(0)
		tl.SyncMirror(m)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		checkIndex(wait, 0)
		tl.CheckLog(1)

		// A pool fails after its deadline even if a mirror is current.
		wait = tl.submit(t, entry(4, time.Minute), false)
		time.Sleep(2 * time.Minute)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		checkExpired(wait)
		tl.CheckLog(1)
		tl.CheckMirror(m, 1)
		checkCurrent(t, m, 1)

		// The next pool is sequenced.
		wait = tl.submit(t, entry(5, time.Minute), true)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		checkIndex(wait, 1)
		tl.CheckLog(2)
		tl.CheckMirror(m, 2)
	})
}

// TestMirrorDown verifies that a mirror that fails a submission is marked as
// behind until it is synced, and that the other mirrors cosign the pools in
// the meantime. If all mirrors fail, the pool fails, with its entries in the
// logs.
func TestMirrorDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tl, mirrors := newMirroredTestLogs(t, "example.com/mirror1", "example.com/mirror2")

		mirrors[0].Fake.Intercept(mirrorDown)
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(1)
		synctest.Wait()
		checkBehind(t, mirrors[0], -1)
		tl.CheckMirror(mirrors[0], 0)
		tl.CheckMirror(mirrors[1], 1)

		// The next pools don't go to the mirror that failed.
		var requests atomic.Int64
		mirrors[0].Fake.Intercept(func(r *http.Request) (status int) {
			requests.Add(1)
			return http.StatusServiceUnavailable
		})
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(2)
		synctest.Wait()
		if n := requests.Load(); n != 0 {
			t.Errorf("got %d requests to a mirror that was let go, expected 0", n)
		}

		// With no mirror to cosign its subtrees, the pool fails after its
		// checkpoint is signed.
		mirrors[1].Fake.Intercept(mirrorDown)
		wait := addEntryExpectFailure(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		if _, err := wait(); errors.Is(err, lockstep.ErrFatal) {
			t.Errorf("got fatal error %v, expected a non-fatal one", err)
		}
		tl.CheckLog(3)
		for _, m := range mirrors {
			checkBehind(t, m, -1)
		}

		// The following pool waits, until the mirrors are back and synced.
		wait = addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(3)
		for _, m := range mirrors {
			m.Fake.Intercept(nil)
			tl.SyncMirror(m)
		}
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		if se, err := wait(); err != nil {
			t.Error(err)
		} else if se.Index != 3 {
			t.Errorf("got index %d, expected 3", se.Index)
		}
		tl.CheckLog(4)
		synctest.Wait()
		for _, m := range mirrors {
			tl.CheckMirror(m, 4)
		}
	})
}

// TestMirrorSlow verifies that sequencing only waits for the first mirror. A
// slower mirror gets the next pool if its submission finished in time. If
// the submission is still in flight, the mirror is skipped and then marked
// as behind.
func TestMirrorSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tl, mirrors := newMirroredTestLogs(t, "example.com/fast", "example.com/slow")
		fast, slow := mirrors[0], mirrors[1]
		hold := func() (release func()) {
			c := make(chan struct{})
			slow.Fake.Intercept(func(r *http.Request) (status int) {
				<-c
				return 0
			})
			return func() {
				slow.Fake.Intercept(nil)
				close(c)
				synctest.Wait()
			}
		}

		release := hold()
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(1)
		tl.CheckMirror(slow, 0)
		// The sequencer still has the mirror, although at the previous size.
		checkCurrent(t, slow, 0)

		release()
		checkCurrent(t, slow, 1)
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(2)
		synctest.Wait()
		tl.CheckMirror(slow, 2)

		// The submission to the slow mirror is still in flight when the next
		// pool is sequenced, so that pool is not submitted to the slow mirror.
		release = hold()
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(4)
		release()
		tl.CheckMirror(slow, 3)
		checkCurrent(t, slow, 3)

		// The slow mirror is a pool behind once its submission finishes, so
		// it is marked as behind at the next tick, even if the pool is empty.
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		checkBehind(t, slow, 3)
		tl.SyncMirror(slow)
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(5)
		synctest.Wait()
		tl.CheckMirror(slow, 5)
		tl.CheckMirror(fast, 5)
	})
}

// TestMirrorBehindWhileWaiting verifies that a mirror that holds an older
// tree is marked as behind even while a pool is waiting and nothing is
// submitted. If it were not, nothing would ever sync the mirror, and the pool
// would wait forever.
func TestMirrorBehindWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tl, mirrors := newMirroredTestLogs(t, "example.com/mirror1", "example.com/mirror2")
		m1, m2 := mirrors[0], mirrors[1]

		// The submission of a pool to the second mirror is in flight while
		// the next pool fails on the first mirror, so the second mirror ends
		// up a pool behind.
		c := make(chan struct{})
		m2.Fake.Intercept(func(r *http.Request) (status int) {
			<-c
			return 0
		})
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		m1.Fake.Intercept(mirrorDown)
		addEntryExpectFailure(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(2)
		m2.Fake.Intercept(nil)
		close(c)
		synctest.Wait()
		checkBehind(t, m1, -1)
		checkCurrent(t, m2, 1)

		wait := addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(2)
		checkBehind(t, m2, 1)

		tl.SyncMirror(m2)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		wait()
		tl.CheckLog(3)
		tl.CheckMirror(m2, 3)
	})
}

// TestMirrorNotCurrent verifies that if Synced is called with a size the
// mirror doesn't actually hold, the mirror refuses the pool and is marked as
// behind.
func TestMirrorNotCurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tl, mirrors := newMirroredTestLogs(t, "example.com/mirror1", "example.com/mirror2")
		m1, m2 := mirrors[0], mirrors[1]

		m2.Fake.Intercept(mirrorDown)
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		synctest.Wait()
		m2.Fake.Intercept(nil)
		checkBehind(t, m2, -1)

		m2.Synced(1)
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		tl.CheckLog(2)
		synctest.Wait()
		checkBehind(t, m2, -1)
		tl.CheckMirror(m2, 0)
		tl.CheckMirror(m1, 2)

		// Telling the sequencer about a mirror it is submitting to has no
		// effect.
		m1.Synced(0)
		checkCurrent(t, m1, 2)
	})
}

// TestMirrorWaitBehind verifies that WaitBehind returns once the sequencer
// stops submitting to a mirror, with its last known size.
func TestMirrorWaitBehind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestConfig(t)
		config.addMirror("example.com/mirror1")
		config.addMirror("example.com/mirror2")
		tl := NewEmptyTestLogsWithConfig(t, config)
		m1, m2 := config.Mirrors[0], config.Mirrors[1]

		// waitBehind calls WaitBehind in the background. The returned
		// function reports whether it returned, and checks the size if so.
		waitBehind := func(ctx context.Context, m *testMirror) (returned func(size int64) bool) {
			t.Helper()
			type result struct {
				size int64
				err  error
			}
			done := make(chan result, 1)
			go func() {
				size, err := m.WaitBehind(ctx)
				done <- result{size, err}
			}()
			return func(size int64) bool {
				t.Helper()
				synctest.Wait()
				select {
				case r := <-done:
					if r.err != nil || r.size != size {
						t.Errorf("WaitBehind returned %d, %v, expected %d", r.size, r.err, size)
					}
					return true
				default:
					return false
				}
			}
		}

		// A new mirror is behind, with an unknown size.
		if !waitBehind(t.Context(), m1)(-1) {
			t.Error("WaitBehind is waiting for a new mirror")
		}

		tl.SyncMirror(m1)
		tl.SyncMirror(m2)
		behind1, behind2 := waitBehind(t.Context(), m1), waitBehind(t.Context(), m2)
		if behind1(0) || behind2(0) {
			t.Error("WaitBehind returned for a current mirror")
		}

		// A failed submission leaves the mirror behind, with an unknown size.
		m2.Fake.Intercept(mirrorDown)
		addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		m2.Fake.Intercept(nil)
		if !behind2(-1) {
			t.Error("WaitBehind is waiting for a mirror whose submission failed")
		}
		if behind1(1) {
			t.Error("WaitBehind returned for a mirror that cosigned the pool")
		}

		// If a mirror is synced to a tree that is not the latest, it falls
		// behind at the next sequencing, and that size is its last known size.
		m2.Synced(0)
		behind2 = waitBehind(t.Context(), m2)
		if behind2(0) {
			t.Error("WaitBehind returned for a mirror that was just synced")
		}
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		if !behind2(0) {
			t.Error("WaitBehind is waiting for a mirror that is not at the latest tree")
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := m1.WaitBehind(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("WaitBehind with a canceled context returned %v", err)
		}
	})
}

// TestFollowerMirror verifies that the sequencer never submits to a follower
// mirror or waits for it, and marks it as behind when the log grows.
func TestFollowerMirror(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestConfig(t)
		cosigner := config.addMirror("example.com/cosigner")
		follower := config.addFollower("example.com/follower")
		tl := NewEmptyTestLogsWithConfig(t, config)
		var requests atomic.Int64
		follower.Fake.Intercept(func(r *http.Request) (status int) {
			requests.Add(1)
			return 0
		})

		// The pool doesn't wait for the follower, which is behind.
		tl.SyncMirror(cosigner)
		checkBehind(t, follower, -1)
		wait := addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		se, err := wait()
		fatalIfErr(t, err)
		for _, sig := range se.Subtree.Signatures {
			if sig.Cosigner == follower.Client().Verifier().Name() {
				t.Error("the subtree has a signature by the follower mirror")
			}
		}
		synctest.Wait()
		tl.CheckLog(1)
		tl.CheckMirror(cosigner, 1)
		if n := requests.Load(); n != 0 {
			t.Errorf("the sequencer made %d requests to the follower mirror", n)
		}

		// While a follower is at the latest tree, a sequencing leaves it
		// alone.
		requests.Store(0)
		tl.SyncMirror(follower)
		syncRequests := requests.Swap(0)
		if syncRequests == 0 {
			t.Fatal("the follower mirror was synced with no requests")
		}
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		checkCurrent(t, follower, 1)
		wait = addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		_, err = wait()
		fatalIfErr(t, err)
		synctest.Wait()
		// One sequencing grows the log, and the next sequencing marks the
		// follower as behind.
		checkCurrent(t, follower, 1)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		checkBehind(t, follower, 1)
		tl.CheckLog(2)
		tl.CheckMirror(follower, 1)
		if n := requests.Load(); n != 0 {
			t.Errorf("the sequencer made %d requests to the follower mirror", n)
		}
	})

	// With only follower mirrors, pools don't wait for any mirror.
	synctest.Test(t, func(t *testing.T) {
		config := newTestConfig(t)
		follower := config.addFollower("example.com/follower")
		tl := NewEmptyTestLogsWithConfig(t, config)
		wait := addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		se, err := wait()
		fatalIfErr(t, err)
		if n := len(se.Subtree.Signatures); n != 1 {
			t.Errorf("the subtree has %d signatures, expected one", n)
		}
		tl.CheckLog(1)
		tl.CheckMirror(follower, 0)
	})
}

// TestMirrorNames verifies that mirrors can't share a name with each other or
// with the issuance log signers, since signatures are told apart by name.
func TestMirrorNames(t *testing.T) {
	config := newTestConfig(t)
	config.addMirror(issuanceOrigin)
	if err := lockstep.CreateLogs(t.Context(), config.build(), nil); err == nil {
		t.Error("a mirror with the name of an issuance signer was accepted")
	}

	config = newTestConfig(t)
	config.addMirror("example.com/mirror")
	config.addMirror("example.com/mirror")
	if err := lockstep.CreateLogs(t.Context(), config.build(), nil); err == nil {
		t.Error("two mirrors with the same name were accepted")
	}

	config = newTestConfig(t)
	config.addMirror("example.com/mirror")
	config.MirrorCosignature = false
	if err := lockstep.CreateLogs(t.Context(), config.build(), nil); err == nil {
		t.Error("a cosigner mirror was accepted without MirrorCosignature")
	}
}

// TestSetMirrors verifies that the mirrors can be replaced between pools,
// that a mirror keeps its state across sets, and that each subtree comes with
// the set of its pool.
func TestSetMirrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := newTestConfig(t)
		m1 := config.addMirror("example.com/mirror1")
		m2 := config.addMirror("example.com/mirror2")
		first := &lockstep.MirrorSet{Cosigners: []*lockstep.Mirror{m1.Mirror}, Followers: []*lockstep.Mirror{m2.Mirror}}
		config.Config.Mirrors = first
		tl := NewEmptyTestLogsWithConfig(t, config)
		var requests [2]atomic.Int64
		for i, m := range []*testMirror{m1, m2} {
			m.Fake.Intercept(func(r *http.Request) (status int) {
				requests[i].Add(1)
				return 0
			})
		}
		// sequence checks that the next pool is cosigned by m, with set.
		sequence := func(wait func() (lockstep.SequencedEntry, error), m *testMirror, set *lockstep.MirrorSet) {
			t.Helper()
			fatalIfErr(t, tl.Logs.Sequence(t.Context()))
			se, err := wait()
			fatalIfErr(t, err)
			if got, want := se.Subtree.Signatures[1].Cosigner, m.Client().Verifier().Name(); got != want {
				t.Errorf("the subtree is cosigned by %q, expected %q", got, want)
			}
			if se.Subtree.Mirrors != set {
				t.Error("the subtree doesn't have the mirror set of its pool")
			}
			synctest.Wait()
		}
		// waits checks that the next pool is not sequenced.
		waits := func() func() (lockstep.SequencedEntry, error) {
			t.Helper()
			wait := addEntry(t, tl)
			before := lockRow(t, tl.Config.DBPath)
			for range 3 {
				fatalIfErr(t, tl.Logs.Sequence(t.Context()))
			}
			if !bytes.Equal(before, lockRow(t, tl.Config.DBPath)) {
				t.Error("a checkpoint was signed while the pool was waiting for a mirror")
			}
			return wait
		}

		tl.SyncMirror(m1)
		tl.SyncMirror(m2)
		sequence(addEntry(t, tl), m1, first)
		tl.CheckMirror(m1, 1)
		tl.CheckMirror(m2, 0)

		// The roles are swapped. The first mirror is still current, and the
		// sequencer stops submitting to it. The second mirror was a follower,
		// so it is behind, and the pool waits for it.
		second := &lockstep.MirrorSet{Cosigners: []*lockstep.Mirror{m2.Mirror}, Followers: []*lockstep.Mirror{m1.Mirror}}
		fatalIfErr(t, tl.Logs.SetMirrors(second))
		checkCurrent(t, m1, 1)
		wait := waits()
		checkCurrent(t, m1, 1)
		checkBehind(t, m2, 0)
		tl.SyncMirror(m2)
		requests[0].Store(0)
		sequence(wait, m2, second)
		tl.CheckMirror(m1, 1)
		tl.CheckMirror(m2, 2)
		checkCurrent(t, m2, 2)
		if n := requests[0].Load(); n != 0 {
			t.Errorf("the sequencer made %d requests to a follower mirror", n)
		}

		// A set that can't be used is rejected, and the previous set stays.
		clash := config.addMirror(issuanceOrigin)
		for name, set := range map[string]*lockstep.MirrorSet{
			"nil":               nil,
			"name of the log":   {Cosigners: []*lockstep.Mirror{m1.Mirror, clash.Mirror}},
			"same mirror twice": {Cosigners: []*lockstep.Mirror{m1.Mirror, m1.Mirror}},
		} {
			if err := tl.Logs.SetMirrors(set); err == nil {
				t.Errorf("%s: SetMirrors returned no error", name)
			}
		}
		sequence(addEntry(t, tl), m2, second)

		// With no cosigner mirrors, pools wait for the next set. They don't
		// go out without a mirror cosignature.
		third := &lockstep.MirrorSet{Followers: []*lockstep.Mirror{m1.Mirror, m2.Mirror}}
		fatalIfErr(t, tl.Logs.SetMirrors(third))
		wait = waits()
		tl.CheckLog(3)
		fatalIfErr(t, tl.Logs.SetMirrors(first))
		tl.SyncMirror(m1)
		requests[1].Store(0)
		sequence(wait, m1, first)
		tl.CheckLog(4)
		tl.CheckMirror(m1, 4)
		tl.CheckMirror(m2, 3)
		if n := requests[1].Load(); n != 0 {
			t.Errorf("the sequencer made %d requests to a follower mirror", n)
		}
	})

	// Logs without MirrorCosignature can only have follower mirrors.
	synctest.Test(t, func(t *testing.T) {
		config := newTestConfig(t)
		follower := config.addFollower("example.com/follower")
		tl := NewEmptyTestLogsWithConfig(t, config)
		if err := tl.Logs.SetMirrors(&lockstep.MirrorSet{Cosigners: []*lockstep.Mirror{follower.Mirror}}); err == nil {
			t.Error("a cosigner mirror was accepted without MirrorCosignature")
		}
		fatalIfErr(t, tl.Logs.SetMirrors(&lockstep.MirrorSet{}))
		wait := addEntry(t, tl)
		fatalIfErr(t, tl.Logs.Sequence(t.Context()))
		se, err := wait()
		fatalIfErr(t, err)
		if n := len(se.Subtree.Signatures); n != 1 {
			t.Errorf("the subtree has %d signatures, expected one", n)
		}
	})
}
