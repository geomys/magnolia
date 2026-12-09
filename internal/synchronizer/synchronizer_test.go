package synchronizer_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/synchronizer"
	"geomys.org/magnolia/internal/tlogmirror/mirrortest"
)

const mirrorName = "example.com/mirror"

// A world is a log that grew to 700 entries, with the checkpoints signed
// along the way, and a mirror that has not seen it.
//
// The sizes are in the middle of the second tile (300), at the end of it
// (512), and two in the third tile (600 and 700).
type world struct {
	t    testing.TB
	tl   *testLog
	fake *mirrortest.Mirror
	// fakeRequests are the requests to fake, if they are being recorded.
	fakeRequests *requestLog
	// cp are checkpoints of the log by size. cp[700] is not the latest
	// checkpoint: the sequencer signed a newer one for the same tree.
	cp map[int64][]byte
}

func newWorld(t testing.TB) *world {
	t.Helper()
	keys := newKeys(t)
	tl := newTestLog(t, "main", keys)
	w := &world{t: t, tl: tl, fake: newFake(t, keys, mirrorName), cp: map[int64][]byte{0: tl.checkpoint()}}
	for _, size := range []int64{300, 512, 600, 700} {
		tl.growTo(size)
		w.cp[size] = tl.checkpoint()
	}
	// The sequencer signs a new checkpoint every period, even if the tree
	// didn't change.
	time.Sleep(2 * time.Second)
	if bytes.Equal(tl.checkpoint(), w.cp[700]) {
		t.Fatal("the latest checkpoint was not signed again")
	}
	return w
}

// complete, pend, and upload change the mirror like another client would, to
// the checkpoint of the given size.
func (w *world) complete(size int64) { w.t.Helper(); w.tl.complete(w.fake, w.cp[size]) }
func (w *world) pend(size int64)     { w.t.Helper(); w.tl.pend(w.fake, w.cp[size]) }
func (w *world) upload(size, start int64, packages int, next int64) {
	w.t.Helper()
	if got := w.tl.upload(w.fake, w.cp[size], start, packages); got != next {
		w.t.Fatalf("the next entry of the mirror is %d, expected %d", got, next)
	}
}

// A mirror can be in many states, and anyone can have left it there.
// TestMirrorStates checks that the synchronizer brings the mirror to the
// latest checkpoint from each state.
func TestMirrorStates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(w *world)
		// missing is the number of entries the mirror doesn't have.
		missing float64
	}{
		{"new mirror", func(w *world) {}, 700},
		{"at the latest tree, with an older checkpoint", func(w *world) {
			w.complete(700)
		}, 0},
		{"behind, in the middle of a tile", func(w *world) {
			w.complete(300)
		}, 400},
		{"behind, at the end of a tile", func(w *world) {
			w.complete(512)
		}, 188},
		{"pending checkpoint of the latest tree, no entries for it", func(w *world) {
			w.complete(300)
			w.pend(700)
		}, 400},
		{"pending checkpoint of the latest tree, some entries for it", func(w *world) {
			w.complete(300)
			w.pend(700)
			w.upload(700, 300, 1, 512)
		}, 188},
		{"pending checkpoint of an older tree, no entries for it", func(w *world) {
			w.complete(300)
			w.pend(600)
		}, 400},
		{"pending checkpoint of an older tree, some entries for it", func(w *world) {
			w.complete(300)
			w.pend(600)
			w.upload(600, 300, 1, 512)
		}, 188},
		{"new mirror with a pending checkpoint, no entries", func(w *world) {
			w.pend(700)
		}, 700},
		{"new mirror with a pending checkpoint, some entries", func(w *world) {
			w.pend(600)
			w.upload(600, 0, 2, 512)
		}, 188},
		{"pending checkpoints that moved twice, entries for the first", func(w *world) {
			w.pend(512)
			w.upload(512, 0, 1, 256)
			w.pend(600)
			w.pend(700)
		}, 444},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				w := newWorld(t)
				tc.setup(w)
				m := lockstep.NewMirror(w.fake.Client())
				s := w.tl.synchronize(m)
				synctest.Wait()
				w.tl.checkSynced(m, w.fake, 700)

				got := metricsOf(t, s, m)
				if got.errors != 0 {
					t.Errorf("%v failed attempts, expected none", got.errors)
				}
				if got.size != 700 || got.syncs != 1 {
					t.Errorf("got tree size %v after %d syncs, expected 700 after one", got.size, got.syncs)
				}
				// If the synchronizer guesses wrong where the mirror is, it
				// can upload entries the mirror already has. It never uploads
				// the whole log again.
				if got.uploaded < tc.missing || got.uploaded > 700 || (tc.missing == 0 && got.uploaded != 0) {
					t.Errorf("uploaded %v entries, the mirror was missing %v", got.uploaded, tc.missing)
				}
			})
		})
	}
}

// Every log starts with no entries. TestEmptyLog checks that a mirror is
// handed back for such a log.
func TestEmptyLog(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		tl := newTestLog(t, "main", keys)
		fake := newFake(t, keys, mirrorName)
		m := lockstep.NewMirror(fake.Client())
		s := tl.synchronize(m)
		synctest.Wait()
		tl.checkSynced(m, fake, 0)
		if got := metricsOf(t, s, m); got.errors != 0 || got.uploaded != 0 || got.syncs != 1 {
			t.Errorf("got %+v, expected one sync with no uploads or errors", got)
		}
	})
}

// In TestOtherClients, the mirror starts with the first 300 entries, and
// other clients submit to it in between the requests of the synchronizer.
// The synchronizer must still bring the mirror to the latest checkpoint.
func TestOtherClients(t *testing.T) {
	for _, tc := range []struct {
		name string
		// other runs before the mirror handles the nth request of the
		// synchronizer to endpoint.
		endpoint string
		nth      int
		other    func(w *world)
		// size is the size of the log in the end.
		size int64
	}{
		{"brought to an older checkpoint before add-checkpoint", "add-checkpoint", 1, func(w *world) {
			w.complete(600)
		}, 700},
		{"brought to the latest tree before add-checkpoint", "add-checkpoint", 1, func(w *world) {
			w.complete(700)
		}, 700},
		{"pending checkpoint moved before add-checkpoint", "add-checkpoint", 1, func(w *world) {
			w.pend(600)
			w.upload(600, 300, 1, 512)
		}, 700},
		{"pending checkpoint moved between two add-checkpoint", "add-checkpoint", 2, func(w *world) {
			w.pend(600)
		}, 700},
		{"pending checkpoint moved to the latest tree between two add-checkpoint", "add-checkpoint", 2, func(w *world) {
			w.pend(700)
			w.upload(700, 300, 1, 512)
		}, 700},
		{"some entries uploaded before add-entries", "add-entries", 1, func(w *world) {
			w.upload(700, 300, 1, 512)
		}, 700},
		{"all entries uploaded before add-entries", "add-entries", 1, func(w *world) {
			w.complete(700)
		}, 700},
		{"newer checkpoint of the same tree before add-entries", "add-entries", 1, func(w *world) {
			time.Sleep(2 * time.Second)
			w.tl.pend(w.fake, w.tl.checkpoint())
		}, 700},
		{"log grew before add-checkpoint", "add-checkpoint", 1, func(w *world) {
			w.tl.grow(100)
		}, 800},
		{"log grew before add-entries", "add-entries", 1, func(w *world) {
			w.tl.grow(100)
		}, 800},
		{"log grew twice, before each add-entries", "add-entries", 1, func(w *world) {
			w.tl.grow(100)
			w.fakeRequests.before("add-entries", 2, func() { w.tl.grow(100) })
		}, 900},
		{"pending checkpoint of a newer tree before add-checkpoint", "add-checkpoint", 1, func(w *world) {
			w.tl.grow(100)
			w.tl.pend(w.fake, w.tl.checkpoint())
		}, 800},
		{"brought to a newer tree before add-checkpoint", "add-checkpoint", 1, func(w *world) {
			w.tl.grow(100)
			w.tl.complete(w.fake, w.tl.checkpoint())
		}, 800},
		{"pending checkpoint of a newer tree before add-entries", "add-entries", 1, func(w *world) {
			w.tl.grow(100)
			w.tl.pend(w.fake, w.tl.checkpoint())
		}, 800},
		{"pending checkpoint of a newer tree and some entries before add-entries", "add-entries", 1, func(w *world) {
			w.tl.grow(100)
			w.tl.pend(w.fake, w.tl.checkpoint())
			w.tl.upload(w.fake, w.tl.checkpoint(), 300, 1)
		}, 800},
		{"brought to a newer tree before add-entries", "add-entries", 1, func(w *world) {
			w.tl.grow(100)
			w.tl.complete(w.fake, w.tl.checkpoint())
		}, 800},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				w := newWorld(t)
				w.complete(300)
				w.fakeRequests = logRequests(w.fake)
				ran := make(chan struct{})
				w.fakeRequests.before(tc.endpoint, tc.nth, func() {
					tc.other(w)
					close(ran)
				})
				m := lockstep.NewMirror(w.fake.Client())
				s := w.tl.synchronize(m)
				select {
				case <-ran:
				case <-time.After(10 * time.Second):
					t.Fatalf("the synchronizer made %d %s requests, expected at least %d",
						w.fakeRequests.count(tc.endpoint), tc.endpoint, tc.nth)
				}
				time.Sleep(5 * time.Second)
				synctest.Wait()
				if got := w.tl.size(); got != tc.size {
					t.Fatalf("the log has size %d, expected %d", got, tc.size)
				}
				w.tl.checkSynced(m, w.fake, tc.size)
				got := metricsOf(t, s, m)
				// None of these is a failure: the mirror is where another
				// client left it, and the signer has every checkpoint.
				if got.errors != 0 {
					t.Errorf("%v failed attempts, expected none", got.errors)
				}
				if got.size != float64(tc.size) || got.syncs != 1 {
					t.Errorf("got tree size %v after %d syncs, expected %d after one", got.size, got.syncs, tc.size)
				}
			})
		})
	}
}

// An add-entries request carries at most 32 packages. TestLongUpload checks
// an upload that takes more than one request, and that starts and ends in the
// middle of a tile.
func TestLongUpload(t *testing.T) {
	const size = 9000
	setup := func(t *testing.T) (tl *testLog, fake *mirrortest.Mirror) {
		keys := newKeys(t)
		tl = newTestLog(t, "main", keys)
		fake = newFake(t, keys, mirrorName)
		tl.growTo(300)
		tl.complete(fake, tl.checkpoint())
		tl.growTo(size)
		return tl, fake
	}

	t.Run("alone", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			tl, fake := setup(t)
			requests := logRequests(fake)
			m := lockstep.NewMirror(fake.Client())
			s := tl.synchronize(m)
			synctest.Wait()
			tl.checkSynced(m, fake, size)
			// The 35 packages from the second tile to the 36th.
			if n := requests.count("add-entries"); n != 2 {
				t.Errorf("got %d add-entries requests, expected 2", n)
			}
			if got := metricsOf(t, s, m); got.errors != 0 || got.uploaded != size-300 {
				t.Errorf("got %+v, expected %d entries uploaded and no errors", got, size-300)
			}
		})
	})

	// If an upload starts with many entries the mirror already has, the
	// mirror refuses it, and says where its entries end.
	t.Run("uploaded by another client", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			tl, fake := setup(t)
			requests := logRequests(fake)
			requests.before("add-entries", 1, func() { tl.complete(fake, tl.checkpoint()) })
			m := lockstep.NewMirror(fake.Client())
			s := tl.synchronize(m)
			synctest.Wait()
			tl.checkSynced(m, fake, size)
			if got := metricsOf(t, s, m); got.errors != 0 {
				t.Errorf("%v failed attempts, expected none", got.errors)
			}
		})
	})

	t.Run("partly uploaded by another client", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			tl, fake := setup(t)
			requests := logRequests(fake)
			requests.before("add-entries", 2, func() {
				cp := tl.checkpoint()
				next := fake.Entries(issuanceOrigin)
				if got := tl.upload(fake, cp, int64(len(next)), 2); got != int64(len(next))+512 {
					t.Errorf("the next entry of the mirror is %d", got)
				}
			})
			m := lockstep.NewMirror(fake.Client())
			s := tl.synchronize(m)
			synctest.Wait()
			tl.checkSynced(m, fake, size)
			if got := metricsOf(t, s, m); got.errors != 0 {
				t.Errorf("%v failed attempts, expected none", got.errors)
			}
		})
	})
}

// TestBackoff checks the waits between the attempts to sync a mirror that is
// down, and that the mirror is synced once it is up.
func TestBackoff(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		tl := newTestLog(t, "main", keys)
		tl.growTo(300)
		fake := newFake(t, keys, mirrorName)
		requests := logRequests(fake)
		requests.respond(down)
		m := lockstep.NewMirror(fake.Client())
		start := time.Now()
		s := tl.synchronize(m)

		time.Sleep(100 * time.Second)
		synctest.Wait()
		checkBehind(t, m)
		var waits []time.Duration
		times := requests.requestTimes("add-checkpoint")
		for i := 1; i < len(times); i++ {
			waits = append(waits, times[i].Sub(times[i-1]))
		}
		ms, sec := time.Millisecond, time.Second
		want := []time.Duration{10 * ms, 100 * ms, 100 * ms, 100 * ms, 100 * ms, 100 * ms,
			1 * sec, 5 * sec, 15 * sec, 30 * sec, 30 * sec}
		if !slices.Equal(waits, want) {
			t.Errorf("the attempts were %v apart, expected %v", waits, want)
		}
		if n := requests.count(""); n != len(times) {
			t.Errorf("got %d requests, expected an add-checkpoint for each of the %d attempts", n, len(times))
		}
		if got := metricsOf(t, s, m); got.errors != 12 || got.syncs != 0 {
			t.Errorf("got %+v, expected 12 failed attempts and no syncs", got)
		}

		// The next attempt is 30 seconds after the last one.
		requests.respond(nil)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		tl.checkSynced(m, fake, 300)
		got := metricsOf(t, s, m)
		if got.errors != 12 || got.syncs != 1 || got.uploaded != 300 {
			t.Errorf("got %+v, expected 12 failed attempts and one sync of 300 entries", got)
		}
		if want := times[len(times)-1].Add(30 * time.Second).Sub(start); got.duration != want {
			t.Errorf("the mirror was behind for %v, expected %v", got.duration, want)
		}
	})
}

// Some mirrors can't be synced. TestIndependentMirrors checks that they
// don't hold back a mirror that can.
func TestIndependentMirrors(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		tl := newTestLog(t, "main", keys)
		tl.growTo(300)

		// A mirror that doesn't respond.
		hungFake := newFake(t, keys, "example.com/hung")
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		logRequests(hungFake).respond(func(endpoint string) (status int) {
			<-release
			return 0
		})
		hung := lockstep.NewMirror(hungFake.Client())

		// A mirror that doesn't know the log.
		unknownFake := mirrortest.New(t, "example.com/unknown")
		unknown := lockstep.NewMirror(unknownFake.Client())

		// A mirror that is down.
		downFake := newFake(t, keys, "example.com/down")
		logRequests(downFake).respond(down)
		downMirror := lockstep.NewMirror(downFake.Client())

		fake := newFake(t, keys, mirrorName)
		m := lockstep.NewMirror(fake.Client())

		s := tl.synchronize(hung, unknown, downMirror, m)
		synctest.Wait()
		tl.checkSynced(m, fake, 300)

		time.Sleep(time.Minute)
		tl.growTo(400)
		synctest.Wait()
		checkBehind(t, hung)
		checkBehind(t, unknown)
		checkBehind(t, downMirror)
		if got := metricsOf(t, s, hung); got.errors != 0 {
			t.Errorf("hung mirror: got %+v, expected an attempt that is still running", got)
		}
		if got := metricsOf(t, s, unknown); got.errors == 0 || got.syncs != 0 {
			t.Errorf("mirror that doesn't know the log: got %+v, expected failed attempts", got)
		}
		if got := metricsOf(t, s, downMirror); got.errors == 0 || got.syncs != 0 {
			t.Errorf("mirror that is down: got %+v, expected failed attempts", got)
		}
		if got := metricsOf(t, s, m); got.errors != 0 || got.syncs != 1 {
			t.Errorf("got %+v, expected one sync and no errors", got)
		}

		// If an attempt takes too long, the synchronizer gives up on it, and
		// counts a failure.
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		checkBehind(t, hung)
		if got := metricsOf(t, s, hung); got.errors != 1 || got.syncs != 0 {
			t.Errorf("hung mirror: got %+v, expected one failed attempt", got)
		}
	})
}

// TestSignerErrors checks that the synchronizer tries again if it can't get
// the latest checkpoint.
func TestSignerErrors(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		tl := newTestLog(t, "main", keys)
		tl.growTo(300)
		fake := newFake(t, keys, mirrorName)
		m := lockstep.NewMirror(fake.Client())

		var calls atomic.Int64
		signer := checkpointFunc(func(ctx context.Context) (first, second []byte, err error) {
			switch calls.Add(1) {
			case 1:
				return nil, nil, errors.New("the lock database is busy")
			case 2:
				return []byte("not a checkpoint"), nil, nil
			case 3:
				return []byte("not a checkpoint\n\n— example.com AAAA\n"), nil, nil
			}
			return tl.signer.Checkpoints(ctx)
		})
		s := startSynchronizer(t, synchronizer.Config{Signer: signer, Backend: tl.backend}, m)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		tl.checkSynced(m, fake, 300)
		if got := metricsOf(t, s, m); got.errors != 3 || got.syncs != 1 {
			t.Errorf("got %+v, expected 3 failed attempts and one sync", got)
		}
	})
}

// In TestMirrorAhead, the mirror has a checkpoint that the signer lost. The
// mirror must not be handed back.
func TestMirrorAhead(t *testing.T) {
	bubble(t, func(t *testing.T) {
		w := newWorld(t)
		w.complete(700)
		m := lockstep.NewMirror(w.fake.Client())

		// This signer lost the latest checkpoints.
		var restored atomic.Bool
		signer := checkpointFunc(func(ctx context.Context) (first, second []byte, err error) {
			if !restored.Load() {
				return w.cp[300], nil, nil
			}
			return w.tl.signer.Checkpoints(ctx)
		})
		s := startSynchronizer(t, synchronizer.Config{Signer: signer, Backend: w.tl.backend}, m)
		time.Sleep(time.Minute)
		synctest.Wait()
		checkBehind(t, m)
		w.tl.checkMirror(w.fake, 700)
		if got := metricsOf(t, s, m); got.errors == 0 || got.syncs != 0 {
			t.Errorf("got %+v, expected failed attempts and no syncs", got)
		}

		restored.Store(true)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		w.tl.checkSynced(m, w.fake, 700)
	})
}

// The tiles of a checkpoint are missing for a moment after it is signed.
// TestTilesNotThereYet checks that the synchronizer tries again.
func TestTilesNotThereYet(t *testing.T) {
	setup := func(t *testing.T) (w *world, m *lockstep.Mirror, missing *atomic.Bool) {
		w = newWorld(t)
		w.complete(300)
		missing = new(atomic.Bool)
		missing.Store(true)
		w.tl.backend.setMissing(func(key string) bool {
			return missing.Load() && strings.HasPrefix(key, "issuance/tile/")
		})
		return w, lockstep.NewMirror(w.fake.Client()), missing
	}

	// The first failure in a row is expected, and not counted.
	t.Run("for a moment", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			w, m, missing := setup(t)
			s := w.tl.synchronize(m)
			synctest.Wait()
			checkBehind(t, m)
			missing.Store(false)
			time.Sleep(10 * time.Millisecond)
			synctest.Wait()
			w.tl.checkSynced(m, w.fake, 700)
			got := metricsOf(t, s, m)
			if got.errors != 0 || got.syncs != 1 || got.duration != 10*time.Millisecond {
				t.Errorf("got %+v, expected one sync after 10ms and no errors", got)
			}
		})
	})

	t.Run("for longer", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			w, m, missing := setup(t)
			s := w.tl.synchronize(m)
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			checkBehind(t, m)
			missing.Store(false)
			time.Sleep(time.Second)
			synctest.Wait()
			w.tl.checkSynced(m, w.fake, 700)
			// Attempts at 0 and 10ms, and then every 100ms until 510ms.
			if got := metricsOf(t, s, m); got.errors != 5 || got.syncs != 1 || got.duration != 510*time.Millisecond {
				t.Errorf("got %+v, expected 5 failed attempts and one sync after 510ms", got)
			}
		})
	})
}

// In TestForkedMirror, a mirror holds a different log signed by the same
// key. The mirror must not be handed back.
func TestForkedMirror(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		tl := newTestLog(t, "main", keys)
		tl.growTo(700)
		fork := newTestLog(t, "fork", keys)
		fork.growTo(500)

		forkedFake := newFake(t, keys, "example.com/forked")
		fork.complete(forkedFake, fork.checkpoint())
		forked := lockstep.NewMirror(forkedFake.Client())
		// This mirror holds the other log, at a size larger than our log.
		longFake := newFake(t, keys, "example.com/long")
		fork.growTo(800)
		fork.complete(longFake, fork.checkpoint())
		long := lockstep.NewMirror(longFake.Client())
		fake := newFake(t, keys, mirrorName)
		m := lockstep.NewMirror(fake.Client())

		s := tl.synchronize(forked, long, m)
		time.Sleep(time.Minute)
		synctest.Wait()
		tl.checkSynced(m, fake, 700)
		checkBehind(t, forked)
		checkBehind(t, long)
		fork.checkMirror(forkedFake, 500)
		fork.checkMirror(longFake, 800)
		for _, m := range []*lockstep.Mirror{forked, long} {
			if got := metricsOf(t, s, m); got.errors == 0 || got.syncs != 0 {
				t.Errorf("%s: got %+v, expected failed attempts and no syncs", m.Client().Verifier().Name(), got)
			}
		}
	})
}

// The sequencer only submits to the mirrors that hold the latest tree.
// TestIssuance checks that its pools get cosigned when the synchronizer runs:
// at the start, after a mirror fails, and after a restart.
func TestIssuance(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		fake := newFake(t, keys, mirrorName)
		m := lockstep.NewMirror(fake.Client())
		tl := newTestLog(t, "main", keys, m)
		s := tl.synchronize(m)

		// Nothing is sequenced until the synchronizer hands the mirror to the
		// sequencer. From then on, the sequencer keeps the mirror current.
		tl.grow(10)
		tl.grow(300)
		synctest.Wait()
		tl.checkSynced(m, fake, 310)
		if got := metricsOf(t, s, m); got.syncs != 1 || got.uploaded != 0 {
			t.Errorf("got %+v, expected one sync and no uploads", got)
		}

		// If the mirror doesn't cosign a pool, the pool is in the log, but
		// AddLeaf fails.
		requests := logRequests(fake)
		requests.respond(down)
		if err := tl.add(); err == nil {
			t.Error("an entry was sequenced without a mirror")
		}
		synctest.Wait()
		checkBehind(t, m)
		tl.checkMirror(fake, 310)

		// The next pool waits for the mirror to be synced.
		added := make(chan error, 1)
		go func() { added <- tl.add() }()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		select {
		case err := <-added:
			t.Fatalf("AddLeaf returned %v while the mirror was down", err)
		default:
		}
		requests.respond(nil)
		if err := <-added; err != nil {
			t.Fatalf("AddLeaf after the mirror came back: %v", err)
		}
		synctest.Wait()
		tl.checkSynced(m, fake, 312)
		if got := metricsOf(t, s, m); got.syncs != 2 || got.uploaded != 1 {
			t.Errorf("got %+v, expected a second sync that uploaded one entry", got)
		}

		// A new process knows nothing of the mirrors, old or new.
		fake2 := newFake(t, keys, "example.com/mirror2")
		m1, m2 := lockstep.NewMirror(fake.Client()), lockstep.NewMirror(fake2.Client())
		tl.reload(m1, m2)
		s = tl.synchronize(m1, m2)
		tl.grow(5)
		synctest.Wait()
		tl.checkSynced(m1, fake, 317)
		tl.checkSynced(m2, fake2, 317)
		if got := metricsOf(t, s, m1); got.syncs != 1 || got.uploaded != 0 {
			t.Errorf("mirror that was current: got %+v, expected one sync and no uploads", got)
		}
		if got := metricsOf(t, s, m2); got.syncs != 1 || got.uploaded != 312 {
			t.Errorf("new mirror: got %+v, expected one sync of 312 entries", got)
		}
	})
}

// TestIssuanceUnderLoad checks that a mirror that fell behind is handed back
// to the sequencer while another mirror keeps the log growing every period.
func TestIssuanceUnderLoad(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		fake1, fake2 := newFake(t, keys, "example.com/mirror1"), newFake(t, keys, "example.com/mirror2")
		m1, m2 := lockstep.NewMirror(fake1.Client()), lockstep.NewMirror(fake2.Client())
		tl := newTestLog(t, "main", keys, m1, m2)
		s := tl.synchronize(m1, m2)
		for range 5 {
			tl.grow(1)
		}
		synctest.Wait()
		tl.checkSynced(m1, fake1, 5)
		tl.checkSynced(m2, fake2, 5)

		// The second mirror fails a submission, and then takes longer than a
		// period to respond to the next few requests, so that the log grows
		// while it is being synced. After that, it is fast enough to keep up
		// with the sequencer.
		requests := logRequests(fake2)
		var calls atomic.Int64
		requests.respond(func(endpoint string) (status int) {
			switch n := calls.Add(1); {
			case n == 1:
				return 503
			case n <= 4:
				time.Sleep(period + 200*time.Millisecond)
			default:
				time.Sleep(period / 10)
			}
			return 0
		})
		for range 10 {
			tl.grow(1)
		}
		if _, behind := m2.Behind(); !behind && requests.count("sign-subtree") == 0 {
			t.Fatal("the second mirror never fell behind")
		}
		for range 100 {
			tl.grow(1)
		}
		// The sequencer only asks a mirror for subtree signatures after
		// submitting a pool to it.
		submissions := requests.count("sign-subtree")
		if submissions == 0 {
			t.Error("the sequencer never submitted to the second mirror again")
		}
		for range 10 {
			tl.grow(1)
		}
		if n := requests.count("sign-subtree"); n < submissions+10 {
			t.Errorf("the second mirror cosigned %d of the last 10 pools", n-submissions)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		tl.checkSynced(m1, fake1, 125)
		tl.checkSynced(m2, fake2, 125)
		if got := metricsOf(t, s, m1); got.syncs != 1 || got.errors != 0 {
			t.Errorf("first mirror: got %+v, expected only the sync at the start", got)
		}
		// The mirror missed the entry of the failed pool, and at least one
		// more entry was sequenced during the first slow request.
		if got := metricsOf(t, s, m2); got.syncs < 2 || got.uploaded < 2 || got.errors != 0 {
			t.Errorf("second mirror: got %+v, expected a sync of a log that kept growing, and no errors", got)
		}
	})
}

// The sequencer doesn't submit to follower mirrors. TestFollowerMirrors
// checks that they are brought to the latest tree every time the log grows,
// and that they don't hold back issuance.
func TestFollowerMirrors(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		cosignerFake, followerFake := newFake(t, keys, "example.com/cosigner"), newFake(t, keys, "example.com/follower")
		cosigner, follower := lockstep.NewMirror(cosignerFake.Client()), lockstep.NewMirror(followerFake.Client())
		tl := newTestLogWithFollowers(t, "main", keys, []*lockstep.Mirror{cosigner}, []*lockstep.Mirror{follower})
		requests := logRequests(followerFake)
		s := tl.synchronize(cosigner, follower)

		// The cosigner mirror cosigns every pool, and add checks that. Every
		// pool reaches the follower within two periods.
		for i := range int64(5) {
			tl.grow(1)
			time.Sleep(2 * period)
			synctest.Wait()
			tl.checkSynced(follower, followerFake, i+1)
		}
		tl.grow(300)
		time.Sleep(2 * period)
		synctest.Wait()
		tl.checkSynced(cosigner, cosignerFake, 305)
		tl.checkSynced(follower, followerFake, 305)
		if n := requests.count("sign-subtree"); n != 0 {
			t.Errorf("the follower mirror was asked for %d subtree signatures", n)
		}
		if got := metricsOf(t, s, cosigner); got.syncs != 1 || got.uploaded != 0 || got.errors != 0 {
			t.Errorf("cosigner mirror: got %+v, expected only the sync at the start", got)
		}
		if got := metricsOf(t, s, follower); got.syncs != 7 || got.uploaded != 305 || got.errors != 0 {
			t.Errorf("follower mirror: got %+v, expected a sync at the start and one for each pool", got)
		}

		// While the follower is down, pools are sequenced all the same.
		requests.respond(down)
		tl.grow(10)
		tl.grow(10)
		time.Sleep(2 * period)
		synctest.Wait()
		checkBehind(t, follower)
		tl.checkSynced(cosigner, cosignerFake, 325)
		tl.checkMirror(followerFake, 305)
		requests.respond(nil)
		time.Sleep(time.Minute)
		synctest.Wait()
		tl.checkSynced(follower, followerFake, 325)
	})

	// With no cosigner mirrors, nothing waits for a mirror.
	t.Run("alone", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			keys := newKeys(t)
			fake := newFake(t, keys, "example.com/follower")
			follower := lockstep.NewMirror(fake.Client())
			requests := logRequests(fake)
			requests.respond(down)
			tl := newTestLogWithFollowers(t, "main", keys, nil, []*lockstep.Mirror{follower})
			tl.synchronize(follower)
			tl.grow(10)
			requests.respond(nil)
			time.Sleep(time.Minute)
			synctest.Wait()
			tl.checkSynced(follower, fake, 10)
		})
	})
}

// The mirrors change while the CA is running. TestChangedMirrors checks that the
// synchronizer catches up the new mirrors, keeps the remaining ones current,
// and stops uploading to the removed ones.
func TestChangedMirrors(t *testing.T) {
	bubble(t, func(t *testing.T) {
		keys := newKeys(t)
		fake1, fake2, fake3 := newFake(t, keys, "example.com/mirror1"), newFake(t, keys, "example.com/mirror2"), newFake(t, keys, "example.com/mirror3")
		m1, m2, m3 := lockstep.NewMirror(fake1.Client()), lockstep.NewMirror(fake2.Client()), lockstep.NewMirror(fake3.Client())
		tl := newTestLogWithFollowers(t, "main", keys, []*lockstep.Mirror{m1}, []*lockstep.Mirror{m2})
		s := tl.synchronize(m1, m2)
		// setMirrors replaces the mirrors of the sequencer and of the
		// synchronizer.
		setMirrors := func(cosigners, followers []*lockstep.Mirror) {
			t.Helper()
			if err := tl.logs.SetMirrors(&lockstep.MirrorSet{Cosigners: cosigners, Followers: followers}); err != nil {
				t.Fatal(err)
			}
			tl.mirrors = cosigners
			s.Start(t.Context(), slices.Concat(cosigners, followers))
		}

		tl.grow(10)
		time.Sleep(2 * period)
		synctest.Wait()
		tl.checkSynced(m1, fake1, 10)
		tl.checkSynced(m2, fake2, 10)

		// The first mirror is removed, the second one becomes a cosigner,
		// and a new one is added. add checks that every pool is cosigned by
		// one of the two.
		requests1 := logRequests(fake1)
		setMirrors([]*lockstep.Mirror{m2, m3}, nil)
		synctest.Wait()
		tl.checkSynced(m3, fake3, 10)
		for range 5 {
			tl.grow(2)
		}
		time.Sleep(2 * period)
		synctest.Wait()
		tl.checkSynced(m2, fake2, 20)
		tl.checkSynced(m3, fake3, 20)
		tl.checkMirror(fake1, 10)
		if n := requests1.count(""); n != 0 {
			t.Errorf("got %d requests to the removed mirror", n)
		}
		if got := metricsOf(t, s, m1); got != (syncMetrics{}) {
			t.Errorf("removed mirror: got metrics %+v", got)
		}
		if got := metricsOf(t, s, m2); got.syncs != 2 || got.uploaded != 10 || got.errors != 0 {
			t.Errorf("second mirror: got %+v, expected a sync at the start and one as a follower", got)
		}
		if got := metricsOf(t, s, m3); got.syncs != 1 || got.uploaded != 10 || got.errors != 0 {
			t.Errorf("new mirror: got %+v, expected one sync", got)
		}

		// A mirror that is replaced by another one with the same name starts
		// behind, and keeps the metrics.
		m3b := lockstep.NewMirror(fake3.Client())
		setMirrors([]*lockstep.Mirror{m2}, []*lockstep.Mirror{m3b})
		synctest.Wait()
		tl.checkSynced(m3b, fake3, 20)
		if got := metricsOf(t, s, m3b); got.syncs != 2 || got.uploaded != 10 || got.errors != 0 {
			t.Errorf("replaced mirror: got %+v, expected one more sync", got)
		}

		// A mirror that doesn't respond doesn't hold back a change. If it
		// stays, its sync starts again, and it can be removed.
		hungFake := newFake(t, keys, "example.com/hung")
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		hungRequests := logRequests(hungFake)
		hungRequests.respond(func(endpoint string) (status int) {
			<-release
			return 0
		})
		hung := lockstep.NewMirror(hungFake.Client())
		setMirrors([]*lockstep.Mirror{m2}, []*lockstep.Mirror{m3b, hung})
		synctest.Wait()
		checkBehind(t, hung)
		setMirrors([]*lockstep.Mirror{m2}, []*lockstep.Mirror{m3b, hung})
		synctest.Wait()
		checkBehind(t, hung)
		if n := hungRequests.count(""); n != 2 {
			t.Errorf("got %d requests to the mirror that doesn't respond, expected one for each set", n)
		}
		setMirrors([]*lockstep.Mirror{m2}, []*lockstep.Mirror{m3b})
		tl.grow(5)
		time.Sleep(2 * period)
		synctest.Wait()
		tl.checkSynced(m2, fake2, 25)
		tl.checkSynced(m3b, fake3, 25)
	})
}

func TestNew(t *testing.T) {
	bubble(t, func(t *testing.T) {
		tl := newTestLog(t, "main", newKeys(t))
		logger := slog.New(slog.DiscardHandler)
		for name, c := range map[string]synchronizer.Config{
			"no logger":  {Signer: tl.signer, Backend: tl.backend},
			"no signer":  {Logger: logger, Backend: tl.backend},
			"no backend": {Logger: logger, Signer: tl.signer},
		} {
			if _, err := synchronizer.New(c); err == nil {
				t.Errorf("%s: New returned no error", name)
			}
		}
	})
}
