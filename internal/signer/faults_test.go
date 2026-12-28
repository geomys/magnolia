package signer_test

import (
	"flag"
	"fmt"
	"strings"
	"testing"

	"geomys.org/magnolia/internal/signer"
	"geomys.org/magnolia/internal/signer/simdisk"
)

var allFaultPairs = flag.Bool("all-fault-pairs", false, "make TestEveryFault inject every pair of faults, which takes a few minutes")

// TestEveryFault runs the same short script many times, each time with a
// different fault, until there is one for every operation on the disk.
//
// After recovering from the first fault, it injects a second one, at every
// operation of the recovery and of the next update. By default, it only goes
// through some of the pairs.
//
// The power is cut again at the end of every run, losing all the changes that
// were not synced, and then the logs are extended. If the signer signed
// anything that was not durable, this makes it sign a split view.
func TestEveryFault(t *testing.T) {
	kinds := []string{"fail", "cut-before", "cut-after"}
	for _, first := range kinds {
		for _, second := range append(kinds, "") {
			for _, seed := range []uint64{0, 1, 2} {
				name := fmt.Sprintf("%s,%s,seed=%d", first, second, seed)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					stride := 1
					if second != "" && !*allFaultPairs {
						stride = 29
					}
					runs := 0
					for i := 1; ; i++ {
						happened := false
						for j := 1 + i%stride; ; j += stride {
							var both bool
							happened, both = runFaults(t, first, i, second, j, seed)
							runs++
							if t.Failed() {
								return
							}
							if !both {
								break
							}
						}
						if !happened {
							break
						}
					}
					if runs < 10 {
						t.Errorf("only %d runs", runs)
					}
				})
			}
		}
	}
}

// runFaults reports whether the first fault and both faults happened.
func runFaults(t *testing.T, first string, i int, second string, j int, seed uint64) (one, both bool) {
	w := newWorld(t, seed)
	defer w.disk.Remove()
	defer w.stop()
	var steps []string
	run := func(format string, args ...any) {
		if t.Failed() {
			return
		}
		got, err := w.step(fmt.Sprintf(format, args...))
		steps = append(steps, got)
		if err != nil {
			t.Errorf("%v\n%s", err, strings.Join(steps, "\n"))
		}
	}
	// Extend the logs and sign them, recovering from any faults. The size is
	// relative to the heads, which depend on whether the update was applied.
	extend := func(n int64, fork string) {
		for range 4 {
			heads := [2]tree{w.head("issuance"), w.head("evidence")}
			run("update issuance=%d%s evidence=%d", heads[0].n+n, fork, heads[1].n+n)
			run("checkpoint ca issuance")
			run("checkpoint evidence evidence")
			run("subtree ca issuance 0 1")
			run("crl ca crl")
			if !w.broken && !w.disk.Off() {
				return
			}
			for tries := 0; w.s == nil || w.broken || w.disk.Off(); tries++ {
				if tries > 3 {
					t.Errorf("signer doesn't start\n%s", strings.Join(steps, "\n"))
				}
				if t.Failed() {
					return
				}
				if w.disk.Off() {
					run("power-cut %d", seed)
				} else {
					run("restart")
				}
			}
			run("checkpoint ca issuance")
		}
		t.Errorf("signer doesn't recover\n%s", strings.Join(steps, "\n"))
	}
	extend(3, "")
	run("%s %d any any", first, i)
	extend(2, "")
	one = w.fault == ""
	if one && second != "" {
		run("%s %d any any", second, j)
		if first == "fail" {
			run("restart")
		} else {
			run("power-cut %d", seed)
		}
		for tries := 0; tries < 3 && !t.Failed() && (w.s == nil || w.disk.Off()); tries++ {
			if w.disk.Off() {
				run("power-cut %d", seed)
			} else {
				run("restart")
			}
		}
		extend(1, "")
		both = w.fault == ""
	}
	w.disk.SetHook(nil)
	run("power-cut 0")
	run("checkpoint ca issuance -> ok")
	extend(5, "")
	return one, both
}

// TestFaultAfterFailedCommit fails the last sync of a commit, which leaves a
// valid journal on disk, but not in the page cache. Then, it cuts the power at
// every operation of the restart. The database is damaged only if some sectors of
// the journal survive and others don't, so it tries many seeds.
func TestFaultAfterFailedCommit(t *testing.T) {
	for seed := uint64(2); seed < 32; seed++ {
		t.Run(fmt.Sprint("seed=", seed), func(t *testing.T) {
			t.Parallel()
			for i, happened := 1, true; happened; i++ {
				w := newWorld(t, seed)
				run := func(step string) {
					if _, err := w.step(step); err != nil {
						t.Fatalf("cut %d: %s: %v", i, step, err)
					}
				}
				run("update issuance=9 evidence=12 -> ok")
				run("fail 3 sync journal")
				run("update issuance=20 evidence=30 -> error")
				run(fmt.Sprintf("cut-before %d any any", i))
				run("restart")
				if happened = w.disk.Off(); happened {
					run(fmt.Sprintf("power-cut %d", seed))
				}
				run("checkpoint ca issuance -> ok")
				w.stop()
				w.disk.Remove()
				if !happened && i < 10 {
					t.Errorf("only %d cuts", i-1)
				}
			}
		})
	}
}

// TestCreateFaults injects a fault at every operation of [signer.Create]. The
// database must either be missing, so that it can be created again, or work.
func TestCreateFaults(t *testing.T) {
	for _, fault := range []simdisk.Fault{simdisk.Error, simdisk.CutBefore, simdisk.CutAfter} {
		for _, seed := range []uint64{0, 1, 2, 3} {
			for i, happened := 0, true; happened; i++ {
				happened = false
				disk := simdisk.New(seed)
				path := disk.Path("signer.db")
				disk.SetHook(func(op simdisk.Op) simdisk.Fault {
					if op.N != i {
						return simdisk.None
					}
					happened = true
					return fault
				})
				createErr := signer.Create(path)
				disk.SetHook(nil)
				if disk.Off() {
					disk.PowerCut()
				}
				s, err := signer.Open(path, nil)
				if err != nil {
					if createErr == nil {
						t.Errorf("fault %v at %d, seed %d: Create succeeded, but Open failed: %v", fault, i, seed, err)
					}
					if err := signer.Create(path); err != nil {
						t.Errorf("fault %v at %d, seed %d: couldn't create the database again: %v", fault, i, seed, err)
					}
					if s, err = signer.Open(path, nil); err != nil {
						t.Fatal(err)
					}
				}
				if heads, err := s.Heads(); err != nil || len(heads) != 0 {
					t.Errorf("fault %v at %d, seed %d: got heads %v, %v", fault, i, seed, heads, err)
				}
				s.Close()
				disk.Remove()
			}
		}
	}
}
