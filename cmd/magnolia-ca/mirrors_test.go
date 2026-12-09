package main

import (
	"crypto/mldsa"
	"log/slog"
	"testing"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/cosigners"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/mtc"
	"github.com/prometheus/client_golang/prometheus"
)

func testMirror(t *testing.T, id string) cosigners.Mirror {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	v, err := torchwood.NewCosignatureVerifierFromKey("oid/1.3.6.1.4.1."+id, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return cosigners.Mirror{
		ID:               mtc.MustParseTrustAnchorID(id),
		Verifier:         v,
		SubmissionPrefix: "https://" + id + ".mirror.example",
	}
}

// gauges returns the values of the metrics of the registry: the mirrors with
// each role, the conflicts, and the missing cosigners.
func gauges(t *testing.T, r *mirrorRegistry) (cosigners, followers, conflicts, missing float64) {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(r.Metrics()...)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			v := m.GetGauge().GetValue()
			switch {
			case f.GetName() == "mirror_conflicts":
				conflicts = v
			case f.GetName() == "cosigner_mirrors_missing":
				missing = v
			case f.GetName() == "mirrors" && m.GetLabel()[0].GetValue() == "cosigner":
				cosigners = v
			case f.GetName() == "mirrors" && m.GetLabel()[0].GetValue() == "follower":
				followers = v
			default:
				t.Errorf("unexpected metric %s", f.GetName())
			}
		}
	}
	return
}

func TestMirrorRegistry(t *testing.T) {
	r := newMirrorRegistry(slog.New(slog.DiscardHandler), nil)
	m1, m2, m3 := testMirror(t, "66252.99999.1"), testMirror(t, "66252.99999.2"), testMirror(t, "66252.99999.3")
	check := func(m *lockstep.Mirror, want cosigners.Mirror) {
		t.Helper()
		if got := m.Client().Verifier().String(); got != want.Verifier.String() {
			t.Errorf("got mirror %s, want %s", got, want.Verifier)
		}
		if _, behind := m.Behind(); !behind {
			t.Errorf("mirror %s is not behind", want.Verifier.Name())
		}
	}

	first := r.set(&cosigners.Selection{
		Cosigners: []cosigners.Mirror{m1},
		Followers: []cosigners.Mirror{m2},
		Missing:   []mtc.TrustAnchorID{m3.ID},
	})
	if len(first.Cosigners) != 1 || len(first.Followers) != 1 {
		t.Fatalf("got %d cosigners and %d followers", len(first.Cosigners), len(first.Followers))
	}
	check(first.Cosigners[0], m1)
	check(first.Followers[0], m2)
	if c, f, conflicts, missing := gauges(t, r); c != 1 || f != 1 || conflicts != 0 || missing != 1 {
		t.Errorf("got metrics %v %v %v %v", c, f, conflicts, missing)
	}

	// A mirror that stays keeps its state, whatever its role.
	first.Followers[0].Synced(10)
	second := r.set(&cosigners.Selection{
		Cosigners: []cosigners.Mirror{m2, m3},
		Conflicts: []mtc.TrustAnchorID{m1.ID},
	})
	if len(second.Cosigners) != 2 || len(second.Followers) != 0 {
		t.Fatalf("got %d cosigners and %d followers", len(second.Cosigners), len(second.Followers))
	}
	if second.Cosigners[0] != first.Followers[0] {
		t.Error("a mirror that changed role was replaced")
	}
	if size, behind := second.Cosigners[0].Behind(); behind || size != 10 {
		t.Errorf("a mirror that changed role is at size %d (behind: %v)", size, behind)
	}
	check(second.Cosigners[1], m3)
	if c, f, conflicts, missing := gauges(t, r); c != 2 || f != 0 || conflicts != 1 || missing != 0 {
		t.Errorf("got metrics %v %v %v %v", c, f, conflicts, missing)
	}
	if len(first.Cosigners) != 1 || len(first.Followers) != 1 {
		t.Error("the previous set was modified")
	}

	// A mirror that comes back, or that changes key or submission prefix,
	// starts over.
	moved := m2
	moved.SubmissionPrefix = "https://moved.mirror.example"
	rotated := testMirror(t, "66252.99999.3")
	rotated.SubmissionPrefix = m3.SubmissionPrefix
	third := r.set(&cosigners.Selection{
		Cosigners: []cosigners.Mirror{m1},
		Followers: []cosigners.Mirror{moved, rotated},
	})
	if len(third.Cosigners) != 1 || len(third.Followers) != 2 {
		t.Fatalf("got %d cosigners and %d followers", len(third.Cosigners), len(third.Followers))
	}
	if third.Cosigners[0] == first.Cosigners[0] {
		t.Error("a mirror that was removed and added back was not replaced")
	}
	if third.Followers[0] == second.Cosigners[0] {
		t.Error("a mirror with a new submission prefix was not replaced")
	}
	if third.Followers[1] == second.Cosigners[1] {
		t.Error("a mirror with a new key was not replaced")
	}
	check(third.Cosigners[0], m1)
	check(third.Followers[0], moved)
	check(third.Followers[1], rotated)

	// A selection with no mirrors is an empty set.
	if empty := r.set(&cosigners.Selection{}); empty == nil || len(empty.Cosigners) != 0 || len(empty.Followers) != 0 {
		t.Errorf("got %+v for an empty selection", empty)
	}
}
