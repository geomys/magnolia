package ca_test

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/landmark"
	"geomys.org/magnolia/internal/mtc"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// landmarkConfig returns the configuration of the landmarker for the local
// directory of the issuer.
func (rt *readPathTest) landmarkConfig() *landmark.Config {
	return &landmark.Config{
		Dir:            rt.dir,
		Logger:         slog.New(slog.NewTextHandler(rt.t.Output(), &slog.HandlerOptions{Level: slog.LevelWarn})),
		IssuanceOrigin: testIssuanceOrigin,
		CAVerifier:     rt.caVerifier,
	}
}

// allocate runs the landmarker on the local directory of the issuer, and
// returns the landmark sequence, and whether the run allocated a landmark.
func (rt *readPathTest) allocate() (s landmark.Sequence, allocated bool) {
	rt.t.Helper()
	s, allocated, err := landmark.Allocate(rt.t.Context(), rt.landmarkConfig())
	if err != nil {
		rt.t.Fatal(err)
	}
	return s, allocated
}

// checkpoint returns the tree of the checkpoint of the issuance log, and when
// the CA signed it.
func (rt *readPathTest) checkpoint() (tlog.Tree, time.Time) {
	rt.t.Helper()
	n, err := note.Open(rt.readFile("issuance/checkpoint"), note.VerifierList(rt.caVerifier))
	if err != nil {
		rt.t.Fatal(err)
	}
	checkpoint, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		rt.t.Fatal(err)
	}
	signed, err := torchwood.CosignatureTimestamp(n.Sigs[0])
	if err != nil {
		rt.t.Fatal(err)
	}
	return checkpoint.Tree, time.Unix(signed, 0)
}

func TestLandmarker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Empty pools are sequenced too, and the test runs for days.
		const period = 12 * time.Hour
		rt := newReadPathTestWithPeriod(t, period)
		landmarks := func() string {
			t.Helper()
			return strings.ReplaceAll(strings.TrimSuffix(string(rt.readFile("landmarks")), "\n"), "\n", " / ")
		}
		// expiry returns the expiration time of a landmark allocated for the
		// current checkpoint.
		expiry := func() int64 {
			t.Helper()
			_, signed := rt.checkpoint()
			if age := time.Since(signed); age < 0 || age > period {
				t.Fatalf("the checkpoint was signed %v ago", age)
			}
			return signed.Add(mtc.ValidityPeriod).Unix()
		}

		// The issuer is created with landmark zero alone. The first run
		// allocates a landmark for the null entry and the first certificate.
		if got, want := landmarks(), "0 / 0 0"; got != want {
			t.Fatalf("landmarks are %s, want %s", got, want)
		}
		rt.issue("first.example")
		rt.allocate()
		first := expiry()
		if got, want := landmarks(), fmt.Sprintf("1 / 2 %d / 0 0", first); got != want {
			t.Errorf("landmarks are %s, want %s", got, want)
		}

		// A run with no new entries doesn't allocate a landmark, however old
		// the latest is.
		time.Sleep(3 * period)
		synctest.Wait()
		if _, allocated := rt.allocate(); allocated {
			t.Error("a run with no new entries allocated a landmark")
		}
		if got, want := landmarks(), fmt.Sprintf("1 / 2 %d / 0 0", first); got != want {
			t.Errorf("landmarks are %s, want %s", got, want)
		}

		// Every run with new entries allocates a landmark, which expires a
		// validity period after the checkpoint was signed.
		rt.issue("second.example")
		rt.issue("third.example")
		rt.allocate()
		second := expiry()
		rt.issue("fourth.example")
		s, allocated := rt.allocate()
		if !allocated {
			t.Error("a run with new entries allocated no landmark")
		}
		third := expiry()
		if first >= second || second >= third {
			t.Errorf("landmarks expire at %d, %d, and %d", first, second, third)
		}
		want := fmt.Sprintf("3 / 5 %d / 4 %d / 2 %d / 0 0", third, second, first)
		if got := landmarks(); got != want {
			t.Errorf("landmarks are %s, want %s", got, want)
		}
		if string(s.Bytes()) != string(rt.readFile("landmarks")) {
			t.Errorf("Allocate returned %q", s.Bytes())
		}

		// A run fails, and leaves the file alone, if the checkpoint is not
		// signed by the CA or if the log is behind the landmarks.
		c := rt.landmarkConfig()
		c.CAVerifier = rt.evidenceVerifier
		if _, _, err := landmark.Allocate(t.Context(), c); err == nil {
			t.Error("the landmarker accepted a checkpoint not signed by the CA")
		}
		c = rt.landmarkConfig()
		c.IssuanceOrigin = testEvidenceOrigin
		if _, _, err := landmark.Allocate(t.Context(), c); err == nil {
			t.Error("the landmarker accepted a checkpoint of another log")
		}
		rt.writeFile("landmarks", fmt.Appendf(nil, "4\n6 %d\n5 %d\n", third, third))
		if _, _, err := landmark.Allocate(t.Context(), rt.landmarkConfig()); err == nil {
			t.Error("the landmarker accepted a log smaller than its latest landmark")
		}
		if got, want := landmarks(), fmt.Sprintf("4 / 6 %d / 5 %d", third, third); got != want {
			t.Errorf("landmarks are %s, want %s", got, want)
		}
		rt.writeFile("landmarks", []byte("4\n"))
		if _, _, err := landmark.Allocate(t.Context(), rt.landmarkConfig()); err == nil {
			t.Error("the landmarker accepted a malformed landmarks file")
		}

		// A run fails if the file is missing, and doesn't start over from
		// landmark zero.
		if err := os.Remove(filepath.Join(rt.dir, "landmarks")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := landmark.Allocate(t.Context(), rt.landmarkConfig()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the landmarker ran without a landmarks file: %v", err)
		}
		if _, err := os.Stat(filepath.Join(rt.dir, "landmarks")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the landmarker created a landmarks file: %v", err)
		}
		rt.writeFile("landmarks", s.Bytes())

		// A run drops the expired landmarks, except for the newest, even if
		// there are no new entries. The third landmark expires a period after
		// the second, so the CA signs a checkpoint between the two.
		time.Sleep(time.Until(time.Unix(second, 0)) + period)
		synctest.Wait()
		rt.allocate()
		if got, want := landmarks(), fmt.Sprintf("3 / 5 %d / 4 %d", third, second); got != want {
			t.Errorf("landmarks are %s, want %s", got, want)
		}
		time.Sleep(mtc.ValidityPeriod)
		synctest.Wait()
		rt.allocate()
		if got, want := landmarks(), fmt.Sprintf("3 / 5 %d", third); got != want {
			t.Errorf("landmarks are %s, want %s", got, want)
		}

		// The sequence carries on from the latest landmark.
		rt.issue("fifth.example")
		rt.allocate()
		if got, want := landmarks(), fmt.Sprintf("4 / 6 %d / 5 %d", expiry(), third); got != want {
			t.Errorf("landmarks are %s, want %s", got, want)
		}

		// No temporary files are left in the local directory.
		entries, err := os.ReadDir(rt.dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				t.Errorf("unexpected file %s", e.Name())
			}
		}
	})
}
