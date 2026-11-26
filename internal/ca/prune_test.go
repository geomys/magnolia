package ca_test

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"geomys.org/magnolia/internal/prune"
)

// prune runs every kind of pruning on the local directory of the issuer, and
// returns what they removed in total.
func (rt *readPathTest) prune() prune.Stats {
	rt.t.Helper()
	root, err := os.OpenRoot(rt.dir)
	if err != nil {
		rt.t.Fatal(err)
	}
	defer root.Close()
	c := &prune.Config{
		Root:             root,
		Logger:           slog.New(slog.NewTextHandler(rt.t.Output(), &slog.HandlerOptions{Level: slog.LevelWarn})),
		IssuanceOrigin:   testIssuanceOrigin,
		CAVerifier:       rt.caVerifier,
		EvidenceOrigin:   testEvidenceOrigin,
		EvidenceVerifier: rt.evidenceVerifier,
	}
	var total prune.Stats
	for _, f := range []func(context.Context, *prune.Config) (prune.Stats, error){
		prune.Certificates, prune.IssuancePartials, prune.EvidencePartials,
	} {
		st, err := f(rt.t.Context(), c)
		if err != nil {
			rt.t.Fatal(err)
		}
		total.Files += st.Files
		total.Dirs += st.Dirs
		total.Bytes += st.Bytes
	}
	return total
}

func TestPrune(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Empty pools are sequenced too, and the test runs for days.
		const period = 12 * time.Hour
		rt := newReadPathTestWithPeriod(t, period)
		old := rt.issue("old.example")
		time.Sleep(4 * 24 * time.Hour)
		recent := rt.issue("recent.example")

		// The certificate URL has the notAfter date of the certificate.
		date := old[len(testReadPrefix+"/certificate/1/"):][:len(time.DateOnly)]
		if strings.Contains(recent, date) {
			t.Fatalf("certificates expire on the same day: %s and %s", old, recent)
		}
		expiry, err := time.Parse(time.DateOnly, date)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(rt.dir, "certs", date)

		// The day after the certificate expired, its files are still there.
		time.Sleep(time.Until(expiry.Add(47 * time.Hour)))
		synctest.Wait()
		if st := rt.prune(); st != (prune.Stats{}) {
			t.Errorf("removed %+v the day after the certificate expired", st)
		}
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("certs/%s was removed: %v", date, err)
		}

		// Two days after, once there is a checkpoint that says so, they are
		// gone.
		time.Sleep(time.Until(expiry.Add(48*time.Hour + 2*period)))
		synctest.Wait()
		if st := rt.prune(); st.Files != 2 {
			t.Errorf("removed %+v, want the two files of the certificate", st)
		}
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("certs/%s was not removed: %v", date, err)
		}

		// The certificate that didn't expire is still served.
		_, body := rt.get(200, recent)
		if err := rt.lint.Lint(decodeChain(t, body, "CERTIFICATE")[0]); err != nil {
			t.Error(err)
		}

		// Issuance carries on.
		rt.get(200, rt.issue("new.example"))
		if st := rt.prune(); st != (prune.Stats{}) {
			t.Errorf("removed %+v with nothing to remove", st)
		}
	})
}
