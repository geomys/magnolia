package prune_test

import (
	"crypto/mldsa"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/prune"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	testIssuanceOrigin = "oid/1.3.6.1.4.1.66252.99999.1.0.1"
	testEvidenceOrigin = "magnolia.test/evidence"
)

// testDir is the local directory of an issuer, filled in by the test.
type testDir struct {
	t        *testing.T
	dir      string
	config   *prune.Config
	ca       *torchwood.CosignatureSigner
	evidence *torchwood.CosignatureSigner
}

// newTestDir returns an empty local directory. Its logs have no checkpoints.
func newTestDir(t *testing.T) *testDir {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	d := &testDir{
		t: t, dir: dir,
		ca:       newTestSigner(t, "oid/1.3.6.1.4.1.66252.99999.1"),
		evidence: newTestSigner(t, testEvidenceOrigin),
	}
	d.config = &prune.Config{
		Root:             root,
		Logger:           slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelError})),
		IssuanceOrigin:   testIssuanceOrigin,
		CAVerifier:       d.ca.Verifier(),
		EvidenceOrigin:   testEvidenceOrigin,
		EvidenceVerifier: d.evidence.Verifier(),
	}
	return d
}

func newTestSigner(t *testing.T, name string) *torchwood.CosignatureSigner {
	t.Helper()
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

// sign writes the checkpoint of the issuance log, signed now by the CA
// cosigner, for a tree of the given size.
func (d *testDir) sign(size int64) {
	d.t.Helper()
	d.signLog("issuance", testIssuanceOrigin, d.ca, size)
}

func (d *testDir) signLog(log, origin string, signer note.Signer, size int64) {
	d.t.Helper()
	checkpoint := torchwood.Checkpoint{Origin: origin, Tree: tlog.Tree{N: size}}
	signed, err := note.Sign(&note.Note{Text: checkpoint.String()}, signer)
	if err != nil {
		d.t.Fatal(err)
	}
	path := filepath.Join(d.dir, log, "checkpoint")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(path, signed, 0o644); err != nil {
		d.t.Fatal(err)
	}
}

// write creates the named files, read-only like the ones of magnolia-ca, and
// the named directories, which have a trailing slash.
func (d *testDir) write(names ...string) {
	d.t.Helper()
	for _, name := range names {
		path := filepath.Join(d.dir, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(path, 0o755); err != nil {
				d.t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			d.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("contents"), 0o444); err != nil {
			d.t.Fatal(err)
		}
	}
}

// files returns the files and the empty directories in the local directory,
// except for the checkpoints. Directories have a trailing slash.
func (d *testDir) files() []string {
	d.t.Helper()
	var names []string
	err := filepath.WalkDir(d.dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(d.dir, path)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		if e.IsDir() {
			entries, err := os.ReadDir(path)
			if err != nil {
				return err
			}
			if len(entries) == 0 {
				names = append(names, name+"/")
			}
			return nil
		}
		if !strings.HasSuffix(name, "/checkpoint") {
			names = append(names, name)
		}
		return nil
	})
	if err != nil {
		d.t.Fatal(err)
	}
	return names
}

// expect fails the test if the local directory doesn't hold exactly the named
// files and empty directories.
func (d *testDir) expect(want ...string) {
	d.t.Helper()
	got := d.files()
	slices.Sort(want)
	for _, name := range got {
		if !slices.Contains(want, name) {
			d.t.Errorf("%s was not removed", name)
		}
	}
	for _, name := range want {
		if !slices.Contains(got, name) {
			d.t.Errorf("%s was removed", name)
		}
	}
}

// sleepUntil sleeps until the given time of the given day of January 2000,
// the month in which synctest bubbles start.
func sleepUntil(day int, clock time.Duration) {
	time.Sleep(time.Until(time.Date(2000, 1, day, 0, 0, 0, 0, time.UTC).Add(clock)))
}

func TestCertificates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newTestDir(t)
		sleepUntil(10, 12*time.Hour)
		d.sign(2_000_000)
		kept := []string{
			// Certificates that expired less than a day before today.
			"certs/2000-01-09/001-AAAAAAAA",
			"certs/2000-01-09/tbs/001-BBBBBBBB",
			"certs/2000-01-10/002-AAAAAAAA",
			"certs/2000-01-17/x001/x234/567-AAAAAAAA",
			// Not dates.
			"certs/lost+found/001-AAAAAAAA",
			"certs/2000-1-07/001-AAAAAAAA",
			"certs/20000107/001-AAAAAAAA",
			"certs/2000-01-07.bak/001-AAAAAAAA",
			"certs/2000-01-07x",
			// Not certificates.
			"subtrees/001-2",
			"issuance/tile/0/000.p/1",
		}
		d.write(kept...)
		d.write(
			"certs/2000-01-08/001-AAAAAAAA",
			"certs/2000-01-07/001-AAAAAAAA",
			"certs/2000-01-07/001-BBBBBBBB",
			"certs/2000-01-07/x001/000-CCCCCCCC",
			"certs/2000-01-07/x001/x234/567-DDDDDDDD",
			"certs/2000-01-07/x001/x234/.567-DDDDDDDD4057926228",
			// Certificates split in a file for the TBSCertificate and one for
			// each proof.
			"certs/2000-01-07/tbs/002-EEEEEEEE",
			"certs/2000-01-07/tbs/x001/x234/568-FFFFFFFF",
			"certs/2000-01-07/standalone/002-EEEEEEEE",
			"certs/2000-01-07/standalone/x001/x234/568-FFFFFFFF",
			"certs/2000-01-07/landmark/x001/x234/568-FFFFFFFF",
			"certs/1999-12-31/tbs/001-22227777",
		)

		st, err := prune.Certificates(t.Context(), d.config)
		if err != nil {
			t.Fatal(err)
		}
		d.expect(kept...)
		if st.Files != 12 || st.Dirs != 15 || st.Bytes != 12*int64(len("contents")) {
			t.Errorf("removed %+v", st)
		}

		// There is nothing left to remove.
		st, err = prune.Certificates(t.Context(), d.config)
		if err != nil {
			t.Fatal(err)
		}
		d.expect(kept...)
		if st != (prune.Stats{}) {
			t.Errorf("removed %+v", st)
		}
	})
}

func TestCertificatesUnexpected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newTestDir(t)
		sleepUntil(10, 12*time.Hour)
		d.sign(2_000_000)
		kept := []string{
			// Entries are removed in order until the unexpected one.
			"certs/2000-01-03/tiles/001-AAAAAAAA",
			"certs/2000-01-04/README",
			"certs/2000-01-04/x001/000-AAAAAAAA",
			"certs/2000-01-05/x001/README",
			"certs/2000-01-05/x001/x234/567-AAAAAAAA",
			"certs/2000-01-06/001-aaaaaaaa",
			"certs/2000-01-06/002-AAAAAAAA",
			"certs/2000-01-07/001-AAAAAAA",
			"certs/2000-01-07/x01/001-AAAAAAAA",
			"certs/2000-01-08/.001-AAAAAAAA.swp",
			// The directories of split certificates are only expected in the
			// directory of a date.
			"certs/1999-12-31/x001/tbs/001-AAAAAAAA",
		}
		d.write(kept...)
		d.write(
			"certs/2000-01-02/001-AAAAAAAA",
			"certs/2000-01-03/001-AAAAAAAA",
			"certs/2000-01-03/tbs/001-AAAAAAAA",
			"certs/2000-01-04/001-AAAAAAAA",
			"certs/2000-01-05/001-AAAAAAAA",
			"certs/2000-01-05/x001/000-AAAAAAAA",
			"certs/1999-12-31/001-AAAAAAAA",
		)
		// A directory where a file should be.
		if err := os.MkdirAll(filepath.Join(d.dir, "certs/2000-01-01/001-AAAAAAAA"), 0o755); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, "certs/2000-01-01/001-AAAAAAAA/")

		_, err := prune.Certificates(t.Context(), d.config)
		if err == nil {
			t.Fatal("unexpected entries are not an error")
		}
		for _, date := range []string{"1999-12-31", "2000-01-01", "2000-01-03", "2000-01-04",
			"2000-01-05", "2000-01-06", "2000-01-07", "2000-01-08"} {
			if !strings.Contains(err.Error(), "certs/"+date) {
				t.Errorf("error doesn't mention %s: %v", date, err)
			}
		}
		if strings.Contains(err.Error(), "certs/2000-01-02") {
			t.Errorf("error mentions 2000-01-02: %v", err)
		}
		d.expect(kept...)
	})
}

func TestCertificatesMissing(t *testing.T) {
	// A local directory without certs is not one that was pruned.
	d := newTestDir(t)
	d.sign(2)
	if _, err := prune.Certificates(t.Context(), d.config); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing certs: %v", err)
	}
}

func TestCertificatesClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newTestDir(t)
		files := []string{"certs/2000-01-05/001-AAAAAAAA"}
		d.write(files...)

		// Without a checkpoint, there is no telling the time.
		if _, err := prune.Certificates(t.Context(), d.config); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("missing checkpoint: %v", err)
		}
		d.sign(2)
		sleepUntil(20, 0)
		d.expect(files...)

		// The checkpoint is from before the certificates expired, so they are
		// kept, however much later it is.
		st, err := prune.Certificates(t.Context(), d.config)
		if err != nil {
			t.Fatal(err)
		}
		if st != (prune.Stats{}) {
			t.Errorf("removed %+v", st)
		}
		d.expect(files...)

		// A checkpoint from the wrong log, or signed by the wrong key, is not
		// one to go by.
		d.signLog("issuance", testEvidenceOrigin, d.ca, 2)
		if _, err := prune.Certificates(t.Context(), d.config); err == nil {
			t.Error("checkpoint of the wrong log is not an error")
		}
		d.signLog("issuance", testIssuanceOrigin, newTestSigner(t, d.ca.Name()), 2)
		if _, err := prune.Certificates(t.Context(), d.config); err == nil {
			t.Error("checkpoint signed by the wrong key is not an error")
		}
		d.expect(files...)

		d.sign(2)
		if _, err := prune.Certificates(t.Context(), d.config); err != nil {
			t.Fatal(err)
		}
		d.expect("certs/")
	})
}

func TestPartials(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newTestDir(t)
		// The tree has 1001 full tiles of entries, and a partial one.
		d.sign(1001*256 + 100)
		d.signLog("evidence", testEvidenceOrigin, d.evidence, 256+100)
		kept := []string{
			"issuance/tile/0/000",
			"issuance/tile/0/001",
			"issuance/tile/0/x001/000",
			"issuance/tile/entries/000",
			"issuance/tile/1/000",
			// Partial tiles without a full tile.
			"issuance/tile/0/002.p/7",
			"issuance/tile/1/003.p/233",
			"issuance/tile/2/000.p/3",
			"issuance/tile/entries/x001/001.p/100",
			// A full tile past the size of the tree.
			"issuance/tile/0/x001/001",
			"issuance/tile/0/x001/001.p/100",
			// The other log, which is smaller.
			"evidence/tile/0/000",
			"evidence/tile/0/000.p/5",
			"evidence/tile/0/001",
			"evidence/tile/0/001.p/100",
			// Not tiles.
			"subtrees/001-2",
			"certs/2000-01-01/001-AAAAAAAA",
		}
		d.write(kept...)
		d.write(
			"issuance/tile/0/000.p/1",
			"issuance/tile/0/000.p/255",
			"issuance/tile/0/001.p/3",
			"issuance/tile/0/x001/000.p/9",
			"issuance/tile/entries/000.p/1",
			"issuance/tile/1/000.p/1",
		)

		st, err := prune.IssuancePartials(t.Context(), d.config)
		if err != nil {
			t.Fatal(err)
		}
		d.expect(kept...)
		if st.Files != 6 || st.Dirs != 5 {
			t.Errorf("removed %+v", st)
		}

		st, err = prune.EvidencePartials(t.Context(), d.config)
		if err != nil {
			t.Fatal(err)
		}
		if st.Files != 1 || st.Dirs != 1 {
			t.Errorf("removed %+v", st)
		}
		kept = slices.DeleteFunc(kept, func(name string) bool { return name == "evidence/tile/0/000.p/5" })
		d.expect(kept...)

		// A full tile where a partial one should be is not removed.
		d.write("issuance/tile/0/001.p/256")
		if _, err := prune.IssuancePartials(t.Context(), d.config); err == nil {
			t.Error("full tile in a partial tile directory is not an error")
		}
		d.expect(append(kept, "issuance/tile/0/001.p/256")...)
	})
}
