// Package prune deletes the files in the local directory of an issuer that
// are not needed anymore: the certificates that expired, and the partial tiles
// of the logs.
//
// The layout of the local directory is described in doc/urls.md.
package prune

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/immutable"
	"golang.org/x/mod/sumdb/note"
)

type Config struct {
	// Root is the local directory of the issuer.
	Root *os.Root

	Logger *slog.Logger

	// IssuanceOrigin and EvidenceOrigin are the origins of the logs, and
	// CAVerifier and EvidenceVerifier are the verifiers of the CA cosigner
	// and of the evidence log, which sign their checkpoints.
	IssuanceOrigin   string
	CAVerifier       *torchwood.CosignatureVerifier
	EvidenceOrigin   string
	EvidenceVerifier *torchwood.CosignatureVerifier
}

// Stats is what a run removed.
type Stats struct {
	Files int64
	Dirs  int64
	Bytes int64
}

// Certificates removes the directories of certs/ whose certificates expired.
//
// A directory is named after the notAfter UTC date of its certificates, and is
// removed once that date is before yesterday, so between one and two days
// after the last of them expired. Time is the system clock or the timestamp of
// the issuance log checkpoint, whichever is earlier.
//
// Directories that are not named after a date are ignored. A directory with
// anything but certificate files in it is left in place, and is an error.
func Certificates(ctx context.Context, c *Config) (Stats, error) {
	var st Stats
	_, signed, err := readCheckpoint(c.Root, "issuance/checkpoint", c.IssuanceOrigin, c.CAVerifier)
	if err != nil {
		return st, fmt.Errorf("issuance log: %w", err)
	}
	now := time.Now()
	if signed.Before(now) {
		now = signed
	}
	yesterday := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)

	dates, err := readDirNames(c.Root, "certs")
	if err != nil {
		return st, fmt.Errorf("failed to read certs directory: %w", err)
	}
	var errs []error
	for _, date := range dates {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		day, err := time.Parse(time.DateOnly, date)
		if err != nil || day.Format(time.DateOnly) != date {
			c.Logger.WarnContext(ctx, "ignoring entry of certs that is not a date", "name", date)
			continue
		}
		if !day.Before(yesterday) {
			continue
		}
		name := filepath.Join("certs", date)
		if err := c.removeCerts(ctx, name, &st); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove %s: %w", name, err))
		}
	}
	return st, errors.Join(errs...)
}

// certKinds are the directories of a certs/<date> directory.
var certKinds = []string{"tbs", "standalone", "landmark"}

// removeCerts removes a certs/<date> directory, unless there is anything but
// the directories of certKinds in it.
func (c *Config) removeCerts(ctx context.Context, dir string, st *Stats) error {
	kinds, err := readDirNames(c.Root, dir)
	if err != nil {
		return err
	}
	for _, kind := range kinds {
		if !slices.Contains(certKinds, kind) {
			return fmt.Errorf("unexpected entry %s", filepath.Join(dir, kind))
		}
	}
	for _, kind := range kinds {
		if err := c.removeCertFiles(ctx, filepath.Join(dir, kind), st); err != nil {
			return err
		}
	}
	c.Logger.DebugContext(ctx, "removing dir", "name", dir)
	if err := c.Root.Remove(dir); err != nil {
		return err
	}
	st.Dirs++
	return nil
}

// removeCertFiles removes the directory dir, the certificate files in it, and
// the directories they are grouped in.
func (c *Config) removeCertFiles(ctx context.Context, dir string, st *Stats) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := readDirNames(c.Root, dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := filepath.Join(dir, entry)

		if isGroup(entry) {
			if err := c.removeCertFiles(ctx, name, st); err != nil {
				return err
			}
			continue
		}

		if !isCertFile(entry) && !isTempCertFile(entry) {
			return fmt.Errorf("unexpected entry %s", name)
		}
		i, err := c.Root.Lstat(name)
		if err != nil {
			return err
		}
		if !i.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}

		if err := overrideImmutableCert(c.Root, name); err != nil {
			return fmt.Errorf("failed to override immutable flag for %s: %w", name, err)
		}
		c.Logger.DebugContext(ctx, "removing certificate file", "name", name)
		if err := c.Root.Remove(name); err != nil {
			return err
		}
		st.Files++
		st.Bytes += i.Size()
	}
	c.Logger.DebugContext(ctx, "removing dir", "name", dir)
	if err := c.Root.Remove(dir); err != nil {
		return err
	}
	st.Dirs++
	return nil
}

func overrideImmutableCert(root *os.Root, name string) error {
	// Refuse to make a certificate file mutable if the date of its directory
	// didn't end more than a day ago, which is checked through a *different*
	// mechanism than the one that selected the directory.
	parts := strings.Split(filepath.ToSlash(name), "/")
	if len(parts) < 4 || parts[0] != "certs" {
		return fmt.Errorf("failed to parse certificate path %s", name)
	}
	day, err := time.Parse(time.DateOnly, parts[1])
	if err != nil {
		return fmt.Errorf("failed to parse certificate date %s: %w", parts[1], err)
	}
	if time.Since(day) < 48*time.Hour {
		return fmt.Errorf("certificates of %s expired too recently", parts[1])
	}

	f, err := root.Open(name)
	if err != nil {
		return err
	}
	immutable.Unset(f)
	return f.Close()
}

// isGroup reports whether name is the name of a directory that groups files
// by three digits of their index, like x234.
func isGroup(name string) bool {
	return len(name) == 4 && name[0] == 'x' && isDigits(name[1:])
}

// isCertFile reports whether name is the name of a certificate file, like
// 567-ABCDEFGH.
func isCertFile(name string) bool {
	if len(name) != 12 || name[3] != '-' || !isDigits(name[:3]) {
		return false
	}
	return !strings.ContainsFunc(name[4:], func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '2' || r > '7')
	})
}

// isTempCertFile reports whether name is the temporary name under which a
// certificate file is written, like .567-ABCDEFGH4057926228, which can be
// left behind by a crash.
func isTempCertFile(name string) bool {
	return len(name) > 13 && name[0] == '.' && isCertFile(name[1:13]) && isDigits(name[13:])
}

func isDigits(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// readCheckpoint returns the size of a log, and when its checkpoint was signed
// by verifier.
func readCheckpoint(root *os.Root, name, origin string, verifier *torchwood.CosignatureVerifier) (size int64, signed time.Time, err error) {
	signedCheckpoint, err := root.ReadFile(name)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to read checkpoint: %w", err)
	}
	n, err := note.Open(signedCheckpoint, note.VerifierList(verifier))
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to verify checkpoint: %w", err)
	}
	checkpoint, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to parse checkpoint: %w", err)
	}
	if checkpoint.Origin != origin {
		return 0, time.Time{}, fmt.Errorf("origin mismatch: %q != %q", checkpoint.Origin, origin)
	}
	t, err := torchwood.CosignatureTimestamp(n.Sigs[0])
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to parse signature timestamp: %w", err)
	}
	return checkpoint.N, time.Unix(t, 0), nil
}

// readDirNames returns the sorted names of the entries of the named directory.
//
// It deliberately avoids fs.ReadDir on root.FS(): for directories opened
// through an os.Root, the os package ignores the d_type reported by the
// filesystem and eagerly lstat()s every entry to populate DirEntry.Info. On a
// directory with millions of files, that instantiates a dentry and inode for
// every file on each run, which on ZFS pins enough metadata to starve the ARC.
// Readdirnames never stats, so callers stat only the entries they delete.
func readDirNames(root *os.Root, name string) ([]string, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}
