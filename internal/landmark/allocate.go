package landmark

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/durable"
	"golang.org/x/mod/sumdb/note"
)

type Config struct {
	// Dir is the local directory of the issuer.
	Dir string

	Logger *slog.Logger

	// IssuanceOrigin is the origin of the issuance log. CAVerifier is the
	// verifier of the CA cosigner, which signs the checkpoints of the log.
	IssuanceOrigin string
	CAVerifier     *torchwood.CosignatureVerifier
}

// Allocate brings the landmarks file up to the checkpoint of the issuance
// log, as described at [Sequence.Next], and returns the sequence in the file.
// If the log grew since the latest landmark, Allocate adds a landmark, and
// allocated is true.
//
// Each call that finds new entries allocates a landmark, so the caller
// decides how often landmarks are allocated. Allocate must not be called
// concurrently for the same directory.
//
// Allocate fails if there is no landmarks file, and does not create one.
func Allocate(ctx context.Context, c *Config) (s Sequence, allocated bool, err error) {
	treeSize, signed, err := c.readCheckpoint()
	if err != nil {
		return nil, false, fmt.Errorf("issuance log: %w", err)
	}
	name := filepath.Join(c.Dir, "landmarks")
	// The file is created with the logs. If it is missing, the landmarks of
	// the log are lost, and Allocate must not start over from landmark zero.
	old, err := os.ReadFile(name)
	if err != nil {
		return nil, false, fmt.Errorf("failed to read landmarks: %w", err)
	}
	s, err = Parse(old)
	if err != nil {
		return nil, false, err
	}

	next, err := s.Next(treeSize, signed)
	if err != nil {
		return nil, false, err
	}
	if b := next.Bytes(); !bytes.Equal(b, old) {
		if err := durable.WriteFile(name, b, 0o644); err != nil {
			return nil, false, fmt.Errorf("failed to write landmarks: %w", err)
		}
	}
	logger := c.Logger.With("tree_size", treeSize, "checkpoint_time", signed, "active_landmarks", len(next)-1)
	allocated = next[0].Number != s[0].Number
	if allocated {
		logger.InfoContext(ctx, "allocated landmark", "number", next[0].Number, "expiry", next[0].Expiry)
	} else {
		logger.InfoContext(ctx, "no entries since the latest landmark", "number", next[0].Number)
	}
	return next, allocated, nil
}

// readCheckpoint returns the size of the issuance log, and when the CA
// cosigner signed its checkpoint.
func (c *Config) readCheckpoint() (size int64, signed time.Time, err error) {
	signedCheckpoint, err := os.ReadFile(filepath.Join(c.Dir, "issuance", "checkpoint"))
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to read checkpoint: %w", err)
	}
	n, err := note.Open(signedCheckpoint, note.VerifierList(c.CAVerifier))
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to verify checkpoint: %w", err)
	}
	checkpoint, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to parse checkpoint: %w", err)
	}
	if checkpoint.Origin != c.IssuanceOrigin {
		return 0, time.Time{}, fmt.Errorf("origin mismatch: %q != %q", checkpoint.Origin, c.IssuanceOrigin)
	}
	t, err := torchwood.CosignatureTimestamp(n.Sigs[0])
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to parse signature timestamp: %w", err)
	}
	return checkpoint.N, time.Unix(t, 0), nil
}
