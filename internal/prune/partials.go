package prune

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/immutable"
)

// IssuancePartials removes the partial tiles of the issuance log for which
// there is a full tile, as allowed by c2sp.org/tlog-tiles.
func IssuancePartials(ctx context.Context, c *Config) (Stats, error) {
	return c.removePartials(ctx, "issuance", c.IssuanceOrigin, c.CAVerifier)
}

// EvidencePartials removes the partial tiles of the evidence log for which
// there is a full tile, as allowed by c2sp.org/tlog-tiles.
func EvidencePartials(ctx context.Context, c *Config) (Stats, error) {
	return c.removePartials(ctx, "evidence", c.EvidenceOrigin, c.EvidenceVerifier)
}

func (c *Config) removePartials(ctx context.Context, log, origin string, verifier *torchwood.CosignatureVerifier) (Stats, error) {
	var st Stats
	root, err := c.Root.OpenRoot(log)
	if err != nil {
		return st, err
	}
	defer root.Close()
	size, _, err := readCheckpoint(root, "checkpoint", origin, verifier)
	if err != nil {
		return st, fmt.Errorf("%s log: %w", log, err)
	}
	return st, c.cleanLog(ctx, root, size, &st)
}

// cleanLog removes the redundant partial tiles of every level of a log, and
// records the outcome in st.
func (c *Config) cleanLog(ctx context.Context, root *os.Root, size int64, st *Stats) error {
	levels, err := readDirNames(root, "tile")
	if err != nil {
		return fmt.Errorf("failed to read tile directory: %w", err)
	}
	for _, level := range levels {
		name := filepath.Join("tile", level)
		if err := c.cleanDir(ctx, root, name, size, st); err != nil {
			return fmt.Errorf("failed to clean directory %s: %w", name, err)
		}
	}
	return nil
}

func (c *Config) cleanDir(ctx context.Context, root *os.Root, prefix string, size int64, st *Stats) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := readDirNames(root, prefix)
	if err != nil {
		return err
	}
	names := make(map[string]bool, len(entries))
	for _, entry := range entries {
		names[entry] = true
	}
	for _, entry := range entries {
		name := filepath.Join(prefix, entry)

		if strings.HasPrefix(entry, "x") {
			if err := c.cleanDir(ctx, root, name, size, st); err != nil {
				return err
			}
			continue
		}

		// First level of safety: never delete a partial tile that doesn't have
		// a corresponding full tile.
		full, ok := strings.CutSuffix(entry, ".p")
		if !ok {
			continue
		}
		if !names[full] {
			continue
		}

		// Second level of safety: never delete a partial tile at the right edge
		// of the tree.
		t, err := torchwood.ParseTilePath(strings.TrimSuffix(name, ".p"))
		if err != nil {
			return fmt.Errorf("failed to parse tile path %s: %w", name, err)
		}
		tileSize := int64(1) << (torchwood.TileHeight * (max(0, t.L) + 1))
		if t.N >= size/tileSize {
			continue
		}

		partials, err := readDirNames(root, name)
		if err != nil {
			return err
		}
		for _, partial := range partials {
			name := filepath.Join(prefix, entry, partial)

			// Third level of safety: never delete a non-partial tile.
			t, err := torchwood.ParseTilePath(name)
			if err != nil {
				return fmt.Errorf("failed to parse tile path %s: %w", name, err)
			}
			if t.W == torchwood.TileWidth {
				return fmt.Errorf("%s is not a partial tile", name)
			}

			if err := overrideImmutablePartial(root, name); err != nil {
				return fmt.Errorf("failed to override immutable flag for %s: %w", name, err)
			}
			c.Logger.DebugContext(ctx, "removing partial", "name", name)
			st.Files++
			i, err := root.Lstat(name)
			if err != nil {
				return err
			}
			st.Bytes += i.Size()
			if err := root.Remove(name); err != nil {
				return err
			}
		}
		c.Logger.DebugContext(ctx, "removing dir", "name", name)
		st.Dirs++
		i, err := root.Lstat(name)
		if err != nil {
			return err
		}
		st.Bytes += i.Size()
		if err := root.Remove(name); err != nil {
			return err
		}
	}
	return nil
}

func overrideImmutablePartial(root *os.Root, name string) error {
	// Fourth level of safety: refuse to make a partial tile mutable if there
	// isn't a full tile, which is checked through a *different* mechanism.
	full, size, ok := strings.Cut(name, ".p/")
	if !ok {
		return fmt.Errorf("failed to parse partial tile path %s", name)
	}
	if _, err := strconv.Atoi(size); err != nil {
		return fmt.Errorf("failed to parse partial tile size %s: %w", size, err)
	}
	if fi, err := root.Stat(full); err != nil {
		return fmt.Errorf("failed to stat full tile %s: %w", full, err)
	} else if fi.IsDir() {
		return fmt.Errorf("full tile %s is a directory", full)
	} else if fi.Size() == 0 {
		return fmt.Errorf("full tile %s is empty", full)
	}

	f, err := root.Open(name)
	if err != nil {
		return err
	}
	immutable.Unset(f)
	return f.Close()
}
