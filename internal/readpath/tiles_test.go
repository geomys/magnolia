package readpath

import (
	"fmt"
	"testing"
	"testing/fstest"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// TestTileHashes checks the inclusion proofs computed from the tiles of a log
// against the hashes of the log, for every entry of every subtree that covers
// the interval between two checkpoints.
func TestTileHashes(t *testing.T) {
	// The checkpoints leave partial tiles at both levels, before and after
	// their full tile.
	checkpoints := []int64{1, 2, 255, 256, 300, 511, 513, 70000, 70001}
	size := checkpoints[len(checkpoints)-1]

	var hashes []tlog.Hash
	reader := tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		var out []tlog.Hash
		for _, i := range indexes {
			out = append(out, hashes[i])
		}
		return out, nil
	})
	for n := range size {
		h, err := tlog.StoredHashes(n, fmt.Appendf(nil, "entry %d", n), reader)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h...)
	}

	// The CA writes the tiles of every checkpoint, and magnolia-prune removes
	// the partial tiles that have a full tile.
	files := fstest.MapFS{}
	old := int64(0)
	for _, n := range checkpoints {
		for _, tile := range tlog.NewTiles(torchwood.TileHeight, old, n) {
			data, err := tlog.ReadTileData(tile, reader)
			if err != nil {
				t.Fatal(err)
			}
			files["issuance/"+torchwood.TilePath(tile)] = &fstest.MapFile{Data: data}
		}
		old = n
	}
	partials := 0
	for name := range files {
		tile, err := torchwood.ParseTilePath(name[len("issuance/"):])
		if err != nil {
			t.Fatal(err)
		}
		if tile.W == torchwood.TileWidth {
			continue
		}
		tile.W = torchwood.TileWidth
		if _, ok := files["issuance/"+torchwood.TilePath(tile)]; ok {
			delete(files, name)
		} else {
			partials++
		}
	}
	if partials == 0 {
		t.Fatal("there are no partial tiles left")
	}

	for i, treeSize := range checkpoints {
		for _, prev := range append([]int64{0}, checkpoints[:i]...) {
			leftStart, mid, err := torchwood.CoverInterval(prev, treeSize)
			if err != nil {
				t.Fatal(err)
			}
			for _, subtree := range [][2]int64{{leftStart, mid}, {mid, treeSize}} {
				start, end := subtree[0], subtree[1]
				if start == end {
					continue
				}
				want, err := torchwood.SubtreeHash(start, end, reader)
				if err != nil {
					t.Fatal(err)
				}
				// Every entry of small subtrees, and a sample of the others.
				step := max(1, (end-start)/97)
				for index := start; index < end; index += step {
					proof, err := torchwood.ProveRecordInSubtree(start, end, index, tileHashes{files, treeSize})
					if err != nil {
						t.Fatalf("entry %d in [%d, %d) of tree %d: %v", index, start, end, treeSize, err)
					}
					leaf := tlog.RecordHash(fmt.Appendf(nil, "entry %d", index))
					if err := torchwood.CheckRecordInSubtree(proof, start, end, want, index, leaf); err != nil {
						t.Errorf("entry %d in [%d, %d) of tree %d: %v", index, start, end, treeSize, err)
					}
				}
			}
		}
	}

	// A tree size that never had a checkpoint has no partial tiles.
	if _, err := torchwood.ProveRecordInSubtree(69888, 70000, 69999, tileHashes{files, 70000}); err != nil {
		t.Errorf("tree 70000: %v", err)
	}
	if p, err := torchwood.ProveRecordInSubtree(69888, 69990, 69989, tileHashes{files, 69990}); err == nil {
		t.Errorf("tree 69990 has no checkpoint, but got a proof of %d hashes", len(p))
	}
}
