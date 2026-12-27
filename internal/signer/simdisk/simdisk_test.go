package simdisk

import (
	"bytes"
	"testing"
)

// TestFailedSync checks that a sync doesn't write the changes that were lost by a
// failed one, unless they are written again.
func TestFailedSync(t *testing.T) {
	a, b, c := bytes.Repeat([]byte("a"), sectorSize), bytes.Repeat([]byte("b"), sectorSize), bytes.Repeat([]byte("c"), sectorSize)
	d := New(0) // changes that were not synced never survive
	defer d.Remove()
	f := &file{}
	check := func(step string, cached, stored []byte) {
		t.Helper()
		if !bytes.Equal(f.cached, cached) || !bytes.Equal(f.stored, stored) {
			t.Errorf("%s: cached %.4q... (%d bytes), stored %.4q... (%d bytes)", step, f.cached, len(f.cached), f.stored, len(f.stored))
		}
	}
	f.write(append(bytes.Clone(a), a...), 0)
	f.sync()
	check("sync", append(bytes.Clone(a), a...), append(bytes.Clone(a), a...))

	f.write(b, 0)
	d.writeBack(f) // a failed sync
	f.sync()
	check("sync after a failed one", append(bytes.Clone(b), a...), append(bytes.Clone(a), a...))

	f.write(c, sectorSize)
	f.sync()
	check("sync of another sector", append(bytes.Clone(b), c...), append(bytes.Clone(a), c...))

	f.write(b, 0)
	f.sync()
	check("sync of the same sector", append(bytes.Clone(b), c...), append(bytes.Clone(b), c...))

	f.resize(sectorSize)
	d.writeBack(f)
	f.sync()
	check("truncation lost by a failed sync", b, append(bytes.Clone(b), c...))
}
