package weakkeys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func decodeHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ecdsaKey(t testing.TB, curve elliptic.Curve, point string) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.ParseUncompressedPublicKey(curve, decodeHex(t, point))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestHash(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  crypto.PublicKey
		want string
	}{
		{"Debian RSA-2048", &rsa.PublicKey{N: fromHex(t, debianRSA2048), E: 65537}, debianRSA2048Hash},
		// The exponent is not part of the hash.
		{"Debian RSA-2048, e = 3", &rsa.PublicKey{N: fromHex(t, debianRSA2048), E: 3}, debianRSA2048Hash},
		{"Debian P-256", ecdsaKey(t, elliptic.P256(), debianP256), debianP256Hash},
		{"Debian P-256, leading zero", ecdsaKey(t, elliptic.P256(), debianP256LeadingZero), debianP256LeadingZeroHash},
		{"Debian P-384", ecdsaKey(t, elliptic.P384(), debianP384), debianP384Hash},
		{"ML-DSA-44", mldsaKey.PublicKey(), hex.EncodeToString(sha256Sum(mldsaKey.PublicKey().Bytes()))},
	} {
		got, err := Hash(tc.key)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		} else if hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("%s: got %x, want %s", tc.name, got, tc.want)
		}
	}
	if x := decodeHex(t, debianP256LeadingZero)[1]; x != 0 {
		t.Errorf("the x-coordinate of the vector starts with %#x", x)
	}

	for name, pk := range map[string]crypto.PublicKey{
		"nil":              nil,
		"nil RSA key":      (*rsa.PublicKey)(nil),
		"nil ECDSA key":    (*ecdsa.PublicKey)(nil),
		"nil ML-DSA key":   (*mldsa.PublicKey)(nil),
		"no modulus":       &rsa.PublicKey{E: 65537},
		"zero modulus":     &rsa.PublicKey{N: new(big.Int), E: 65537},
		"negative modulus": &rsa.PublicKey{N: big.NewInt(-5), E: 65537},
		"empty ECDSA key":  &ecdsa.PublicKey{},
		"ML-DSA key bytes": mldsaKey.PublicKey().Bytes(),
		"private key":      mldsaKey,
	} {
		if h, err := Hash(pk); err == nil {
			t.Errorf("%s: got %x", name, h)
		}
	}
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// testHash returns the hash of a key that doesn't exist.
func testHash(i int) [sha256.Size]byte {
	return sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(i)))
}

func TestTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "table")
	if _, err := Open([]string{path}, nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: got %v", err)
	}

	for _, n := range []int{0, 1, 2, 3, 1000} {
		var hashes [][sha256.Size]byte
		for i := range n {
			hashes = append(hashes, testHash(i))
		}
		// Duplicates are stored once.
		if n > 0 {
			hashes = append(hashes, hashes[0])
		}
		if err := WriteFile(path, hashes); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() != int64(32+16*n) {
			t.Errorf("table of %d keys is %d bytes", n, info.Size())
		}
		table, err := Open([]string{path}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			if !table.Contains(testHash(i)) {
				t.Errorf("table of %d keys doesn't contain key %d", n, i)
			}
		}
		for i := n; i < n+1000; i++ {
			if table.Contains(testHash(i)) {
				t.Errorf("table of %d keys contains key %d", n, i)
			}
		}
		// Only the first 15 bytes of a hash are in the table.
		if n > 0 {
			h := testHash(0)
			h[15] ^= 1
			h[31] ^= 1
			if !table.Contains(h) {
				t.Error("a hash with the same first 15 bytes was not found")
			}
			h[14] ^= 1
			if table.Contains(h) {
				t.Error("a hash with different first 15 bytes was found")
			}
		}
	}

	// The table is a set of hashes of real keys.
	key := ecdsaKey(t, elliptic.P256(), debianP256LeadingZero)
	h, err := Hash(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, [][sha256.Size]byte{h}); err != nil {
		t.Fatal(err)
	}
	table, err := Open([]string{path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !table.Contains(h) {
		t.Error("the table doesn't contain the Debian key")
	}
	if other, _ := Hash(ecdsaKey(t, elliptic.P256(), debianP256)); table.Contains(other) {
		t.Error("the table contains another key")
	}
}

// labelValue returns the value of the metric of c with the given path label.
func labelValue(t testing.TB, c prometheus.Collector, path string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	families, err := reg.Gather()
	if err != nil || len(families) != 1 {
		t.Fatalf("unexpected metrics: %v, %v", families, err)
	}
	for _, m := range families[0].GetMetric() {
		if l := m.GetLabel(); len(l) == 1 && l[0].GetName() == "path" && l[0].GetValue() == path {
			return m.GetGauge().GetValue() + m.GetCounter().GetValue()
		}
	}
	t.Fatalf("no metric for %s", path)
	return 0
}

// TestTableFiles checks that a table has the keys of all its files, and that
// each file is reloaded on its own.
func TestTableFiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		weak, compromised := filepath.Join(dir, "weak"), filepath.Join(dir, "compromised")
		if err := WriteFile(weak, [][sha256.Size]byte{testHash(1), testHash(2)}); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(compromised, [][sha256.Size]byte{testHash(3)}); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(nil, nil); err == nil {
			t.Error("Open with no files succeeded")
		}
		if _, err := Open([]string{weak, filepath.Join(dir, "missing")}, nil); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing second file: got %v", err)
		}
		table, err := Open([]string{weak, compromised}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error)
		go func() { done <- table.Run(ctx) }()
		expect := func(present []int, absent ...int) {
			t.Helper()
			for _, i := range present {
				if !table.Contains(testHash(i)) {
					t.Errorf("key %d is not in the table", i)
				}
			}
			for _, i := range absent {
				if table.Contains(testHash(i)) {
					t.Errorf("key %d is in the table", i)
				}
			}
		}
		expect([]int{1, 2, 3}, 4)

		// When a file is replaced, only its keys change.
		if err := WriteFile(compromised, [][sha256.Size]byte{testHash(4), testHash(5), testHash(6)}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		expect([]int{1, 2, 4, 5, 6}, 3)

		// A file that can't be loaded doesn't stop the others from loading.
		if err := os.Remove(weak); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(compromised, [][sha256.Size]byte{testHash(7)}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		expect([]int{1, 2, 7}, 4, 5, 6)

		for _, tc := range []struct {
			path            string
			records, errors float64
		}{{weak, 2, 1}, {compromised, 1, 0}} {
			if n := labelValue(t, table.records, tc.path); n != tc.records {
				t.Errorf("%s has %v records, want %v", tc.path, n, tc.records)
			}
			if n := labelValue(t, table.reloadErrors, tc.path); n != tc.errors {
				t.Errorf("%s has %v reload errors, want %v", tc.path, n, tc.errors)
			}
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Run: %v", err)
		}
	})
}

// tableFile returns a table file with the given records.
func tableFile(count uint64, records ...string) []byte {
	b := []byte("weakkey1")
	b = append(b, bytes.Repeat([]byte{0xc0}, 16)...)
	b = binary.BigEndian.AppendUint64(b, count)
	for _, r := range records {
		b = append(b, r...)
	}
	return b
}

func TestTableInvalid(t *testing.T) {
	const a, b, c = "aaaaaaaaaaaaaaa\x00", "bbbbbbbbbbbbbbb\x00", "ccccccccccccccc\x00"
	path := filepath.Join(t.TempDir(), "table")
	if err := os.WriteFile(path, tableFile(3, a, b, c), 0o644); err != nil {
		t.Fatal(err)
	}
	table, err := Open([]string{path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var h [sha256.Size]byte
	copy(h[:], b)
	if !table.Contains(h) {
		t.Error("record not found")
	}
	// The last byte of a record is ignored, but records are ordered by it.
	if err := os.WriteFile(path, tableFile(2, a, "aaaaaaaaaaaaaaa\x01"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open([]string{path}, nil); err != nil {
		t.Error(err)
	}

	for name, file := range map[string][]byte{
		"empty":            nil,
		"short header":     tableFile(0)[:31],
		"wrong magic":      append([]byte("weakkey2"), tableFile(0)[8:]...),
		"missing record":   tableFile(3, a, b),
		"truncated record": tableFile(3, a, b, c[:15]),
		"extra record":     tableFile(2, a, b, c),
		"extra byte":       append(tableFile(3, a, b, c), 0),
		"out of order":     tableFile(3, a, c, b),
		"duplicate":        tableFile(3, a, b, b),
		"too many records": tableFile(1<<26 + 1),
		"huge count":       tableFile(1<<63, a),
	} {
		if err := os.WriteFile(path, file, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Open([]string{path}, nil); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func metricValue(t testing.TB, c prometheus.Collector) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	families, err := reg.Gather()
	if err != nil || len(families) != 1 || len(families[0].GetMetric()) != 1 {
		t.Fatalf("unexpected metrics: %v, %v", families, err)
	}
	m := families[0].GetMetric()[0]
	return m.GetGauge().GetValue() + m.GetCounter().GetValue()
}

func TestTableReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "table")
		if err := WriteFile(path, [][sha256.Size]byte{testHash(1)}); err != nil {
			t.Fatal(err)
		}
		table, err := Open([]string{path}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error)
		go func() { done <- table.Run(ctx) }()
		loaded := metricValue(t, table.loadTime)
		expect := func(records int, present, absent int) {
			t.Helper()
			if !table.Contains(testHash(present)) {
				t.Errorf("key %d is not in the table", present)
			}
			if table.Contains(testHash(absent)) {
				t.Errorf("key %d is in the table", absent)
			}
			if n := metricValue(t, table.records); n != float64(records) {
				t.Errorf("the table has %v records, want %d", n, records)
			}
		}

		// A file that didn't change is not loaded again.
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		expect(1, 1, 2)
		if metricValue(t, table.loadTime) != loaded {
			t.Error("the table was loaded again")
		}

		// A new file is loaded within a minute.
		if err := WriteFile(path, [][sha256.Size]byte{testHash(2), testHash(3)}); err != nil {
			t.Fatal(err)
		}
		expect(1, 1, 2)
		time.Sleep(time.Minute)
		synctest.Wait()
		expect(2, 2, 1)
		if metricValue(t, table.loadTime) != loaded+6*60 {
			t.Error("the load time didn't change")
		}

		// An invalid or missing file doesn't replace the table.
		if err := os.WriteFile(path, tableFile(2, "bbbbbbbbbbbbbbb\x00", "aaaaaaaaaaaaaaa\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		expect(2, 2, 1)
		if n := metricValue(t, table.reloadErrors); n != 2 {
			t.Errorf("%v reload errors, want 2", n)
		}

		// If a file has the same cookie as the loaded table, it is not loaded.
		if err := WriteFile(path, [][sha256.Size]byte{testHash(4)}); err != nil {
			t.Fatal(err)
		}
		file, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		copy(file[8:24], table.files[0].current.Load().cookie[:])
		if err := os.WriteFile(path, file, 0o644); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		expect(2, 2, 4)

		// Each file made by WriteFile has a new cookie.
		if err := WriteFile(path, [][sha256.Size]byte{testHash(2), testHash(3)}); err != nil {
			t.Fatal(err)
		}
		before := table.files[0].current.Load()
		time.Sleep(time.Minute)
		synctest.Wait()
		if table.files[0].current.Load() == before {
			t.Error("a file with the same records was not loaded")
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Run: %v", err)
		}
	})
}
