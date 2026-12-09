package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"crypto/mldsa"

	"geomys.org/magnolia/internal/weakkeys"
)

// debianP256 is a Debian weak key, as an uncompressed point in hex:
// le64/secp256r1/secp256r1_144_nornd_le64.key in
// https://github.com/cabforum/Debian-weak-keys. Its x-coordinate starts with
// a zero byte, and its hash is in testdata/sha256_xcoord_secp256r1.csv, which
// has a few lines of the list in https://github.com/CVE-2008-0166/dwk_blocklists.
const debianP256 = "" +
	"0400b0d005c2eb538adb4d67a6a949cbcf2a212c62338948ca61bdf246820efc69" +
	"647cf8683f5c37d0eaeedc684bc27e0b668b680b8e7955023162f8aa0835d0fb"

func hashOf(t *testing.T, curve elliptic.Curve, scalar *big.Int) [sha256.Size]byte {
	t.Helper()
	key, err := ecdsa.ParseRawPrivateKey(curve, scalar.FillBytes(make([]byte, (curve.Params().BitSize+7)/8)))
	if err != nil {
		t.Fatal(err)
	}
	h, err := weakkeys.Hash(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestSmallScalars(t *testing.T) {
	hashes, err := smallScalars()
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != 2*255 {
		t.Errorf("got %d hashes", len(hashes))
	}
	// The key with private key 1 is the generator of the curve.
	gx, err := hex.DecodeString("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(hashes, sha256.Sum256(gx)) {
		t.Error("the generator of P-256 is missing")
	}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		n := curve.Params().N
		for _, k := range []int64{1, 2, 254, 255} {
			if !slices.Contains(hashes, hashOf(t, curve, big.NewInt(k))) {
				t.Errorf("%s: private key %d is missing", curve.Params().Name, k)
			}
			if !slices.Contains(hashes, hashOf(t, curve, new(big.Int).Sub(n, big.NewInt(k)))) {
				t.Errorf("%s: private key n - %d is missing", curve.Params().Name, k)
			}
		}
		for _, k := range []int64{256, 257, 1 << 32} {
			if slices.Contains(hashes, hashOf(t, curve, big.NewInt(k))) {
				t.Errorf("%s: private key %d is listed", curve.Params().Name, k)
			}
		}
	}
}

func TestShortSeeds(t *testing.T) {
	hashes, err := shortSeeds()
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != 3*511 {
		t.Errorf("got %d hashes", len(hashes))
	}
	slices.SortFunc(hashes, func(a, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
	if n := len(slices.Compact(slices.Clone(hashes))); n != len(hashes) {
		t.Errorf("got %d distinct hashes out of %d", n, len(hashes))
	}
	seed := func(first, second, last byte) []byte {
		s := make([]byte, mldsa.PrivateKeySize)
		s[0], s[1], s[len(s)-1] = first, second, last
		return s
	}
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		hashOf := func(seed []byte) [sha256.Size]byte {
			key, err := mldsa.NewPrivateKey(params, seed)
			if err != nil {
				t.Fatal(err)
			}
			h, err := weakkeys.Hash(key.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		for _, s := range [][]byte{
			seed(0, 0, 0), seed(1, 0, 0), seed(0x80, 0, 0), seed(0xff, 0, 0),
			seed(0, 0, 1), seed(0, 0, 0x80), seed(0, 0, 0xff),
		} {
			if !slices.Contains(hashes, hashOf(s)) {
				t.Errorf("%s: seed %x is missing", params, s)
			}
		}
		for _, s := range [][]byte{seed(0, 1, 0), seed(1, 0, 1), seed(1, 1, 0)} {
			if slices.Contains(hashes, hashOf(s)) {
				t.Errorf("%s: seed %x is listed", params, s)
			}
		}
	}
}

func TestReadList(t *testing.T) {
	hashes, err := readList("testdata/sha256_xcoord_secp256r1.csv")
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != 7 {
		t.Errorf("got %d hashes", len(hashes))
	}
	point, err := hex.DecodeString(debianP256)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	debian, err := weakkeys.Hash(key)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(hashes, debian) {
		t.Error("the Debian key with a leading zero is missing")
	}

	// The lists and the small private keys make a table.
	small, err := smallScalars()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "weak-keys")
	if err := weakkeys.WriteFile(path, append(hashes, small...)); err != nil {
		t.Fatal(err)
	}
	table, err := weakkeys.Open([]string{path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !table.Contains(debian) || !table.Contains(hashOf(t, elliptic.P384(), big.NewInt(255))) {
		t.Error("the table is missing keys")
	}
	if table.Contains(hashOf(t, elliptic.P256(), big.NewInt(256))) {
		t.Error("the table has a key that was not listed")
	}

	const hash = "3e83a6547e1109ad791cdbe6f2c67a9d0f330631245765274b7fa8fb25b5e0c7"
	for name, list := range map[string]string{
		"empty":       "",
		"short hash":  hash[:62] + "\n",
		"long hash":   hash + "00\n",
		"not hex":     "x" + hash[1:] + "\n",
		"empty line":  hash + "\n\n" + hash + "\n",
		"two columns": hash + "," + hash + "\n",
	} {
		path := filepath.Join(t.TempDir(), "list")
		if err := os.WriteFile(path, []byte(list), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readList(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := readList(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing list was read")
	}
}

func TestReadBadkeys(t *testing.T) {
	debian, err := hex.DecodeString("3e83a6547e1109ad791cdbe6f2c67a9d0f330631245765274b7fa8fb25b5e0c7")
	if err != nil {
		t.Fatal(err)
	}
	// Three records, the first for the Debian key in list 1, and the other
	// two for the same key in two lists.
	sorted := slices.Concat(debian[:15], []byte{1}, []byte("aaaaaaaaaaaaaaa\x05"), []byte("aaaaaaaaaaaaaaa\x07"))
	unsorted := slices.Concat(sorted[16:32], sorted[:16], sorted[32:])
	path := filepath.Join(t.TempDir(), "blocklist.dat")
	if err := os.WriteFile(path, sorted, 0o644); err != nil {
		t.Fatal(err)
	}
	hashes, sum, err := readBadkeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != 3 || sum != sha256.Sum256(sorted) {
		t.Errorf("got %d hashes, with SHA-256 %x", len(hashes), sum)
	}

	// The blocklist, the lists, and the small private keys make a table,
	// with a record for each key.
	list, err := readList("testdata/sha256_xcoord_secp256r1.csv")
	if err != nil {
		t.Fatal(err)
	}
	small, err := smallScalars()
	if err != nil {
		t.Fatal(err)
	}
	table := filepath.Join(t.TempDir(), "weak-keys")
	if err := weakkeys.WriteFile(table, slices.Concat(hashes, list, small)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(table)
	if err != nil {
		t.Fatal(err)
	}
	// The Debian key is in the blocklist and in the list.
	if want := 32 + 16*(2+len(list)-1+len(small)); info.Size() != int64(want) {
		t.Errorf("the table is %d bytes, want %d", info.Size(), want)
	}
	loaded, err := weakkeys.Open([]string{table}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var first [sha256.Size]byte
	copy(first[:], "aaaaaaaaaaaaaaa and the rest of the hash")
	if !loaded.Contains(first) || !loaded.Contains([sha256.Size]byte(debian)) {
		t.Error("the table is missing the keys of the blocklist")
	}

	for name, file := range map[string][]byte{
		"empty":        nil,
		"short record": sorted[:47],
		"extra byte":   append(slices.Clone(sorted), 0),
		"not sorted":   unsorted,
		"compressed":   []byte("\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F\x02\x00!\x01\x16\x00\x00\x00t/\xe5\xa3\x01\x00\x00\x00"),
	} {
		if err := os.WriteFile(path, file, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readBadkeys(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
