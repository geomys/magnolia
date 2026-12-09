// Command magnolia-weak-keys makes a table of known weak keys for magnolia-ca,
// to list in the WeakKeys of its configuration.
//
//	magnolia-weak-keys -o weak-keys [-badkeys blocklist.dat] list...
//
// Each list is a text file with a hash per line, in hex: the SHA-256 of the
// modulus of an RSA key or of the x-coordinate of an ECDSA key, as big-endian
// integers without leading zeroes, or of the encoding of an ML-DSA key.
//
// The Baseline Requirements, Section 6.1.1.3, require rejecting the Debian
// weak keys at https://github.com/cabforum/Debian-weak-keys, which are listed
// in this format at https://github.com/CVE-2008-0166/dwk_blocklists. The lists
// for the keys of the certificate profile are sha256_modulus_2048.csv,
// sha256_modulus_3072.csv, sha256_modulus_4096.csv,
// sha256_xcoord_secp256r1.csv, and sha256_xcoord_secp384r1.csv.
//
// The -badkeys flag adds the keys of a blocklist of https://badkeys.info, which
// has the Debian weak keys and many other keys with a known private key.
// https://update.badkeys.info/v0/badkeysdata.json has the URL of the latest
// blocklist and its SHA-256. The blocklist is compressed with xz.
// magnolia-weak-keys prints the SHA-256 of the file it reads, for comparison.
//
// The ECDSA P-256 and P-384 keys with a private key of 1 to 255, or its
// negative, are always in the table. So are the ML-DSA keys with a seed that
// is a single byte followed or preceded by zeroes.
//
// The table is made from scratch every time, so a key that is not in the lists
// anymore is not in the table. It is replaced atomically, and a running
// magnolia-ca loads it within a minute.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"crypto/mldsa"

	"geomys.org/magnolia/internal/weakkeys"
)

func main() {
	flags := flag.NewFlagSet("magnolia-weak-keys", flag.ExitOnError)
	outFlag := flags.String("o", "", "path of the table to write")
	badkeysFlag := flags.String("badkeys", "", "path of a badkeys blocklist.dat file")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: magnolia-weak-keys -o table [-badkeys blocklist.dat] list...")
		flags.PrintDefaults()
	}
	flags.Parse(os.Args[1:])
	if *outFlag == "" {
		flags.Usage()
		os.Exit(2)
	}

	hashes, err := smallScalars()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%d ECDSA keys with small private keys\n", len(hashes))
	seeds, err := shortSeeds()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%d ML-DSA keys with one-byte seeds\n", len(seeds))
	hashes = append(hashes, seeds...)
	if *badkeysFlag != "" {
		list, sum, err := readBadkeys(*badkeysFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "%d keys in %s, with SHA-256 %x\n", len(list), *badkeysFlag, sum)
		hashes = append(hashes, list...)
	}
	for _, path := range flags.Args() {
		list, err := readList(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "%d keys in %s\n", len(list), path)
		hashes = append(hashes, list...)
	}
	if err := weakkeys.WriteFile(*outFlag, hashes); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// maxSmallScalar is the largest private key of the ECDSA keys that are always
// in the table. Boulder's goodkey package rejects the same keys.
const maxSmallScalar = 255

// smallScalars returns the hashes of the ECDSA keys with private keys from 1
// to maxSmallScalar. A key and its negative have the same x-coordinate, and so
// the same hash.
func smallScalars() ([][sha256.Size]byte, error) {
	var hashes [][sha256.Size]byte
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		scalar := make([]byte, (curve.Params().BitSize+7)/8)
		for k := 1; k <= maxSmallScalar; k++ {
			scalar[len(scalar)-1] = byte(k)
			key, err := ecdsa.ParseRawPrivateKey(curve, scalar)
			if err != nil {
				return nil, err
			}
			h, err := weakkeys.Hash(&key.PublicKey)
			if err != nil {
				return nil, err
			}
			hashes = append(hashes, h)
		}
	}
	return hashes, nil
}

// shortSeeds returns the hashes of the ML-DSA keys with a seed truncated to
// one byte: all zeroes, or all zeroes except the first or the last byte.
func shortSeeds() ([][sha256.Size]byte, error) {
	var seeds [][]byte
	for b := range 256 {
		first, last := make([]byte, mldsa.PrivateKeySize), make([]byte, mldsa.PrivateKeySize)
		first[0], last[len(last)-1] = byte(b), byte(b)
		seeds = append(seeds, first)
		// The two seeds are the same if the byte is zero.
		if b != 0 {
			seeds = append(seeds, last)
		}
	}
	var hashes [][sha256.Size]byte
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		for _, seed := range seeds {
			key, err := mldsa.NewPrivateKey(params, seed)
			if err != nil {
				return nil, err
			}
			h, err := weakkeys.Hash(key.PublicKey())
			if err != nil {
				return nil, err
			}
			hashes = append(hashes, h)
		}
	}
	return hashes, nil
}

// readBadkeys reads a blocklist.dat file of badkeys, and returns its SHA-256.
//
// The file is made of 16-byte records in increasing order, each the first 15
// bytes of a hash, and the ID of the list the key is from. The rest of the
// returned hashes is zero.
func readBadkeys(path string) (hashes [][sha256.Size]byte, sum [sha256.Size]byte, err error) {
	const recordSize, prefixSize = 16, 15
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, sum, err
	}
	if len(data) == 0 || len(data)%recordSize != 0 {
		return nil, sum, fmt.Errorf("%s: not a badkeys blocklist: %d bytes", path, len(data))
	}
	hashes = make([][sha256.Size]byte, len(data)/recordSize)
	for i := range hashes {
		record := data[i*recordSize:][:recordSize]
		// A file that is still compressed, or is something else, is not sorted.
		if i > 0 && bytes.Compare(data[(i-1)*recordSize:][:recordSize], record) > 0 {
			return nil, sum, fmt.Errorf("%s: not a badkeys blocklist: record %d is out of order", path, i)
		}
		copy(hashes[i][:], record[:prefixSize])
	}
	return hashes, sha256.Sum256(data), nil
}

// readList reads a list of hashes, one per line.
func readList(path string) ([][sha256.Size]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var hashes [][sha256.Size]byte
	scanner := bufio.NewScanner(f)
	for line := 1; scanner.Scan(); line++ {
		var h [sha256.Size]byte
		if len(scanner.Bytes()) != hex.EncodedLen(len(h)) {
			return nil, fmt.Errorf("%s:%d: not a SHA-256 hash in hex", path, line)
		}
		if _, err := hex.Decode(h[:], scanner.Bytes()); err != nil {
			return nil, fmt.Errorf("%s:%d: not a SHA-256 hash in hex", path, line)
		}
		hashes = append(hashes, h)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(hashes) == 0 {
		return nil, fmt.Errorf("%s: empty list", path)
	}
	return hashes, nil
}
