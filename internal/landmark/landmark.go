// Package landmark implements the landmark sequence of an issuance log, which
// is defined in draft-ietf-plants-merkle-tree-certs-09, Section 6.4.1.
//
// The sequence is stored in the landmarks file of the local directory of the
// issuer, in the format of c2sp.org/mtc-tlog@v0.2.0. The read path serves the
// file, and builds landmark-relative certificates from it.
package landmark

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/mtc"
)

// A Landmark is a tree size of the issuance log. Relying parties get it ahead
// of time, with the hashes of the two subtrees that cover the entries since
// the previous landmark.
type Landmark struct {
	Number   int64
	TreeSize int64

	// Every certificate with an index lower than TreeSize must have a
	// notAfter at or before Expiry. The landmark is active until Expiry.
	Expiry time.Time
}

// A Sequence is the end of a landmark sequence, newest landmark first. It has
// the landmarks that were active when it was made, followed by the newest
// landmark that was expired. It is never empty.
type Sequence []Landmark

// New returns the sequence of a log with no landmarks, which is landmark zero
// alone.
func New() Sequence {
	return Sequence{{Number: 0, TreeSize: 0, Expiry: time.Unix(0, 0)}}
}

// maxValue is the maximum landmark number and tree size.
const maxValue = 1<<48 - 1

// Parse parses the contents of a landmarks file. It does not check that the
// last landmark is expired, since that depends on the current time.
func Parse(b []byte) (Sequence, error) {
	lines := strings.Split(string(b), "\n")
	// Every line ends with a newline, so the last element is empty.
	if len(lines) < 3 || lines[len(lines)-1] != "" {
		return nil, errors.New("malformed landmarks: expected a header and at least one landmark, each on its own line")
	}
	lines = lines[:len(lines)-1]
	latest, err := parseInt(lines[0], maxValue)
	if err != nil {
		return nil, fmt.Errorf("malformed landmarks: latest landmark: %w", err)
	}
	lines = lines[1:]
	if int64(len(lines)) > latest+1 {
		return nil, fmt.Errorf("malformed landmarks: %d landmarks, but the latest is number %d", len(lines), latest)
	}
	var s Sequence
	for i, line := range lines {
		l := Landmark{Number: latest - int64(i)}
		treeSize, expiry, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("malformed landmarks: landmark %d: missing expiration time", l.Number)
		}
		if l.TreeSize, err = parseInt(treeSize, maxValue); err != nil {
			return nil, fmt.Errorf("malformed landmarks: landmark %d: tree size: %w", l.Number, err)
		}
		seconds, err := parseInt(expiry, math.MaxInt64)
		if err != nil {
			return nil, fmt.Errorf("malformed landmarks: landmark %d: expiration time: %w", l.Number, err)
		}
		l.Expiry = time.Unix(seconds, 0)
		if i > 0 && l.TreeSize >= s[i-1].TreeSize {
			return nil, fmt.Errorf("malformed landmarks: landmark %d: tree size is not lower than the next landmark's", l.Number)
		}
		if i > 0 && l.Expiry.After(s[i-1].Expiry) {
			return nil, fmt.Errorf("malformed landmarks: landmark %d: expiration time is after the next landmark's", l.Number)
		}
		if (l.Number == 0) != (l.TreeSize == 0) || l.Number == 0 && seconds != 0 {
			return nil, fmt.Errorf("malformed landmarks: landmark %d: only landmark zero has tree size zero and expiration time zero", l.Number)
		}
		s = append(s, l)
	}
	return s, nil
}

// parseInt parses a decimal integer between 0 and max, with no sign and no
// leading zeros.
func parseInt(s string, max int64) (int64, error) {
	if s == "" || len(s) > 1 && s[0] == '0' || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, fmt.Errorf("%q is not a decimal integer", s)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > max {
		return 0, fmt.Errorf("%q is too large", s)
	}
	return n, nil
}

// Bytes returns the contents of the landmarks file for s.
func (s Sequence) Bytes() []byte {
	b := strconv.AppendInt(nil, s[0].Number, 10)
	b = append(b, '\n')
	for _, l := range s {
		b = strconv.AppendInt(b, l.TreeSize, 10)
		b = append(b, ' ')
		b = strconv.AppendInt(b, l.Expiry.Unix(), 10)
		b = append(b, '\n')
	}
	return b
}

// Read returns the landmark sequence in the landmarks file of dir, the local
// directory of an issuer.
//
// A log with no landmarks has a file with landmark zero alone, and a missing
// file is an error.
func Read(dir fs.FS) (Sequence, error) {
	b, err := fs.ReadFile(dir, "landmarks")
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// TreeSize returns the tree size of the latest landmark. The entries with a
// lower index are in a landmark subtree, and the others are not yet.
func (s Sequence) TreeSize() int64 {
	return s[0].TreeSize
}

// Subtree returns the landmark of the entry at index, and the landmark subtree
// [start, end) that contains the entry. They are selected as specified in
// draft-ietf-plants-merkle-tree-certs-09, Section 6.4.4: the landmark is the
// lowest numbered one with a tree size higher than index.
//
// ok is false if the entry has no landmark yet, or if its landmark was
// expired when s was made.
func (s Sequence) Subtree(index int64) (l Landmark, start, end int64, ok bool) {
	// The subtrees of a landmark start at the tree size of the previous one,
	// so the oldest landmark of s can't be selected.
	for i := len(s) - 2; i >= 0; i-- {
		if index >= s[i].TreeSize {
			continue
		}
		if index < s[i+1].TreeSize {
			return Landmark{}, 0, 0, false
		}
		leftStart, mid, err := torchwood.CoverInterval(s[i+1].TreeSize, s[i].TreeSize)
		if err != nil {
			return Landmark{}, 0, 0, false
		}
		if index < mid {
			return s[i], leftStart, mid, true
		}
		return s[i], mid, s[i].TreeSize, true
	}
	return Landmark{}, 0, 0, false
}

// Next returns the sequence that follows s, given a checkpoint of the log.
// treeSize is the tree size of the checkpoint, and signed is when the CA
// signed it. Next does not modify s.
//
// If the log grew since the latest landmark of s, the sequence gets a
// landmark at treeSize. In any case, the landmarks that expired before signed
// are dropped, except for the newest of them.
//
// Next uses signed as the current time, so the result only depends on s and
// on the checkpoint.
//
// Next fails if the log shrank, or if the new landmark would expire before
// the latest landmark of s.
func (s Sequence) Next(treeSize int64, signed time.Time) (Sequence, error) {
	latest := s[0]
	if treeSize < latest.TreeSize {
		return nil, fmt.Errorf("the checkpoint has tree size %d, lower than the %d of landmark %d",
			treeSize, latest.TreeSize, latest.Number)
	}
	if treeSize > maxValue || latest.Number == maxValue {
		return nil, errors.New("the log is too large for a landmark")
	}
	next := slices.Clone(s)
	if treeSize > latest.TreeSize {
		// When the CA signs the first checkpoint with an entry, the notBefore
		// of its certificate must not be in the future (Chrome
		// Quantum-resistant Root Program Policy, Section 2.4.3.2). Every entry
		// with an index lower than treeSize was in this checkpoint or in an
		// older one, so its certificate has a notAfter earlier than signed
		// plus the validity period.
		expiry := signed.Add(mtc.ValidityPeriod)
		// The expiration times of a sequence must not decrease. The CA signed
		// the checkpoint of the latest landmark before this one, so expiry is
		// only earlier if the clock of the CA went back.
		if expiry.Before(latest.Expiry) {
			return nil, fmt.Errorf("the checkpoint was signed at %d, so landmark %d would expire at %d, before landmark %d at %d",
				signed.Unix(), latest.Number+1, expiry.Unix(), latest.Number, latest.Expiry.Unix())
		}
		next = slices.Insert(next, 0, Landmark{Number: latest.Number + 1, TreeSize: treeSize, Expiry: expiry})
	}
	for i, l := range next {
		if l.Expiry.Before(signed) {
			return next[:i+1], nil
		}
	}
	return next, nil
}
