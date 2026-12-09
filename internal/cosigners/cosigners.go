// Package cosigners reads and fetches lists of Merkle Tree Certificate
// cosigners in the format published by the Chrome Quantum-resistant Root
// Program, and selects the mirrors an issuance log is uploaded to.
//
// A list is made of two files: cosigners.json lists the cosigners;
// cosigners.pem has the keys, as PUBLIC KEY blocks.
package cosigners

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"encoding/json/jsontext"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/mtc"
	"geomys.org/magnolia/internal/tlogmirror"
)

// The names of the two files of a list.
const (
	jsonFile = "cosigners.json"
	pemFile  = "cosigners.pem"
)

// A State is the state of a cosigner in the list published by Chrome. See
// the Chrome Quantum-resistant Root Program Policy, Section 3.3.
type State string

const (
	Candidate State = "CANDIDATE"
	Qualified State = "QUALIFIED"
	Usable    State = "USABLE"
	Frozen    State = "FROZEN"
	Removed   State = "REMOVED"
)

// The realms of a cosigner.
const (
	PubliclyTrusted         = "PUBLICLY_TRUSTED"
	UntrustedValidationOnly = "UNTRUSTED_VALIDATION_ONLY"
)

// A Mirror is a mirror cosigner of a [List].
type Mirror struct {
	// ID is the cosigner ID. The cosigner is named "oid/1.3.6.1.4.1."
	// followed by the ID.
	ID mtc.TrustAnchorID

	// Verifier is the ML-DSA-44 key of the cosigner, with its name.
	Verifier *torchwood.CosignatureVerifier

	// SubmissionPrefix is the c2sp.org/tlog-mirror submission prefix, such
	// as "https://mirror.example.com".
	SubmissionPrefix string

	// State is the current state. It is empty if the list has no state
	// history for the mirror.
	State State

	// Realm is [PubliclyTrusted], [UntrustedValidationOnly], or empty if the
	// list has no realm for the mirror.
	Realm string
}

// same reports whether a and b have the same name, key, and submission prefix.
func same(a, b *Mirror) bool {
	return a.Verifier.String() == b.Verifier.String() && a.SubmissionPrefix == b.SubmissionPrefix
}

// A List is a list of cosigners. Only its mirrors are read.
type List struct {
	// Mirrors are the mirrors, ordered by ID.
	Mirrors []Mirror

	// Skipped has an error for each mirror entry that is not in Mirrors,
	// because it is invalid or its key is missing.
	Skipped []error
}

// oidPrefix is prepended to a cosigner ID to make the name of the cosigner.
const oidPrefix = "oid/1.3.6.1.4.1."

// Parse parses the two files of a list.
//
// A mirror entry that can't be used goes in [List.Skipped], and doesn't fail
// the whole list, so that a mistake in one entry doesn't affect the others.
func Parse(jsonData, pemData []byte) (*List, error) {
	var file struct {
		Mirrors []struct {
			BaseID           string `json:"base_id"`
			SubmissionPrefix string `json:"submission_prefix"`
			Type             string `json:"type"`
			Realm            string `json:"realm"`
			KeySHA256        string `json:"key_sha256"`
			StateHistory     []struct {
				State State `json:"state"`
			} `json:"state_history"`
		} `json:"mirrors"`
	}
	if err := json.Unmarshal(jsonData, &file); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", jsonFile, err)
	}

	keys := make(map[[sha256.Size]byte][]byte)
	rest := pemData
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			if bytes.Contains(rest, []byte("-----BEGIN")) {
				return nil, fmt.Errorf("invalid %s: malformed PEM block", pemFile)
			}
			break
		}
		if b.Type == "PUBLIC KEY" {
			keys[sha256.Sum256(b.Bytes)] = b.Bytes
		}
	}

	l := &List{}
	count := make(map[string]int)
	for _, m := range file.Mirrors {
		count[m.BaseID]++
	}
	for i, m := range file.Mirrors {
		skip := func(format string, args ...any) {
			err := fmt.Errorf(format, args...)
			l.Skipped = append(l.Skipped, fmt.Errorf("mirror %d (%q): %w", i, m.BaseID, err))
		}
		id, err := mtc.ParseTrustAnchorID(m.BaseID)
		if err != nil {
			skip("invalid base_id: %w", err)
			continue
		}
		if count[m.BaseID] > 1 {
			skip("base_id is used by %d mirrors", count[m.BaseID])
			continue
		}
		if m.Type != "" && m.Type != "MIRROR" {
			skip("type is %q", m.Type)
			continue
		}
		hash, err := hex.DecodeString(m.KeySHA256)
		if err != nil || len(hash) != sha256.Size {
			skip("invalid key_sha256 %q", m.KeySHA256)
			continue
		}
		spki, ok := keys[[sha256.Size]byte(hash)]
		if !ok {
			skip("key %s is not in %s", m.KeySHA256, pemFile)
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(spki)
		if err != nil {
			skip("invalid key %s: %w", m.KeySHA256, err)
			continue
		}
		key, ok := pub.(*mldsa.PublicKey)
		if !ok {
			skip("key %s is a %T, not an ML-DSA key", m.KeySHA256, pub)
			continue
		}
		v, err := torchwood.NewCosignatureVerifierFromKey(oidPrefix+id.String(), key)
		if err != nil {
			skip("key %s: %w", m.KeySHA256, err)
			continue
		}
		if _, err := tlogmirror.NewClient(m.SubmissionPrefix, v, nil); err != nil {
			skip("%w", err)
			continue
		}
		mirror := Mirror{ID: id, Verifier: v, SubmissionPrefix: m.SubmissionPrefix, Realm: m.Realm}
		if len(m.StateHistory) > 0 {
			// The current state is first.
			mirror.State = m.StateHistory[0].State
		}
		l.Mirrors = append(l.Mirrors, mirror)
	}
	slices.SortFunc(l.Mirrors, func(a, b Mirror) int {
		return mtc.CompareCosignerIDs(a.ID, b.ID)
	})
	return l, nil
}

// Load reads the list in the directory dir, from the files cosigners.json and
// cosigners.pem.
func Load(dir string) (*List, error) {
	jsonData, err := os.ReadFile(filepath.Join(dir, jsonFile))
	if err != nil {
		return nil, err
	}
	pemData, err := os.ReadFile(filepath.Join(dir, pemFile))
	if err != nil {
		return nil, err
	}
	return Parse(jsonData, pemData)
}

// Marshal returns the two files of a list with the given mirrors.
func Marshal(mirrors []Mirror) (jsonData, pemData []byte, err error) {
	type state struct {
		State State `json:"state"`
	}
	type entry struct {
		BaseID           string  `json:"base_id"`
		StateHistory     []state `json:"state_history,omitempty"`
		SubmissionPrefix string  `json:"submission_prefix"`
		Type             string  `json:"type"`
		Realm            string  `json:"realm,omitempty"`
		KeySHA256        string  `json:"key_sha256"`
	}
	file := struct {
		Mirrors []entry `json:"mirrors"`
	}{Mirrors: []entry{}}
	var keys bytes.Buffer
	for _, m := range mirrors {
		spki, err := x509.MarshalPKIXPublicKey(m.Verifier.PublicKey())
		if err != nil {
			return nil, nil, fmt.Errorf("mirror %v: %w", m.ID, err)
		}
		hash := sha256.Sum256(spki)
		e := entry{
			BaseID:           m.ID.String(),
			SubmissionPrefix: m.SubmissionPrefix,
			Type:             "MIRROR",
			Realm:            m.Realm,
			KeySHA256:        hex.EncodeToString(hash[:]),
		}
		if m.State != "" {
			e.StateHistory = []state{{m.State}}
		}
		file.Mirrors = append(file.Mirrors, e)
		fmt.Fprintf(&keys, "# %s\n", e.KeySHA256)
		pem.Encode(&keys, &pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	}
	jsonData, err = json.Marshal(file, jsontext.WithIndent("  "))
	if err != nil {
		return nil, nil, err
	}
	return append(jsonData, '\n'), keys.Bytes(), nil
}

// A Selection is the mirrors an issuance log is uploaded to, as chosen by
// [Select]. Mirrors are ordered by ID.
type Selection struct {
	// Cosigners are the mirrors whose cosignatures go in certificates.
	Cosigners []Mirror

	// Followers are the mirrors that are only kept up to date.
	Followers []Mirror

	// Conflicts are the IDs of the manual mirrors that have a different key
	// or submission prefix in the published list.
	Conflicts []mtc.TrustAnchorID

	// Missing are the allowed IDs that are not in Cosigners.
	Missing []mtc.TrustAnchorID
}

// Select chooses the mirrors of a CA.
//
// published is the list published by Chrome, or nil if there is none. Only
// its mirrors in the given realm are considered. manual is a list of other
// mirrors, or nil. Its states and realms are ignored. allowed are the IDs of
// the mirrors that can be cosigners.
//
// A published mirror is selected if it is Candidate, Qualified, or Usable.
// The Chrome Quantum-resistant Root Program Policy, Section 2.5.1.2, requires
// submitting to the mirrors in these states. The mirror is a cosigner if it
// is Usable and allowed.
//
// A manual mirror is selected, and is a cosigner if it is allowed. If the
// mirror is also published in the realm, the published entry decides whether
// the mirror is selected and its role. If the two entries are different, the
// published entry is used, and the mirror is never a cosigner.
func Select(published, manual *List, realm string, allowed []mtc.TrustAnchorID) *Selection {
	s := &Selection{}
	inRealm := make(map[mtc.TrustAnchorID]*Mirror)
	if published != nil {
		for i, m := range published.Mirrors {
			if m.Realm == realm {
				inRealm[m.ID] = &published.Mirrors[i]
			}
		}
	}
	manualByID := make(map[mtc.TrustAnchorID]*Mirror)
	if manual != nil {
		for i, m := range manual.Mirrors {
			manualByID[m.ID] = &manual.Mirrors[i]
		}
	}

	for id, m := range inRealm {
		conflict := manualByID[id] != nil && !same(manualByID[id], m)
		if conflict {
			s.Conflicts = append(s.Conflicts, id)
		}
		switch {
		case m.State == Usable && slices.Contains(allowed, id) && !conflict:
			s.Cosigners = append(s.Cosigners, *m)
		case m.State == Candidate || m.State == Qualified || m.State == Usable:
			s.Followers = append(s.Followers, *m)
		}
	}
	for id, m := range manualByID {
		switch {
		case inRealm[id] != nil:
			// The published entry decided.
		case slices.Contains(allowed, id):
			s.Cosigners = append(s.Cosigners, *m)
		default:
			s.Followers = append(s.Followers, *m)
		}
	}
	for _, id := range allowed {
		if !slices.ContainsFunc(s.Cosigners, func(m Mirror) bool { return m.ID == id }) &&
			!slices.Contains(s.Missing, id) {
			s.Missing = append(s.Missing, id)
		}
	}

	byID := func(a, b Mirror) int { return mtc.CompareCosignerIDs(a.ID, b.ID) }
	slices.SortFunc(s.Cosigners, byID)
	slices.SortFunc(s.Followers, byID)
	slices.SortFunc(s.Conflicts, mtc.CompareCosignerIDs)
	slices.SortFunc(s.Missing, mtc.CompareCosignerIDs)
	return s
}
