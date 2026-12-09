package cosigners_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/cosigners"
	"geomys.org/magnolia/internal/mtc"
)

const (
	testRealm = "UNTRUSTED_VALIDATION_ONLY"
	prodRealm = "PUBLICLY_TRUSTED"
)

// newMirror returns a mirror with a new key.
func newMirror(t testing.TB, id string, state cosigners.State, realm string) cosigners.Mirror {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	v, err := torchwood.NewCosignatureVerifierFromKey("oid/1.3.6.1.4.1."+id, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return cosigners.Mirror{
		ID:               mtc.MustParseTrustAnchorID(id),
		Verifier:         v,
		SubmissionPrefix: "https://" + id + ".mirror.example",
		State:            state,
		Realm:            realm,
	}
}

func parse(t testing.TB, mirrors ...cosigners.Mirror) *cosigners.List {
	t.Helper()
	jsonData, pemData, err := cosigners.Marshal(mirrors)
	if err != nil {
		t.Fatal(err)
	}
	l, err := cosigners.Parse(jsonData, pemData)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Skipped) != 0 {
		t.Fatalf("skipped mirrors: %v", l.Skipped)
	}
	return l
}

// describe returns the IDs, keys, and prefixes of mirrors.
func describe(mirrors []cosigners.Mirror) []string {
	s := []string{}
	for _, m := range mirrors {
		s = append(s, m.Verifier.String()+" "+m.SubmissionPrefix)
	}
	return s
}

func ids(list []mtc.TrustAnchorID) string {
	var s []string
	for _, id := range list {
		s = append(s, id.String())
	}
	return strings.Join(s, " ")
}

// TestPublished parses a copy of the list published by Chrome.
func TestPublished(t *testing.T) {
	l, err := cosigners.Load("testdata")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Skipped) != 0 {
		t.Errorf("skipped mirrors: %v", l.Skipped)
	}
	var got []string
	for _, m := range l.Mirrors {
		if m.Verifier.Name() != "oid/1.3.6.1.4.1."+m.ID.String() {
			t.Errorf("mirror %v is named %q", m.ID, m.Verifier.Name())
		}
		got = append(got, fmt.Sprintf("%v %s %s %s", m.ID, m.State, m.Realm, m.SubmissionPrefix))
	}
	// Mirrors are ordered like cosigner IDs, with the shorter encodings first.
	want := []string{
		"11129.11.99.4 USABLE UNTRUSTED_VALIDATION_ONLY https://mirror1.test.mtcs.dev",
		"44494.3.2.1 USABLE UNTRUSTED_VALIDATION_ONLY https://mirror.mtc-staging.trustasia.com",
		"66252.128.0 USABLE UNTRUSTED_VALIDATION_ONLY https://witness.navigli.sunlight.geomys.org",
		"67775.1.2.1 USABLE UNTRUSTED_VALIDATION_ONLY https://mtc-mirror.automation.navercloudtrust.com",
		"6449.5.2.2.1 USABLE UNTRUSTED_VALIDATION_ONLY https://mirrora.sub.mtclabs.sectigo.com",
		"52580.200109.2.1000 USABLE UNTRUSTED_VALIDATION_ONLY https://phase2.mtc.digicert.dev/plants/mirror",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got mirrors\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The key of each mirror is the one with the hash in the entry.
	jsonData, err := os.ReadFile(filepath.Join("testdata", "cosigners.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range l.Mirrors {
		spki, err := x509.MarshalPKIXPublicKey(m.Verifier.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(spki)
		if !strings.Contains(string(jsonData), hex.EncodeToString(hash[:])) {
			t.Errorf("the hash of the key of mirror %v is not in cosigners.json", m.ID)
		}
	}
}

func TestMarshal(t *testing.T) {
	mirrors := []cosigners.Mirror{
		newMirror(t, "66252.99999.3", cosigners.Usable, testRealm),
		newMirror(t, "66252.99999.4", cosigners.Frozen, prodRealm),
		newMirror(t, "66252.99999.5", "", ""),
	}
	l := parse(t, mirrors...)
	if got, want := describe(l.Mirrors), describe(mirrors); !slices.Equal(got, want) {
		t.Errorf("got mirrors %q, want %q", got, want)
	}
	for i, m := range l.Mirrors {
		if m.ID != mirrors[i].ID || m.State != mirrors[i].State || m.Realm != mirrors[i].Realm {
			t.Errorf("mirror %d: got %v %q %q", i, m.ID, m.State, m.Realm)
		}
	}

	// A list with no mirrors is valid.
	if l := parse(t); len(l.Mirrors) != 0 {
		t.Errorf("got %d mirrors from an empty list", len(l.Mirrors))
	}
}

// TestManual parses a list written by hand, with only the fields of a mirror
// that is not in the published list.
func TestManual(t *testing.T) {
	m := newMirror(t, "66252.99999.3", "", "")
	spki, err := x509.MarshalPKIXPublicKey(m.Verifier.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(spki)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cosigners.json"), []byte(`{
  "mirrors": [
    {
      "friendly_name": "Example Mirror",
      "base_id": "66252.99999.3",
      "submission_prefix": "https://mirror.example/submit",
      "key_sha256": "`+hex.EncodeToString(hash[:])+`"
    }
  ]
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cosigners.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := cosigners.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Skipped) != 0 || len(l.Mirrors) != 1 {
		t.Fatalf("got %d mirrors, skipped %v", len(l.Mirrors), l.Skipped)
	}
	got := l.Mirrors[0]
	if got.Verifier.String() != m.Verifier.String() || got.SubmissionPrefix != "https://mirror.example/submit" ||
		got.State != "" || got.Realm != "" {
		t.Errorf("got mirror %+v", got)
	}

	if _, err := cosigners.Load(t.TempDir()); err == nil {
		t.Error("Load of an empty directory returned no error")
	}
}

func TestSkipped(t *testing.T) {
	good := newMirror(t, "66252.99999.3", cosigners.Usable, testRealm)
	other := newMirror(t, "66252.99999.4", cosigners.Usable, testRealm)
	goodJSON, goodPEM, err := cosigners.Marshal([]cosigners.Mirror{good, other})
	if err != nil {
		t.Fatal(err)
	}
	_, otherPEM, err := cosigners.Marshal([]cosigners.Mirror{other})
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	edHash := sha256.Sum256(edSPKI)
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edSPKI})
	goodHash := strings.Split(strings.SplitN(string(goodJSON), `"key_sha256": "`, 2)[1], `"`)[0]

	// Each case breaks the entry of the first mirror. The second mirror is
	// still parsed.
	for name, tt := range map[string]struct {
		old, new string // in cosigners.json
		pem      []byte
		err      string
	}{
		"invalid ID":       {old: `"66252.99999.3"`, new: `"66252.x"`, err: "invalid base_id"},
		"duplicate ID":     {old: `"66252.99999.3"`, new: `"66252.99999.4"`, err: "used by 2 mirrors"},
		"issuer":           {old: `"MIRROR"`, new: `"ISSUER"`, err: `type is "ISSUER"`},
		"invalid hash":     {old: goodHash, new: "abcd", err: "invalid key_sha256"},
		"missing key":      {pem: otherPEM, err: "is not in cosigners.pem"},
		"Ed25519 key":      {old: goodHash, new: hex.EncodeToString(edHash[:]), pem: slices.Concat(goodPEM, edPEM), err: "not an ML-DSA key"},
		"no prefix":        {old: `"https://66252.99999.3.mirror.example"`, new: `""`, err: "submission prefix"},
		"trailing slash":   {old: `66252.99999.3.mirror.example"`, new: `66252.99999.3.mirror.example/"`, err: "trailing slash"},
		"not an https URL": {old: `"https://66252.99999.3.`, new: `"ftp://66252.99999.3.`, err: "http or https"},
	} {
		t.Run(name, func(t *testing.T) {
			jsonData, pemData := string(goodJSON), goodPEM
			if tt.old != "" {
				if !strings.Contains(jsonData, tt.old) {
					t.Fatalf("%q is not in cosigners.json", tt.old)
				}
				jsonData = strings.Replace(jsonData, tt.old, tt.new, 1)
			}
			if tt.pem != nil {
				pemData = tt.pem
			}
			l, err := cosigners.Parse([]byte(jsonData), pemData)
			if err != nil {
				t.Fatal(err)
			}
			if name == "duplicate ID" {
				if len(l.Mirrors) != 0 || len(l.Skipped) != 2 {
					t.Fatalf("got %d mirrors, skipped %v", len(l.Mirrors), l.Skipped)
				}
			} else if len(l.Mirrors) != 1 || l.Mirrors[0].ID != other.ID || len(l.Skipped) != 1 {
				t.Fatalf("got %d mirrors, skipped %v", len(l.Mirrors), l.Skipped)
			}
			if !strings.Contains(l.Skipped[0].Error(), tt.err) {
				t.Errorf("got error %q, want one with %q", l.Skipped[0], tt.err)
			}
		})
	}

	// The whole list is rejected if either file is malformed.
	if _, err := cosigners.Parse(goodJSON[:len(goodJSON)/2], goodPEM); err == nil {
		t.Error("Parse of truncated cosigners.json returned no error")
	}
	if _, err := cosigners.Parse(goodJSON, goodPEM[:len(goodPEM)-100]); err == nil {
		t.Error("Parse of truncated cosigners.pem returned no error")
	}
}

func TestSelect(t *testing.T) {
	const (
		usable    = "66252.99999.1"
		qualified = "66252.99999.2"
		candidate = "66252.99999.3"
		frozen    = "66252.99999.4"
		removed   = "66252.99999.5"
		unset     = "66252.99999.6"
		prod      = "66252.99999.7"
		ours      = "66252.99999.8"
		extra     = "66252.99999.9"
	)
	published := parse(t,
		newMirror(t, usable, cosigners.Usable, testRealm),
		newMirror(t, qualified, cosigners.Qualified, testRealm),
		newMirror(t, candidate, cosigners.Candidate, testRealm),
		newMirror(t, frozen, cosigners.Frozen, testRealm),
		newMirror(t, removed, cosigners.Removed, testRealm),
		newMirror(t, unset, "UNSET", testRealm),
		newMirror(t, prod, cosigners.Usable, prodRealm),
		newMirror(t, ours, cosigners.Usable, testRealm),
	)
	find := func(id string) cosigners.Mirror {
		for _, m := range published.Mirrors {
			if m.ID.String() == id {
				return m
			}
		}
		t.Fatalf("no mirror %s", id)
		panic("unreachable")
	}
	// changed returns a manual entry for a published mirror, with a
	// different key and prefix.
	changed := func(id string) cosigners.Mirror {
		m := newMirror(t, id, "", "")
		m.SubmissionPrefix = "https://manual.example/" + id
		return m
	}
	extraMirror := newMirror(t, extra, cosigners.Removed, prodRealm)
	manualProd := changed(prod)
	all := []string{usable, qualified, candidate, frozen, removed, unset, prod, ours, extra}

	for name, tt := range map[string]struct {
		published *cosigners.List
		manual    []cosigners.Mirror
		allowed   []string
		// The expected IDs. The mirrors are the published ones, unless they
		// are in manualMirrors.
		cosigners, followers, conflicts, missing string
		manualMirrors                            []cosigners.Mirror
	}{
		"nothing allowed": {
			published: published,
			followers: "1 2 3 8",
		},
		"everything allowed": {
			published: published,
			allowed:   all,
			cosigners: "1 8", followers: "2 3",
			missing: "2 3 4 5 6 7 9",
		},
		"own mirror not allowed": {
			published: published,
			allowed:   []string{usable, usable},
			cosigners: "1", followers: "2 3 8",
		},
		"manual only": {
			manual:    []cosigners.Mirror{extraMirror, find(usable)},
			allowed:   []string{extra, qualified},
			cosigners: "9", followers: "1",
			missing: "2",
		},
		"manual mirror that is not published": {
			published: published,
			manual:    []cosigners.Mirror{extraMirror},
			allowed:   []string{extra, usable},
			cosigners: "1 9", followers: "2 3 8",
		},
		"manual mirror of the other realm": {
			published: published,
			manual:    []cosigners.Mirror{manualProd},
			allowed:   []string{prod},
			cosigners: "7", followers: "1 2 3 8",
			manualMirrors: []cosigners.Mirror{manualProd},
		},
		"manual mirrors that match": {
			published: published,
			manual:    []cosigners.Mirror{find(usable), find(candidate), find(frozen)},
			allowed:   []string{usable, candidate, frozen},
			cosigners: "1", followers: "2 3 8",
			missing: "3 4",
		},
		"manual mirrors that differ": {
			published: published,
			manual:    []cosigners.Mirror{changed(usable), changed(candidate), changed(frozen)},
			allowed:   []string{usable, candidate, frozen, ours},
			cosigners: "8", followers: "1 2 3",
			conflicts: "1 3 4", missing: "1 3 4",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var manual *cosigners.List
			if tt.manual != nil {
				manual = parse(t, tt.manual...)
			}
			var allowed []mtc.TrustAnchorID
			for _, id := range tt.allowed {
				allowed = append(allowed, mtc.MustParseTrustAnchorID(id))
			}
			s := cosigners.Select(tt.published, manual, testRealm, allowed)

			expand := func(short string) (ids []string, mirrors []cosigners.Mirror) {
				for _, n := range strings.Fields(short) {
					id := "66252.99999." + n
					ids = append(ids, id)
					if i := slices.IndexFunc(tt.manualMirrors, func(m cosigners.Mirror) bool {
						return m.ID.String() == id
					}); i >= 0 {
						mirrors = append(mirrors, tt.manualMirrors[i])
					} else if id == extra {
						mirrors = append(mirrors, extraMirror)
					} else {
						mirrors = append(mirrors, find(id))
					}
				}
				return ids, mirrors
			}
			_, wantCosigners := expand(tt.cosigners)
			if got, want := describe(s.Cosigners), describe(wantCosigners); !slices.Equal(got, want) {
				t.Errorf("got cosigners\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			_, wantFollowers := expand(tt.followers)
			if got, want := describe(s.Followers), describe(wantFollowers); !slices.Equal(got, want) {
				t.Errorf("got followers\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			wantConflicts, _ := expand(tt.conflicts)
			if got, want := ids(s.Conflicts), strings.Join(wantConflicts, " "); got != want {
				t.Errorf("got conflicts %q, want %q", got, want)
			}
			wantMissing, _ := expand(tt.missing)
			if got, want := ids(s.Missing), strings.Join(wantMissing, " "); got != want {
				t.Errorf("got missing %q, want %q", got, want)
			}
		})
	}
}
