package lint

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/mtc"
	zx509 "github.com/zmap/zcrypto/x509"
	zlintlint "github.com/zmap/zlint/v3/lint"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/mod/sumdb/tlog"
)

func testTemplate(t *testing.T, params mldsa.Parameters) *mtc.Template {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return &mtc.Template{
		CAID:        mtc.MustParseTrustAnchorID("66252.1"),
		IssuedAt:    time.Now(),
		PublicKey:   key.Public().(*mldsa.PublicKey),
		DNSNames:    []string{"example.com", "*.example.com"},
		IPAddresses: []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2001:4860:4860::8888")},
	}
}

func testTBS(t *testing.T, tmpl *mtc.Template) []byte {
	t.Helper()
	tbs, err := mtc.TBSCertificate(tmpl)
	if err != nil {
		t.Fatal(err)
	}
	return tbs
}

// hashStorage is an in-memory tlog.HashReader.
type hashStorage []tlog.Hash

func (s hashStorage) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, x := range indexes {
		if x >= int64(len(s)) {
			return nil, fmt.Errorf("hash %d not stored", x)
		}
		out[i] = s[x]
	}
	return out, nil
}

// testProof sets the serial of tbs to index, and returns the subtree hash and
// inclusion proof for [start, end) in a tree of end entries, where entry index
// is the log entry of tbs and the others are arbitrary.
func testProof(t *testing.T, tbs []byte, index, start, end int64) (tlog.Hash, torchwood.RecordInSubtreeProof) {
	t.Helper()
	if err := mtc.SetSerial(tbs, index); err != nil {
		t.Fatal(err)
	}
	entry, err := mtc.LogEntry(tbs)
	if err != nil {
		t.Fatal(err)
	}
	var s hashStorage
	for i := range end {
		data := fmt.Appendf(nil, "entry %d", i)
		if i == index {
			data = entry
		}
		hashes, err := tlog.StoredHashes(i, data, s)
		if err != nil {
			t.Fatal(err)
		}
		s = append(s, hashes...)
	}
	hash, err := torchwood.SubtreeHash(start, end, s)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := torchwood.ProveRecordInSubtree(start, end, index, s)
	if err != nil {
		t.Fatal(err)
	}
	return hash, proof
}

type testCosigner struct {
	Cosigner
	signer *torchwood.CosignatureSigner
}

func newTestCosigner(t *testing.T, id string) testCosigner {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	s, err := torchwood.NewCosignatureSigner("oid/1.3.6.1.4.1."+id, key)
	if err != nil {
		t.Fatal(err)
	}
	return testCosigner{
		Cosigner: Cosigner{ID: mtc.MustParseTrustAnchorID(id), Key: key.Public().(*mldsa.PublicKey)},
		signer:   s,
	}
}

// testCertificate returns the Certificate for a TBSCertificate and a proof.
func testCertificate(t *testing.T, tbs []byte, p *mtc.Proof) []byte {
	t.Helper()
	proof, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := mtc.Certificate(tbs, proof)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func standaloneCert(t *testing.T, tbs []byte, cosigners ...testCosigner) []byte {
	t.Helper()
	const index, start, end = 9, 8, 13
	hash, proof := testProof(t, tbs, index, start, end)
	var cosignatures []mtc.Cosignature
	for _, c := range cosigners {
		sig, err := c.signer.SignSubtreeRaw("oid/1.3.6.1.4.1.66252.1.0.1", start, end, hash)
		if err != nil {
			t.Fatal(err)
		}
		cosignatures = append(cosignatures, mtc.Cosignature{CosignerID: c.ID, Signature: sig})
	}
	return testCertificate(t, tbs, &mtc.Proof{
		Start: start, End: end, InclusionProof: proof, Cosignatures: cosignatures})
}

// failedLints returns the names of the failed lints in err, or fails the test
// if err is not an *Error.
func failedLints(t *testing.T, err error) []string {
	t.Helper()
	var lintErr *Error
	if !errors.As(err, &lintErr) {
		t.Fatalf("got %v, want *Error", err)
	}
	var names []string
	for _, r := range lintErr.Results {
		names = append(names, r.Name)
	}
	return names
}

func TestPreIssuance(t *testing.T) {
	l, err := PreIssuance()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ML-DSA-44", func(t *testing.T) {
		if err := l.Lint(testTBS(t, testTemplate(t, mldsa.MLDSA44()))); err != nil {
			t.Error(err)
		}
	})
	for name, key := range testClassicalKeys(t) {
		t.Run(name, func(t *testing.T) {
			tmpl := testTemplate(t, mldsa.MLDSA44())
			tmpl.PublicKey = key
			if err := l.Lint(testTBS(t, tmpl)); err != nil {
				t.Error(err)
			}
		})
	}
}

// testClassicalKeys returns RSA keys and an ECDSA key for each curve of the
// profile.
func testClassicalKeys(t *testing.T) map[string]crypto.PublicKey {
	t.Helper()
	keys := make(map[string]crypto.PublicKey)
	for _, bits := range []int{2048, 3072} {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		keys[fmt.Sprintf("RSA-%d", bits)] = &key.PublicKey
	}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[curve.Params().Name] = &key.PublicKey
	}
	return keys
}

// TestKeyEncodingLint checks that the lint for the encoding of the subject
// public key algorithm is only ignored for ML-DSA-44 keys.
func TestKeyEncodingLint(t *testing.T) {
	const name = "e_algorithm_identifier_improper_encoding"
	for lint := range ignoredForMLDSA {
		registered := slices.Contains(zlintlint.GlobalRegistry().Names(), lint)
		if !registered || ignored[lint] {
			t.Fatalf("%s: registered = %v, always ignored = %v", lint, registered, ignored[lint])
		}
	}
	if !ignoredForMLDSA[name] {
		t.Fatalf("%s is not ignored for ML-DSA-44 keys", name)
	}
	parse := func(tmpl *mtc.Template) *zx509.Certificate {
		der, err := mtc.Certificate(testTBS(t, tmpl), mtc.PlaceholderProof())
		if err != nil {
			t.Fatal(err)
		}
		cert, err := zx509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	if !hasMLDSAKey(parse(testTemplate(t, mldsa.MLDSA44()))) {
		t.Error("ML-DSA-44 key is not recognized")
	}
	for name, key := range testClassicalKeys(t) {
		tmpl := testTemplate(t, mldsa.MLDSA44())
		tmpl.PublicKey = key
		if hasMLDSAKey(parse(tmpl)) {
			t.Errorf("%s key is recognized as ML-DSA-44", name)
		}
	}

	// mtc.TBSCertificate doesn't encode other ML-DSA parameter sets, so swap
	// the SubjectPublicKeyInfo of an ML-DSA-44 key for an ML-DSA-65 one.
	l, err := PreIssuance()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := testTemplate(t, mldsa.MLDSA44())
	spki44, err := x509.MarshalPKIXPublicKey(tmpl.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	key65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	spki65, err := x509.MarshalPKIXPublicKey(key65.Public())
	if err != nil {
		t.Fatal(err)
	}
	var fields cryptobyte.String
	if tbs := cryptobyte.String(testTBS(t, tmpl)); !tbs.ReadASN1(&fields, cryptobyte_asn1.SEQUENCE) ||
		bytes.Count(fields, spki44) != 1 {
		t.Fatal("SubjectPublicKeyInfo not found once in the TBSCertificate")
	}
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(bytes.Replace(fields, spki44, spki65, 1))
	})
	names := failedLints(t, l.Lint(b.BytesOrPanic()))
	if !slices.Equal(names, []string{name}) {
		t.Errorf("failed lints for an ML-DSA-65 key are %v, want %s", names, name)
	}
}

func TestPreIssuanceFailure(t *testing.T) {
	l, err := PreIssuance()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := testTemplate(t, mldsa.MLDSA44())
	tmpl.IPAddresses = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	names := failedLints(t, l.Lint(testTBS(t, tmpl)))
	if !slices.Contains(names, "e_ext_san_contains_reserved_ip") {
		t.Errorf("failed lints %v don't include e_ext_san_contains_reserved_ip", names)
	}
}

func TestPreIssuanceRejectsCertificate(t *testing.T) {
	l, err := PreIssuance()
	if err != nil {
		t.Fatal(err)
	}
	tbs := testTBS(t, testTemplate(t, mldsa.MLDSA44()))
	cert, err := mtc.Certificate(tbs, mtc.PlaceholderProof())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Lint(cert); err == nil {
		t.Error("linted a Certificate as a TBSCertificate")
	}
}

func TestStandalone(t *testing.T) {
	mirror := newTestCosigner(t, "66252.0")
	ca := newTestCosigner(t, "66252.1")
	other := newTestCosigner(t, "66252.2")
	mirror2 := newTestCosigner(t, "66252.3")
	l, err := Standalone([]Cosigner{ca.Cosigner}, []Cosigner{mirror.Cosigner, mirror2.Cosigner})
	if err != nil {
		t.Fatal(err)
	}
	tbs := testTBS(t, testTemplate(t, mldsa.MLDSA44()))

	t.Run("valid", func(t *testing.T) {
		if err := l.Lint(standaloneCert(t, tbs, mirror, ca)); err != nil {
			t.Error(err)
		}
	})
	t.Run("extra cosigner", func(t *testing.T) {
		if err := l.Lint(standaloneCert(t, tbs, mirror, ca, other)); err != nil {
			t.Error(err)
		}
	})
	t.Run("other mirror", func(t *testing.T) {
		if err := l.Lint(standaloneCert(t, tbs, ca, mirror2)); err != nil {
			t.Error(err)
		}
	})
	t.Run("both mirrors", func(t *testing.T) {
		if err := l.Lint(standaloneCert(t, tbs, mirror, ca, mirror2)); err != nil {
			t.Error(err)
		}
	})
	t.Run("missing CA cosigner", func(t *testing.T) {
		// The CA cosigner has a lint of its own.
		names := failedLints(t, l.Lint(standaloneCert(t, tbs, mirror)))
		if want := []string{"e_mtc_proof_verifies", "w_mtc_ca_cosignature_missing"}; !slices.Equal(names, want) {
			t.Errorf("failed lints = %v, want %v", names, want)
		}
	})
	t.Run("no mirror", func(t *testing.T) {
		names := failedLints(t, l.Lint(standaloneCert(t, tbs, ca)))
		if !slices.Equal(names, []string{"e_mtc_proof_verifies"}) {
			t.Errorf("failed lints = %v, want [e_mtc_proof_verifies]", names)
		}
		noMirrors, err := Standalone([]Cosigner{ca.Cosigner}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := noMirrors.Lint(standaloneCert(t, tbs, ca)); err != nil {
			t.Error(err)
		}
	})
	for _, forged := range []testCosigner{ca, mirror, mirror2} {
		t.Run("wrong key for "+forged.ID.String(), func(t *testing.T) {
			cosigners := []testCosigner{mirror, ca, mirror2}
			for i := range cosigners {
				if cosigners[i].ID == forged.ID {
					cosigners[i].signer = other.signer
				}
			}
			names := failedLints(t, l.Lint(standaloneCert(t, tbs, cosigners...)))
			if !slices.Equal(names, []string{"e_mtc_proof_verifies"}) {
				t.Errorf("failed lints = %v, want [e_mtc_proof_verifies]", names)
			}
		})
	}
	t.Run("TBSCertificate", func(t *testing.T) {
		if err := l.Lint(tbs); err == nil {
			t.Error("linted a TBSCertificate as a Certificate")
		}
	})
}

func TestLandmark(t *testing.T) {
	const index, start, end = 9, 0, 16
	tbs := testTBS(t, testTemplate(t, mldsa.MLDSA44()))
	hash, proof := testProof(t, tbs, index, start, end)
	cert := testCertificate(t, tbs, &mtc.Proof{Start: start, End: end, InclusionProof: proof})

	l, err := Landmark([2]Subtree{{Start: start, End: end, Hash: hash}, {Start: 16, End: 18}})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Lint(cert); err != nil {
		t.Error(err)
	}

	l, err = Landmark([2]Subtree{{Start: start, End: end}, {Start: 16, End: 18}})
	if err != nil {
		t.Fatal(err)
	}
	names := failedLints(t, l.Lint(cert))
	if !slices.Equal(names, []string{"e_mtc_proof_verifies"}) {
		t.Errorf("failed lints = %v, want [e_mtc_proof_verifies]", names)
	}
}

func TestIgnoredLintsExist(t *testing.T) {
	ignored["e_no_such_lint"] = true
	defer delete(ignored, "e_no_such_lint")
	if _, err := PreIssuance(); err == nil {
		t.Error("unknown ignored lint was accepted")
	}
}
