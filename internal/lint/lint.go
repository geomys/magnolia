// Package lint lints Magnolia certificates with zlint.
package lint

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"text/template"

	"geomys.org/magnolia/internal/mtc"
	zx509 "github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3"
	zlintlint "github.com/zmap/zlint/v3/lint"
	"golang.org/x/mod/sumdb/tlog"
)

// ignored are the lints that don't apply to MTCs or to the profile,
// with the reasons listed in doc/profile.md.
var ignored = map[string]bool{
	// id-alg-mtcProof is not a BRs signature algorithm, but CQRP allows it.
	"e_signature_algorithm_not_supported": true,
	// AIA is a SHOULD since SC-104.
	"e_sub_cert_aia_missing": true,
	// AIA is a SHOULD since SC-104.
	"w_sub_cert_aia_does_not_contain_issuing_ca_url": true,
	// The BRs don't recommend it.
	"w_ext_subject_key_identifier_missing_sub_cert": true,
	// MTCs have no SCTs.
	"n_ct_sct_policy_count_unsatisfied": true,
}

// ignoredForMLDSA are ignored for certificates with an ML-DSA-44 subject key.
var ignoredForMLDSA = map[string]bool{
	// The BRs only list RSA and ECDSA key encodings, but CQRP allows ML-DSA.
	"e_algorithm_identifier_improper_encoding": true,
}

// hasMLDSAKey reports whether the subject public key of cert is ML-DSA-44.
func hasMLDSAKey(cert *zx509.Certificate) bool {
	return cert.PublicKeyAlgorithmOID.String() == "2.16.840.1.101.3.4.3.17"
}

// A Linter lints certificates with zlint, skipping the lints listed in
// doc/profile.md. Any result other than pass, NA, or NE is a failure.
//
// A Linter is safe for concurrent use.
type Linter struct {
	registry zlintlint.Registry

	// preIssuance, standalone, and landmark are the configurations of the
	// last certificate linted by each method.
	preIssuance, standalone, landmark configMemo
}

// New returns a Linter.
func New() (*Linter, error) {
	// Filter fails if any excluded name is not a registered lint, which
	// catches lints renamed or removed by zlint updates.
	registry, err := zlintlint.GlobalRegistry().Filter(zlintlint.FilterOptions{
		ExcludeNames: slices.Sorted(maps.Keys(ignored)),
		ExcludeSources: []zlintlint.LintSource{
			// Magnolia doesn't issue EV certificates.
			zlintlint.CABFEVGuidelines,
			// Magnolia doesn't use the ETSI EN 319 412-5 qcStatements extension.
			zlintlint.EtsiEsi,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("filtering zlint registry: %w", err)
	}
	return &Linter{registry: registry}, nil
}

// PreIssuance lints a TBSCertificate before its entry is added to the log, as
// returned by [mtc.TBSCertificate]. It builds the certificate with
// [mtc.PlaceholderProof]. It returns an [*Error] if any lint fails.
func (l *Linter) PreIssuance(tbs []byte) error {
	cert, err := mtc.Certificate(tbs, mtc.PlaceholderProof())
	if err != nil {
		return fmt.Errorf("building placeholder certificate: %w", err)
	}
	return l.lint(cert, config{}, &l.preIssuance)
}

// A Cosigner is a cosigner. Standalone certificates carry its signatures.
type Cosigner struct {
	ID  mtc.TrustAnchorID
	Key *mldsa.PublicKey
}

// Standalone lints a standalone certificate, which must carry valid
// cosignatures from all of cas and, if there are any mirrors, from at least
// one of them. Cosignatures from additional mirrors must be valid too. It
// returns an [*Error] if any lint fails.
func (l *Linter) Standalone(cert []byte, cas, mirrors []Cosigner) error {
	if len(cas) == 0 {
		return errors.New("no CA cosigners")
	}
	c := config{Mode: "standalone"}
	var err error
	if c.Cosigners, err = configCosigners(cas); err != nil {
		return err
	}
	if c.Mirrors, err = configCosigners(mirrors); err != nil {
		return err
	}
	return l.lint(cert, c, &l.standalone)
}

func configCosigners(cosigners []Cosigner) ([]configCosigner, error) {
	var cs []configCosigner
	for _, cosigner := range cosigners {
		if cosigner.ID == (mtc.TrustAnchorID{}) || cosigner.Key == nil {
			return nil, errors.New("missing cosigner ID or key")
		}
		spki, err := x509.MarshalPKIXPublicKey(cosigner.Key)
		if err != nil {
			return nil, fmt.Errorf("cosigner %v: %w", cosigner.ID, err)
		}
		cs = append(cs, configCosigner{
			ID:        cosigner.ID.String(),
			PublicKey: base64.StdEncoding.EncodeToString(spki),
		})
	}
	return cs, nil
}

// A Subtree is a landmark subtree.
type Subtree struct {
	Start, End int64
	Hash       tlog.Hash
}

// Landmark lints a landmark-relative certificate of one landmark. subtrees
// are the two landmark subtrees of that landmark
// (draft-ietf-plants-merkle-tree-certs-07, Section 6.4.1). It returns an
// [*Error] if any lint fails.
func (l *Linter) Landmark(cert []byte, subtrees [2]Subtree) error {
	c := config{Mode: "landmark"}
	for _, s := range subtrees {
		c.Subtrees = append(c.Subtrees, configSubtree{
			Start: s.Start, End: s.End, Hash: hex.EncodeToString(s.Hash[:]),
		})
	}
	return l.lint(cert, c, &l.landmark)
}

// config is the configuration of e_mtc_proof_verifies.
type config struct {
	Mode      string
	Cosigners []configCosigner
	Mirrors   []configCosigner
	Subtrees  []configSubtree
}

type configCosigner struct {
	ID        string // ASCII representation
	PublicKey string // base64-encoded SubjectPublicKeyInfo
}

type configSubtree struct {
	Start, End int64
	Hash       string // hex-encoded
}

// configTemplate renders a [config] as TOML. The values are digits, dots,
// base64, and hex, so they need no escaping.
var configTemplate = template.Must(template.New("config").Parse(`[e_mtc_proof_verifies]
Mode = "{{.Mode}}"
{{range .Cosigners}}
[[e_mtc_proof_verifies.Cosigners]]
ID = "{{.ID}}"
PublicKey = "{{.PublicKey}}"
{{end}}
{{- range .Mirrors}}
[[e_mtc_proof_verifies.Mirrors]]
ID = "{{.ID}}"
PublicKey = "{{.PublicKey}}"
{{end}}
{{- range .Subtrees}}
[[e_mtc_proof_verifies.Subtrees]]
Start = {{.Start}}
End = {{.End}}
Hash = "{{.Hash}}"
{{end}}`))

// A configured is a registry with the configuration of one certificate.
type configured struct {
	zlintlint.Registry
	config zlintlint.Configuration
}

func (c configured) GetConfiguration() zlintlint.Configuration { return c.config }

// A configMemo remembers the zlint configuration of the last certificate.
// Consecutive certificates mostly have the same cosigners or subtrees, and
// parsing the configuration of a certificate with three cosigners takes a
// third as long as linting it.
type configMemo struct {
	last atomic.Pointer[parsedConfig]
}

type parsedConfig struct {
	toml   string
	config zlintlint.Configuration
}

// parse returns the zlint configuration for c.
func (m *configMemo) parse(c config) (zlintlint.Configuration, error) {
	var b strings.Builder
	if err := configTemplate.Execute(&b, c); err != nil {
		return zlintlint.Configuration{}, fmt.Errorf("rendering zlint configuration: %w", err)
	}
	toml := b.String()
	if last := m.last.Load(); last != nil && last.toml == toml {
		return last.config, nil
	}
	zc, err := zlintlint.NewConfigFromString(toml)
	if err != nil {
		return zlintlint.Configuration{}, fmt.Errorf("parsing zlint configuration: %w", err)
	}
	m.last.Store(&parsedConfig{toml, zc})
	return zc, nil
}

// lint lints a Certificate, with c as the configuration of
// e_mtc_proof_verifies. m is the memo of the calling method.
func (l *Linter) lint(der []byte, c config, m *configMemo) error {
	zc, err := m.parse(c)
	if err != nil {
		return err
	}
	cert, err := zx509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parsing certificate: %w", err)
	}
	rs := zlint.LintCertificateEx(cert, configured{l.registry, zc})
	var failed []Result
	for name, r := range rs.Results {
		switch r.Status {
		case zlintlint.Pass, zlintlint.NA, zlintlint.NE:
			continue
		}
		if ignoredForMLDSA[name] && hasMLDSAKey(cert) {
			continue
		}
		failed = append(failed, Result{Name: name, Status: r.Status.String(), Details: r.Details})
	}
	if len(failed) == 0 {
		return nil
	}
	slices.SortFunc(failed, func(a, b Result) int { return strings.Compare(a.Name, b.Name) })
	return &Error{Results: failed}
}

// An Error lists the lints that failed.
type Error struct {
	Results []Result
}

// A Result is the result of a failed lint.
type Result struct {
	Name    string
	Status  string
	Details string
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("failed lints: ")
	for i, r := range e.Results {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s (%s", r.Name, r.Status)
		if r.Details != "" {
			fmt.Fprintf(&b, ": %s", r.Details)
		}
		b.WriteString(")")
	}
	return b.String()
}
