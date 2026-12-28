package signer_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	mathrand "math/rand/v2"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/mtc"
	"geomys.org/magnolia/internal/signer"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/mod/sumdb/tlog"
)

// crlMessages are the messages of the crl step of a script. Only those with a
// name that starts with "crl" are CRLs.
var crlMessages = sync.OnceValue(func() map[string][]byte {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"},
		NotBefore: now, NotAfter: now.AddDate(1, 0, 0), SubjectKeyId: []byte{1},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, k.Public(), k)
	must(err)
	ca, err = x509.ParseCertificate(der)
	must(err)

	m := map[string][]byte{"empty": {}, "certificate": ca.RawTBSCertificate}
	crl := func(name string, tmpl *x509.RevocationList) {
		tmpl.Number = big.NewInt(1)
		tmpl.NextUpdate = tmpl.ThisUpdate.AddDate(0, 0, 10)
		der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca, k)
		must(err)
		l, err := x509.ParseRevocationList(der)
		must(err)
		m[name] = l.RawTBSRevocationList
	}
	crl("crl", &x509.RevocationList{ThisUpdate: now})
	crl("crl-revoked", &x509.RevocationList{ThisUpdate: now, RevokedCertificateEntries: []x509.RevocationListEntry{
		{SerialNumber: big.NewInt(1<<48 + 1), RevocationTime: now, ReasonCode: 1}}})
	crl("crl-2050", &x509.RevocationList{ThisUpdate: time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC)})
	m["trailing-data"] = append(bytes.Clone(m["crl"]), 0)
	m["signed-crl"] = signedStructure(m["crl"])

	// A v1 CRL is like a v2 one, without the version. A v1 certificate is like
	// a v3 one, without the version. If its serial number is 1, it only differs
	// from a v2 CRL in the validity.
	withoutFirst := func(tbs []byte) []byte {
		s := cryptobyte.String(tbs)
		var tag cryptobyte_asn1.Tag
		var first cryptobyte.String
		if !s.ReadASN1(&s, cryptobyte_asn1.SEQUENCE) || !s.ReadAnyASN1(&first, &tag) {
			panic("malformed message")
		}
		return sequence(s)
	}
	m["v1-crl"] = withoutFirst(m["crl"])
	m["v1-certificate"] = withoutFirst(m["certificate"])

	der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: ca.Subject}, k)
	must(err)
	csr, err := x509.ParseCertificateRequest(der)
	must(err)
	m["csr"] = csr.RawTBSCertificateRequest

	der, err = ocsp.CreateResponse(ca, ca, ocsp.Response{SerialNumber: big.NewInt(1), ThisUpdate: now, NextUpdate: now}, k)
	must(err)
	resp, err := ocsp.ParseResponse(der, nil)
	must(err)
	m["ocsp"] = resp.TBSResponseData

	mk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	must(err)
	r := &recorder{Signer: mk}
	s, err := torchwood.NewCosignatureSigner("example.com/ca", r)
	must(err)
	_, err = s.SignSubtreeRaw(origin("issuance"), 0, 1, tlog.RecordHash(nil))
	must(err)
	m["subtree"] = r.msg
	_, err = s.Sign([]byte(torchwood.Checkpoint{Origin: origin("issuance"), Tree: tlog.Tree{N: 1}}.String()))
	must(err)
	m["checkpoint"] = r.msg
	return m
})

// A recorder records the last message signed by a key.
type recorder struct {
	crypto.Signer
	msg []byte
}

func (r *recorder) Sign(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.msg = bytes.Clone(msg)
	return r.Signer.Sign(rand, msg, opts)
}

func sequence(contents ...[]byte) []byte {
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddBytes(bytes.Join(contents, nil)) })
	return b.BytesOrPanic()
}

// signedStructure returns a Certificate, a CertificateList, or a
// CertificationRequest with an invalid signature. The signature algorithm is the
// first AlgorithmIdentifier in tbs, or the one of the public key of a request.
func signedStructure(tbs []byte) []byte {
	s := cryptobyte.String(tbs)
	alg := []byte{0x30, 0}
	s.ReadASN1(&s, cryptobyte_asn1.SEQUENCE)
	s.SkipOptionalASN1(cryptobyte_asn1.Tag(0).Constructed().ContextSpecific())
	s.SkipOptionalASN1(cryptobyte_asn1.INTEGER)
	s.ReadASN1Element((*cryptobyte.String)(&alg), cryptobyte_asn1.SEQUENCE)
	return sequence(tbs, alg, []byte{byte(cryptobyte_asn1.BIT_STRING), 2, 0, 0})
}

// checkSignedCRL checks that a message that starts with a SEQUENCE can't be
// mistaken for anything but a CRL. It uses encoding/asn1, which ignores the
// fields that follow those of the struct, while the signer uses cryptobyte.
func (w *world) checkSignedCRL(k *hsmKey, msg []byte) error {
	if !k.crl {
		return fmt.Errorf("signed a CRL with the key %q", k.name)
	}
	var certificate struct {
		Version   int `asn1:"optional,explicit,default:0,tag:0"`
		Serial    *big.Int
		Signature asn1.RawValue
		Issuer    asn1.RawValue
		Validity  struct{ NotBefore, NotAfter asn1.RawValue }
	}
	if _, err := asn1.Unmarshal(msg, &certificate); err == nil {
		return errors.New("signed a TBSCertificate")
	}
	var response struct {
		Version     int `asn1:"optional,explicit,default:0,tag:0"`
		ResponderID asn1.RawValue
		ProducedAt  time.Time `asn1:"generalized"`
	}
	if _, err := asn1.Unmarshal(msg, &response); err == nil {
		return errors.New("signed an OCSP ResponseData")
	}
	var request struct {
		Version                        int
		Subject, PublicKey, Attributes asn1.RawValue
	}
	if _, err := asn1.Unmarshal(msg, &request); err == nil && request.Attributes.Class == asn1.ClassContextSpecific {
		return errors.New("signed a CertificationRequestInfo")
	}
	if _, err := x509.ParseCertificate(signedStructure(msg)); err == nil {
		return errors.New("signed a TBSCertificate, according to crypto/x509")
	}
	var crl struct {
		Version           int
		Signature, Issuer asn1.RawValue
		ThisUpdate        asn1.RawValue
	}
	if rest, err := asn1.Unmarshal(msg, &crl); err != nil || len(rest) != 0 || crl.Version != 1 ||
		crl.ThisUpdate.Class != asn1.ClassUniversal ||
		crl.ThisUpdate.Tag != asn1.TagUTCTime && crl.ThisUpdate.Tag != asn1.TagGeneralizedTime {
		return fmt.Errorf("signed %x, which is not a CRL (%v)", msg, err)
	}
	return nil
}

// TestCheckSignedCRL checks that the simulated HSM can tell the messages apart
// without the help of the signer.
func TestCheckSignedCRL(t *testing.T) {
	w := newWorld(t, 0)
	for name, msg := range crlMessages() {
		err := w.checkSigned(w.keys["ca"], msg)
		if valid := strings.HasPrefix(name, "crl"); (err == nil) != valid {
			t.Errorf("%s: got %v, want valid = %v", name, err, valid)
		}
		if err := w.checkSigned(w.keys["evidence"], msg); err == nil {
			t.Errorf("%s: the evidence key can sign it", name)
		}
	}
}

func (w *world) signCRL(args []string) (result, expected string, err error) {
	if len(args) != 2 {
		return "", "", errors.New("invalid arguments")
	}
	k, msg := w.keys[args[0]], crlMessages()[args[1]]
	if k == nil || msg == nil {
		return "", "", errors.New("unknown key or message")
	}
	switch {
	case !k.crl, !strings.HasPrefix(args[1], "crl"):
		expected = "forbidden"
	case w.failHSM:
		expected = "error"
	default:
		expected = "ok"
	}
	var resp signer.SignCRLResponse
	result = w.postBytes("/sign-crl?key="+url.QueryEscape(k.id()), msg, &resp)
	if result == "ok" {
		if err := mldsa.Verify(k.Public().(*mldsa.PublicKey), msg, resp.Signature, nil); err != nil {
			return "", "", err
		}
	}
	return result, expected, nil
}

// TestCRLStructure tries every value of each byte that tells a CRL from the other
// messages, and other ways to encode the lengths.
func TestCRLStructure(t *testing.T) {
	w := newWorld(t, 0)
	key := w.keys["ca"].id()
	check := func(name string, msg []byte, want bool) {
		t.Helper()
		_, err := w.s.SignCRL(key, msg)
		if want && err != nil || !want && !errors.Is(err, signer.ErrForbidden) {
			t.Errorf("%s: %x: got %v, want signed = %v", name, msg, err, want)
		}
	}

	// The offsets in fields of the tags, and of the version.
	const outer, versionTag, version, signature, issuer, thisUpdate = 0, 2, 4, 5, 7, 9
	fields := []byte{0x30, 22, 2, 1, 1, 0x30, 0, 0x30, 0, 0x17, 13}
	msg := append(fields, "261228000000Z"...)
	check("valid", msg, true)
	valid := map[int]string{outer: "\x30", versionTag: "\x02", version: "\x01",
		signature: "\x30", issuer: "\x30", thisUpdate: "\x17\x18"}
	for offset, values := range valid {
		for b := range 256 {
			m := bytes.Clone(msg)
			m[offset] = byte(b)
			check(fmt.Sprintf("byte %d", offset), m, strings.IndexByte(values, byte(b)) >= 0)
		}
	}

	for n := range msg {
		check("truncated", msg[:n], false)
		if n >= 2 {
			check("missing fields", sequence(msg[2:n]), false)
		}
	}
	for b := range 256 {
		check("trailing byte", append(bytes.Clone(msg), byte(b)), false)
	}
	check("null message", nil, false)
	check("more fields", sequence(msg[2:], []byte{0x30, 0}), true)

	// Encodings that are only valid in BER.
	check("long length", append([]byte{0x30, 0x81, 22}, msg[2:]...), false)
	check("indefinite length", append(append([]byte{0x30, 0x80}, msg[2:]...), 0, 0), false)
	check("long version", sequence([]byte{2, 2, 0, 1}, msg[5:]), false)
	check("large version", sequence([]byte{2, 9, 1, 0, 0, 0, 0, 0, 0, 0, 1}, msg[5:]), false)
	check("empty version", sequence([]byte{2, 0}, msg[5:]), false)

	if err := errors.Join(w.violations...); err != nil {
		t.Error(err)
	}
}

// A crlSigner is the [crypto.Signer] of a CA that signs its CRLs through a
// [signer.Client].
type crlSigner struct {
	t      *testing.T
	client *signer.Client
	key    *hsmKey
}

func (s crlSigner) Public() crypto.PublicKey { return s.key.Public() }

func (s crlSigner) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	return s.client.SignCRL(s.t.Context(), s.key.id(), msg)
}

// TestCRLs signs random CRLs made by crypto/x509, and checks them against the
// certificate of the CA.
func TestCRLs(t *testing.T) {
	w := newWorld(t, 0)
	srv := httptest.NewServer(w.http)
	defer srv.Close()
	client := signer.NewClient(srv.URL, nil)
	caID, err := mtc.ParseTrustAnchorID("1.3.6.1.4.1.66252.1")
	if err != nil {
		t.Fatal(err)
	}
	der, err := mtc.CACertificate(&mtc.CATemplate{CAID: caID, NotBefore: time.Now(),
		PublicKey: w.keys["ca"].Public().(*mldsa.PublicKey), PrefixURLs: []string{"https://example.com/"}})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	const seed = 1
	r := mathrand.New(mathrand.NewPCG(seed, 0))
	randomTime := func() time.Time { return time.Unix(r.Int64N(1<<32), 0) } // up to 2106
	for i := range 200 {
		tmpl := &x509.RevocationList{Number: new(big.Int).SetUint64(r.Uint64()), ThisUpdate: randomTime()}
		tmpl.NextUpdate = tmpl.ThisUpdate.Add(time.Duration(r.Int64N(int64(10 * 24 * time.Hour))))
		n := r.IntN(5)
		for range n {
			tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{
				SerialNumber: big.NewInt(r.Int64()), RevocationTime: randomTime(), ReasonCode: r.IntN(6)})
		}
		der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca, crlSigner{t, client, w.keys["ca"]})
		if err != nil {
			t.Fatalf("CRL %d: %v", i, err)
		}
		l, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatalf("CRL %d: %v", i, err)
		}
		if err := l.CheckSignatureFrom(ca); err != nil {
			t.Fatalf("CRL %d: %v", i, err)
		}
	}

	// The client returns the errors of the signer.
	crl := crlMessages()["crl"]
	if _, err := client.SignCRL(t.Context(), w.keys["ca"].id(), crlMessages()["certificate"]); !errors.Is(err, signer.ErrForbidden) {
		t.Errorf("signing a certificate: got %v, want ErrForbidden", err)
	}
	if _, err := client.SignCRL(t.Context(), w.keys["evidence"].id(), crl); !errors.Is(err, signer.ErrForbidden) {
		t.Errorf("signing with the evidence key: got %v, want ErrForbidden", err)
	}
	if _, err := client.SignCRL(t.Context(), "example.com/ca+00000000", crl); !errors.Is(err, signer.ErrNotFound) {
		t.Errorf("signing with an unknown key: got %v, want ErrNotFound", err)
	}
	w.s.Close()
	if _, err := client.SignCRL(t.Context(), w.keys["ca"].id(), crl); err == nil {
		t.Error("a closed signer signed a CRL")
	}
	if err := errors.Join(w.violations...); err != nil {
		t.Error(err)
	}
}

// largeCRL returns the TBSCertList of a CRL with n certificates.
func largeCRL(n int) []byte {
	// A 7-byte serial number, a UTCTime, and a CRLReason.
	entry := []byte("\x30\x26\x02\x07\x01\x00\x00\x00\x00\x00\x01\x17\x0d261228000000Z" +
		"\x30\x0c\x30\x0a\x06\x03\x55\x1d\x15\x04\x03\x0a\x01\x04")
	return sequence([]byte("\x02\x01\x01\x30\x00\x30\x00\x17\x0d261228000000Z"), sequence(bytes.Repeat(entry, n)))
}

// TestLargeCRL signs a CRL with a million certificates. The signer must not copy
// it to its logs.
func TestLargeCRL(t *testing.T) {
	w := newWorld(t, 0)
	var log bytes.Buffer
	srv := httptest.NewServer(w.s.Handler(slog.New(slog.NewTextHandler(&log, nil))))
	client := signer.NewClient(srv.URL, nil)
	crl := largeCRL(1_000_000)
	sig, err := client.SignCRL(t.Context(), w.keys["ca"].id(), crl)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(w.keys["ca"].Public().(*mldsa.PublicKey), crl, sig, nil); err != nil {
		t.Error(err)
	}
	if _, err := client.SignCRL(t.Context(), w.keys["evidence"].id(), crl); !errors.Is(err, signer.ErrForbidden) {
		t.Errorf("signing with the evidence key: got %v, want ErrForbidden", err)
	}
	srv.Close()
	if err := errors.Join(w.violations...); err != nil {
		t.Error(err)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(crl))
	if n := strings.Count(log.String(), hash); n != 2 || log.Len() > 20_000 {
		t.Errorf("the logs have %d bytes, and the hash of the CRL %d times, expected 2", log.Len(), n)
	}
}

// FuzzCRL compares the signer with crypto/x509. The signer must sign everything
// that crypto/x509 parses as a CRL. [world.checkSignedCRL] checks that it doesn't
// sign anything else.
func FuzzCRL(f *testing.F) {
	w := newWorld(f, 0)
	for _, msg := range crlMessages() {
		f.Add(msg)
	}
	key := w.keys["ca"].id()
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, err := w.s.SignCRL(key, msg)
		if err != nil && !errors.Is(err, signer.ErrForbidden) {
			t.Fatal(err)
		}
		l, parseErr := x509.ParseRevocationList(signedStructure(msg))
		if err != nil && parseErr == nil && bytes.Equal(l.RawTBSRevocationList, msg) {
			t.Errorf("signer refused a valid CRL: %v", err)
		}
		if err := errors.Join(w.violations...); err != nil {
			w.violations = nil
			t.Error(err)
		}
	})
}
