package mtc

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// TestPropertyListExample encodes the example CertificatePropertyList of
// draft-ietf-tls-trust-anchor-ids-08, Section 7.3: trust anchor ID 32473.1,
// and groups 2187.2.{100-200} and 32473.3.{42-}.{100-200}.
func TestPropertyListExample(t *testing.T) {
	want := "ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA=="
	got, err := propertyList(MustParseTrustAnchorID("32473.1").Bytes(), [][]byte{
		{0x91, 0x0b, 0x91, 0x0b, 2, 2, 100, 0x81, 0x48},
		{0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 3, 3, 42, 0x80, 100, 0x81, 0x48},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(got); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestStandaloneProperties(t *testing.T) {
	caID := MustParseTrustAnchorID("66252.1")

	// trust_anchor_id 66252.1, trust_anchor_groups 66252.1.2.{0-}.{0-}.
	want := "001d" +
		"0000" + "0004" + "84854c01" +
		"0001" + "0011" + "000f" + "0e" + "84854c84854c" + "0101" + "0202" + "0080" + "0080"
	got, err := StandaloneProperties(caID)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(got); got != want {
		t.Errorf("got %s, want %s", got, want)
	}

	if _, err := StandaloneProperties(TrustAnchorID{}); err == nil {
		t.Error("StandaloneProperties accepted a zero CA ID")
	}
}

func TestLandmarkProperties(t *testing.T) {
	caID := MustParseTrustAnchorID("66252.1")

	// trust_anchor_id 66252.1.1.1.300, trust_anchor_groups 66252.1.2.1.{300-}.
	want := "0022" +
		"0000" + "0008" + "84854c01" + "01" + "01" + "822c" +
		"0001" + "0012" + "0010" + "0f" + "84854c84854c" + "0101" + "0202" + "0101" + "822c80"
	got, err := LandmarkProperties(caID, 300)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(got); got != want {
		t.Errorf("got %s, want %s", got, want)
	}

	if _, err := LandmarkProperties(TrustAnchorID{}, 1); err == nil {
		t.Error("LandmarkProperties accepted a zero CA ID")
	}
	if _, err := LandmarkProperties(caID, -1); err == nil {
		t.Error("LandmarkProperties accepted a negative landmark")
	}
	if _, err := LandmarkProperties(caID, 1<<31); err == nil {
		t.Error("LandmarkProperties accepted a landmark that is not a component")
	}
}
