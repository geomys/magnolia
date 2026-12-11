package mtc

import (
	"fmt"
	"math"

	"golang.org/x/crypto/cryptobyte"
)

// CertificatePropertyType values, from draft-ietf-tls-trust-anchor-ids-08,
// Section 7.
const (
	propertyTrustAnchorID     = 0
	propertyTrustAnchorGroups = 1
)

// StandaloneProperties returns the CertificatePropertyList of the standalone
// certificates of a CA, as recommended by
// draft-ietf-plants-merkle-tree-certs-07, Section 9.2.
//
// Their trust anchor ID is the CA ID, and they are in every landmark group of
// the CA, caID.2.{0-}.{0-}.
func StandaloneProperties(caID TrustAnchorID) ([]byte, error) {
	groups, err := exactPattern(caID)
	if err != nil {
		return nil, err
	}
	groups = append(groups, 2, 2)    // landmarkGroups(2)
	groups = append(groups, 0, 0x80) // {0-}, any log number
	groups = append(groups, 0, 0x80) // {0-}, any landmark
	return propertyList(caID.Bytes(), [][]byte{groups})
}

// LandmarkProperties returns the CertificatePropertyList for the
// landmark-relative certificates of a landmark, as recommended by
// draft-ietf-plants-merkle-tree-certs-09, Section 9.2.
//
// Their trust anchor ID is caID.1.1.landmark. Their trust anchor groups are
// caID.2.1.{landmark-}, the landmark groups of that landmark and of every
// later one.
func LandmarkProperties(caID TrustAnchorID, landmark int64) ([]byte, error) {
	groups, err := exactPattern(caID)
	if err != nil {
		return nil, err
	}
	if landmark < 0 || landmark > math.MaxInt32 {
		return nil, fmt.Errorf("landmark %d is not a trust anchor ID component", landmark)
	}
	id := append(caID.Bytes(), 1, logNumber) // landmarks(1), log number
	id = appendComponent(id, int32(landmark))
	if _, err := NewTrustAnchorID(id); err != nil {
		return nil, fmt.Errorf("trust anchor ID of landmark %d: %w", landmark, err)
	}
	groups = append(groups, 2, 2)                 // landmarkGroups(2)
	groups = append(groups, logNumber, logNumber) // the log number
	groups = appendComponent(groups, int32(landmark))
	groups = append(groups, 0x80) // {landmark-}, the landmark and any later one
	return propertyList(id, [][]byte{groups})
}

// exactPattern returns the trust anchor ID pattern that only matches the
// components of id, to be extended with more components.
func exactPattern(id TrustAnchorID) ([]byte, error) {
	components, err := components(id.b)
	if err != nil {
		return nil, err
	}
	var pattern []byte
	for _, c := range components {
		// To get an exact match, use the component for both minimum and
		// maximum, per draft-ietf-tls-trust-anchor-ids-08, Section 5.3.1.
		pattern = appendComponent(pattern, c)
		pattern = appendComponent(pattern, c)
	}
	return pattern, nil
}

// propertyList encodes a CertificatePropertyList with a trust_anchor_id and a
// trust_anchor_groups property.
func propertyList(id []byte, patterns [][]byte) ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(propertyTrustAnchorID)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(id)
		})
		b.AddUint16(propertyTrustAnchorGroups)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { // TrustAnchorIDPatternList
				for _, p := range patterns {
					b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes(p)
					})
				}
			})
		})
	})
	return b.Bytes()
}
