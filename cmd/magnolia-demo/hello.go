package main

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// extensionTrustAnchors is the trust_anchors extension, from
// draft-ietf-tls-trust-anchor-ids-08, Section 5.1.
const extensionTrustAnchors = 51764

// maxRecorded is the most bytes a helloConn keeps. A ClientHello with a
// post-quantum key share is under 2 kB.
const maxRecorded = 1 << 16

// helloListener is a net.Listener that returns helloConn connections.
type helloListener struct {
	net.Listener
}

func (l helloListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &helloConn{Conn: c, recording: true}, nil
}

// helloConn is a net.Conn that keeps a copy of the first bytes read from it,
// which include the ClientHello.
//
// crypto/tls only exposes the types of the ClientHello extensions, so the
// trust_anchors extension is parsed from the copy.
type helloConn struct {
	net.Conn

	recording bool
	recorded  []byte

	// info is set by the GetCertificate callback, during the handshake.
	info *connInfo
}

func (c *helloConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.recording {
		c.recorded = append(c.recorded, p[:n]...)
		if len(c.recorded) > maxRecorded {
			c.stopRecording()
		}
	}
	return n, err
}

// stopRecording returns the bytes read so far, and stops keeping them.
func (c *helloConn) stopRecording() []byte {
	recorded := c.recorded
	c.recording, c.recorded = false, nil
	return recorded
}

// clientHello returns the body of the ClientHello message at the start of the
// bytes of a TLS connection. The message can span multiple records.
func clientHello(conn []byte) ([]byte, error) {
	const recordTypeHandshake, typeClientHello = 22, 1
	s := cryptobyte.String(conn)
	var msg []byte
	for {
		var recordType uint8
		var version uint16
		var fragment cryptobyte.String
		if !s.ReadUint8(&recordType) || !s.ReadUint16(&version) ||
			!s.ReadUint16LengthPrefixed(&fragment) {
			return nil, errors.New("truncated record")
		}
		if recordType != recordTypeHandshake {
			return nil, fmt.Errorf("record of type %d before the end of the ClientHello", recordType)
		}
		msg = append(msg, fragment...)
		if len(msg) < 4 {
			continue
		}
		if msg[0] != typeClientHello {
			return nil, fmt.Errorf("handshake message of type %d, not a ClientHello", msg[0])
		}
		length := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
		if len(msg) >= 4+length {
			return msg[4 : 4+length], nil
		}
	}
}

// requestedTrustAnchors returns the trust anchor IDs of the trust_anchors
// extension of a ClientHello, in their binary representation. sent reports
// whether the extension is there, since its list can be empty.
func requestedTrustAnchors(hello []byte) (ids [][]byte, sent bool, err error) {
	s := cryptobyte.String(hello)
	var sessionID, cipherSuites, compressionMethods, extensions cryptobyte.String
	if !s.Skip(2+32) || // legacy_version and random
		!s.ReadUint8LengthPrefixed(&sessionID) ||
		!s.ReadUint16LengthPrefixed(&cipherSuites) ||
		!s.ReadUint8LengthPrefixed(&compressionMethods) {
		return nil, false, errors.New("malformed ClientHello")
	}
	if s.Empty() {
		return nil, false, nil
	}
	if !s.ReadUint16LengthPrefixed(&extensions) || !s.Empty() {
		return nil, false, errors.New("malformed ClientHello extensions")
	}
	for !extensions.Empty() {
		var extension uint16
		var data cryptobyte.String
		if !extensions.ReadUint16(&extension) || !extensions.ReadUint16LengthPrefixed(&data) {
			return nil, false, errors.New("malformed ClientHello extension")
		}
		if extension != extensionTrustAnchors {
			continue
		}
		var list cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() {
			return nil, true, errors.New("malformed trust_anchors extension")
		}
		for !list.Empty() {
			var id cryptobyte.String
			if !list.ReadUint8LengthPrefixed(&id) || len(id) == 0 {
				return nil, true, errors.New("malformed trust anchor ID in the trust_anchors extension")
			}
			ids = append(ids, bytes.Clone(id))
		}
		return ids, true, nil
	}
	return nil, false, nil
}

// removeInteger removes a base-128 integer from the front of a trust anchor
// ID or pattern, as described in draft-ietf-tls-trust-anchor-ids-08, Section
// 5.3.1. Infinity is not an integer.
func removeInteger(in []byte) (v, rest []byte, ok bool) {
	if len(in) == 0 || in[0] == 0x80 {
		return nil, nil, false
	}
	for i, b := range in {
		if b&0x80 == 0 {
			return in[:i+1], in[i+1:], true
		}
	}
	return nil, nil, false
}

// compareIntegers compares two minimally encoded base-128 integers.
func compareIntegers(a, b []byte) int {
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return bytes.Compare(a, b)
}

// patternContains reports whether a trust anchor ID pattern contains a trust
// anchor ID, both in their binary representation, following the procedure of
// draft-ietf-tls-trust-anchor-ids-08, Section 5.3.1.
func patternContains(pattern, id []byte) bool {
	if len(id) == 0 {
		return false
	}
	for len(id) > 0 {
		var v, minimum, maximum []byte
		var ok bool
		if v, id, ok = removeInteger(id); !ok {
			return false
		}
		if minimum, pattern, ok = removeInteger(pattern); !ok {
			return false
		}
		if compareIntegers(v, minimum) < 0 {
			return false
		}
		if len(pattern) > 0 && pattern[0] == 0x80 {
			pattern = pattern[1:]
			continue
		}
		if maximum, pattern, ok = removeInteger(pattern); !ok {
			return false
		}
		if compareIntegers(maximum, v) < 0 {
			return false
		}
	}
	return len(pattern) == 0
}

// integerString returns the decimal representation of a base-128 integer.
func integerString(v []byte) string {
	n := new(big.Int)
	for _, b := range v {
		n.Lsh(n, 7).Or(n, big.NewInt(int64(b&0x7f)))
	}
	return n.String()
}

// idString returns the dotted decimal representation of a trust anchor ID, or
// its hex encoding if it is not a valid relative OID.
func idString(id []byte) string {
	var components []string
	for rest := id; len(rest) > 0; {
		v, r, ok := removeInteger(rest)
		if !ok {
			return "0x" + hex.EncodeToString(id)
		}
		components, rest = append(components, integerString(v)), r
	}
	if len(components) == 0 {
		return "0x"
	}
	return strings.Join(components, ".")
}

// patternString returns the text representation of a trust anchor ID pattern,
// like 32473.{123-456}.{789-}, or its hex encoding if it is not valid.
func patternString(pattern []byte) string {
	var pairs []string
	for rest := pattern; len(rest) > 0; {
		minimum, r, ok := removeInteger(rest)
		if !ok {
			return "0x" + hex.EncodeToString(pattern)
		}
		rest = r
		if len(rest) > 0 && rest[0] == 0x80 {
			pairs, rest = append(pairs, "{"+integerString(minimum)+"-}"), rest[1:]
			continue
		}
		maximum, r, ok := removeInteger(rest)
		if !ok {
			return "0x" + hex.EncodeToString(pattern)
		}
		rest = r
		if bytes.Equal(minimum, maximum) {
			pairs = append(pairs, integerString(minimum))
		} else {
			pairs = append(pairs, "{"+integerString(minimum)+"-"+integerString(maximum)+"}")
		}
	}
	return strings.Join(pairs, ".")
}
