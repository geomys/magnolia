// Package jws implements JSON Web Signature (JWS, RFC 7515) verification only,
// specifically the profile necessary for ACME (RFC 8555) with ML-DSA (RFC
// 9964), ES256, ES384, and RS256 (RFC 7518) signatures.
//
// Public keys are *mldsa.PublicKey, *ecdsa.PublicKey on P-256 or P-384, or
// *rsa.PublicKey with a modulus of 2048, 3072, or 4096 bits and public exponent
// 65537.
package jws

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"geomys.org/magnolia/internal/acmeerrors"
)

var jsonOptions = json.JoinOptions(
	json.RejectUnknownMembers(true),
	jsonOptionFormatBase64URL,
)

// jsonOptionFormatBase64URL is a JSON option that decodes byte slices with raw
// Base64url. It also rejects explicit null tokens. This can be replaced with
// format:base64url once implemented. See https://go.dev/issue/79071.
var jsonOptionFormatBase64URL = json.WithUnmarshalers(json.UnmarshalFromFunc(func(dec *jsontext.Decoder, b *[]byte) error {
	val, err := dec.ReadValue()
	if err != nil {
		return err
	}
	if k := val.Kind(); k != jsontext.KindString {
		return errors.New("expected string for base64url-encoded value, got " + k.String())
	}
	s, err := jsontext.AppendUnquote(nil, val)
	if err != nil {
		return err
	}
	out, err := base64.RawURLEncoding.AppendDecode((*b)[:0], s)
	if err != nil {
		return err
	}
	if len(s) != base64.RawURLEncoding.EncodedLen(len(out)) {
		i := bytes.IndexAny(s, "\r\n")
		return fmt.Errorf("illegal character %q at offset %d", s[i], i)
	}
	if out == nil {
		out = []byte{}
	}
	*b = out
	return nil
}))

type flattenedJWS struct {
	Payload   []byte `json:"payload"`
	Protected []byte `json:"protected"`
	Signature []byte `json:"signature"`
}

type header struct {
	Alg   string `json:"alg"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
	JWK   *jwk   `json:"jwk"`
	KID   string `json:"kid"`
}

// jwk represents a JSON Web Key for ML-DSA (kty "AKP"), ECDSA P-256 or P-384
// (kty "EC"), or RSA (kty "RSA"). See RFC 7517, RFC 7518, and RFC 9964.
type jwk struct {
	KID string `json:"kid"` // ignored but allowed
	KTY string `json:"kty"`
	Alg string `json:"alg"` // required for AKP, optional for EC and RSA

	Pub []byte `json:"pub"` // AKP

	Crv string `json:"crv"` // EC, "P-256" or "P-384"
	X   []byte `json:"x"`   // EC
	Y   []byte `json:"y"`   // EC

	N []byte `json:"n"` // RSA
	E []byte `json:"e"` // RSA
}

// ParseJWK decodes an ML-DSA (RFC 9964), ECDSA P-256 or P-384, or RSA (RFC
// 7518) JWK.
func ParseJWK(data []byte) (crypto.PublicKey, acmeerrors.Error) {
	var k jwk
	if err := json.Unmarshal(data, &k, jsonOptions); err != nil {
		return nil, acmeerrors.New("badPublicKey", 400, "failed to parse JWK: %w", err)
	}
	return k.publicKey()
}

func (k *jwk) publicKey() (crypto.PublicKey, acmeerrors.Error) {
	switch k.KTY {
	case "AKP":
		if k.Crv != "" || k.X != nil || k.Y != nil || k.N != nil || k.E != nil {
			return nil, acmeerrors.New("badPublicKey", 400, "AKP JWK has members of another KTY")
		}
		var params mldsa.Parameters
		switch k.Alg {
		case "ML-DSA-44":
			params = mldsa.MLDSA44()
		case "ML-DSA-65":
			params = mldsa.MLDSA65()
		case "ML-DSA-87":
			params = mldsa.MLDSA87()
		default:
			return nil, acmeerrors.New("badPublicKey", 400, "unsupported AKP JWK alg: %q", k.Alg)
		}
		pub, err := mldsa.NewPublicKey(params, k.Pub)
		if err != nil {
			return nil, acmeerrors.New("badPublicKey", 400, "invalid public key: %w", err)
		}
		return pub, nil
	case "EC":
		if k.Pub != nil || k.N != nil || k.E != nil {
			return nil, acmeerrors.New("badPublicKey", 400, "EC JWK has members of another KTY")
		}
		var curve elliptic.Curve
		var alg string
		switch k.Crv {
		case "P-256":
			curve, alg = elliptic.P256(), "ES256"
		case "P-384":
			curve, alg = elliptic.P384(), "ES384"
		default:
			return nil, acmeerrors.New("badPublicKey", 400, "EC JWK crv must be P-256 or P-384")
		}
		if k.Alg != "" && k.Alg != alg {
			return nil, acmeerrors.New("badPublicKey", 400, "EC JWK alg must be %s", alg)
		}
		// RFC 7518, Section 6.2.1.2: the coordinates are always full size.
		if size := curve.Params().BitSize / 8; len(k.X) != size || len(k.Y) != size {
			return nil, acmeerrors.New("badPublicKey", 400, "invalid public key: coordinates must be %d bytes", size)
		}
		point := append(append([]byte{4}, k.X...), k.Y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, acmeerrors.New("badPublicKey", 400, "invalid public key: %w", err)
		}
		return pub, nil
	case "RSA":
		if k.Pub != nil || k.Crv != "" || k.X != nil || k.Y != nil {
			return nil, acmeerrors.New("badPublicKey", 400, "RSA JWK has members of another KTY")
		}
		if k.Alg != "" && k.Alg != "RS256" {
			return nil, acmeerrors.New("badPublicKey", 400, "RSA JWK alg must be RS256")
		}
		// RFC 7518, Section 2: integers use the minimum number of octets.
		if len(k.N) == 0 || k.N[0] == 0 {
			return nil, acmeerrors.New("badPublicKey", 400, "invalid public key: RSA modulus is not minimally encoded")
		}
		n := new(big.Int).SetBytes(k.N)
		// The CA verifies the signature before it checks for weak keys, so
		// the size of the modulus is limited here. The sizes and the exponent
		// are the ones allowed in certificates.
		if bits := n.BitLen(); bits != 2048 && bits != 3072 && bits != 4096 {
			return nil, acmeerrors.New("badPublicKey", 400, "invalid public key: RSA modulus is %d bits, not 2048, 3072, or 4096", bits)
		}
		if n.Bit(0) == 0 {
			return nil, acmeerrors.New("badPublicKey", 400, "invalid public key: RSA modulus is even")
		}
		if !bytes.Equal(k.E, []byte{1, 0, 1}) {
			return nil, acmeerrors.New("badPublicKey", 400, "invalid public key: RSA exponent is not 65537")
		}
		return &rsa.PublicKey{N: n, E: 65537}, nil
	default:
		return nil, acmeerrors.New("badPublicKey", 400, "JWK KTY must be AKP, EC, or RSA")
	}
}

// Alg returns the only JWS algorithm that pub can be used with: the name of
// the parameter set for ML-DSA keys, ES256 for ECDSA P-256 keys, ES384 for
// ECDSA P-384 keys, and RS256 for RSA keys. It returns an empty string for any
// other key.
func Alg(pub crypto.PublicKey) string {
	switch pub := pub.(type) {
	case *mldsa.PublicKey:
		return pub.Parameters().String()
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return "ES256"
		case elliptic.P384():
			return "ES384"
		}
	case *rsa.PublicKey:
		return "RS256"
	}
	return ""
}

var algorithms = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256", "ES384", "RS256"}

// Unverified is a parsed JWS whose signature has not been checked yet.
// Callers select the key with KID or JWK, and then call Verify.
type Unverified struct {
	protected []byte
	payload   []byte
	signature []byte

	alg   string
	nonce string
	url   string
	kid   string
	jwk   crypto.PublicKey
}

// Parse decodes a JWS in the Flattened JSON Serialization.
// Exactly one of "kid" and "jwk" must be present.
func Parse(jws []byte) (*Unverified, acmeerrors.Error) {
	var f flattenedJWS
	if err := json.Unmarshal(jws, &f, jsonOptions); err != nil {
		return nil, acmeerrors.New("malformed", 400, "failed to parse JSON: %w", err)
	}
	var h header
	if err := json.Unmarshal([]byte(f.Protected), &h, jsonOptions); err != nil {
		return nil, acmeerrors.New("malformed", 400, "failed to parse header: %w", err)
	}
	if h.JWK != nil && h.KID != "" {
		return nil, acmeerrors.New("malformed", 400, "KID and JWK are mutually exclusive")
	}
	if h.JWK == nil && h.KID == "" {
		return nil, acmeerrors.New("malformed", 400, "KID or JWK is required")
	}
	if !slices.Contains(algorithms, h.Alg) {
		err := acmeerrors.New("badSignatureAlgorithm", 400, "unsupported algorithm: %s", h.Alg)
		return nil, err.WithField("algorithms", algorithms)
	}
	u := &Unverified{
		protected: f.Protected,
		payload:   f.Payload,
		signature: f.Signature,
		alg:       h.Alg,
		nonce:     h.Nonce,
		url:       h.URL,
		kid:       h.KID,
	}
	if h.JWK != nil {
		pub, err := h.JWK.publicKey()
		if err != nil {
			return nil, err
		}
		if Alg(pub) != h.Alg {
			return nil, acmeerrors.New("badPublicKey", 400, "JWK does not match protected header alg")
		}
		u.jwk = pub
	}
	return u, nil
}

// KID returns the "kid" header parameter, or an error if the JWS carries an
// embedded JWK instead.
func (u *Unverified) KID() (string, acmeerrors.Error) {
	if u.kid == "" {
		return "", acmeerrors.New("malformed", 400, "KID is required in this context")
	}
	return u.kid, nil
}

// JWK returns the public key from the "jwk" header parameter, or an error if
// the JWS carries a "kid" instead.
func (u *Unverified) JWK() (crypto.PublicKey, acmeerrors.Error) {
	if u.jwk == nil {
		return nil, acmeerrors.New("malformed", 400, "JWK is required in this context")
	}
	return u.jwk, nil
}

// JWS is a verified JWS.
type JWS struct {
	Nonce   string // base64url-encoded
	URL     string
	Payload []byte
}

// Verify checks the signature with pub. If the JWS carries an embedded JWK,
// pub must be that key.
func (u *Unverified) Verify(pub crypto.PublicKey) (*JWS, acmeerrors.Error) {
	if u.jwk != nil && !u.jwk.(interface{ Equal(crypto.PublicKey) bool }).Equal(pub) {
		return nil, acmeerrors.Internal("public key does not match embedded JWK")
	}
	if Alg(pub) != u.alg {
		return nil, acmeerrors.New("malformed", 400, "alg and key do not match")
	}
	var signed []byte
	signed = append(signed, base64.RawURLEncoding.EncodeToString(u.protected)...)
	signed = append(signed, '.')
	signed = append(signed, base64.RawURLEncoding.EncodeToString(u.payload)...)
	if err := verify(pub, signed, u.signature); err != nil {
		return nil, acmeerrors.New("unauthorized", 403, "signature verification failed: %w", err)
	}
	return &JWS{
		Nonce:   u.nonce,
		URL:     u.url,
		Payload: u.payload,
	}, nil
}

func verify(pub crypto.PublicKey, message, signature []byte) error {
	switch pub := pub.(type) {
	case *mldsa.PublicKey:
		return mldsa.Verify(pub, message, signature, nil)
	case *ecdsa.PublicKey:
		var digest []byte
		switch pub.Curve {
		case elliptic.P256():
			h := sha256.Sum256(message)
			digest = h[:]
		case elliptic.P384():
			h := sha512.Sum384(message)
			digest = h[:]
		default:
			return errors.New("unsupported curve")
		}
		// RFC 7518, Section 3.4: the signature is the concatenation of R and
		// S as fixed-size big-endian integers.
		size := pub.Curve.Params().BitSize / 8
		if len(signature) != 2*size {
			return errors.New("invalid signature length")
		}
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("invalid signature")
		}
		return nil
	case *rsa.PublicKey:
		h := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], signature)
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

// JWKThumbprint computes the base64url-encoded SHA-256 JWK Thumbprint of a
// public key according to RFC 7638 and RFC 9964.
func JWKThumbprint(pub crypto.PublicKey) string {
	b64 := base64.RawURLEncoding.EncodeToString
	var jwk string
	switch pub := pub.(type) {
	case *mldsa.PublicKey:
		jwk = `{"alg":"` + pub.Parameters().String() + `","kty":"AKP","pub":"` + b64(pub.Bytes()) + `"}`
	case *ecdsa.PublicKey:
		point, err := pub.Bytes()
		if err != nil || Alg(pub) == "" {
			panic("unsupported ECDSA public key")
		}
		// The names of the curves are the "crv" values.
		crv, size := pub.Curve.Params().Name, pub.Curve.Params().BitSize/8
		jwk = `{"crv":"` + crv + `","kty":"EC","x":"` + b64(point[1:1+size]) + `","y":"` + b64(point[1+size:]) + `"}`
	case *rsa.PublicKey:
		e := big.NewInt(int64(pub.E)).Bytes()
		jwk = `{"e":"` + b64(e) + `","kty":"RSA","n":"` + b64(pub.N.Bytes()) + `"}`
	default:
		panic("unsupported public key type")
	}
	h := sha256.Sum256([]byte(jwk))
	return b64(h[:])
}
