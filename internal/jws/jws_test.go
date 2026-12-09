package jws_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"geomys.org/magnolia/internal/acmeerrors"
	"geomys.org/magnolia/internal/jws"
)

// vector is one of the JOSE examples from RFC 9964, Appendix A.1, as stored
// in testdata. Each example is a JWS in compact serialization, signed with the
// key expanded from an all-zeros seed.
type vector struct {
	Priv string `json:"priv"`
	JWK  struct {
		KID  string `json:"kid"`
		KTY  string `json:"kty"`
		Alg  string `json:"alg"`
		Pub  string `json:"pub"`
		Priv string `json:"priv"`
	} `json:"jwk"`
	JWS           string `json:"jws"`
	RawToBeSigned string `json:"raw_to_be_signed"`
	RawSignature  string `json:"raw_signature"`
	RawPublicKey  string `json:"raw_public_key"`
}

const frodo = "It’s a dangerous business, Frodo, going out your door."

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// loadVector returns the RFC 9964 example for params, along with the private
// key expanded from its seed. It checks that the key matches the example.
func loadVector(t *testing.T, params mldsa.Parameters) (*vector, *mldsa.PrivateKey) {
	t.Helper()
	data, err := os.ReadFile("testdata/rfc9964-" + strings.ToLower(params.String()) + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	sk, err := mldsa.NewPrivateKey(params, unhex(t, v.Priv))
	if err != nil {
		t.Fatal(err)
	}
	pub := sk.PublicKey().Bytes()
	if !bytes.Equal(pub, unhex(t, v.RawPublicKey)) {
		t.Fatalf("%s: seed does not expand to raw_public_key", params)
	}
	if b64(string(pub)) != v.JWK.Pub {
		t.Fatalf("%s: seed does not expand to jwk.pub", params)
	}
	if v.JWK.KTY != "AKP" || v.JWK.Alg != params.String() {
		t.Fatalf("%s: unexpected JWK kty %q alg %q", params, v.JWK.KTY, v.JWK.Alg)
	}
	return &v, sk
}

// publicJWK returns the public members of the example JWK, in the order used by
// RFC 9964.
func publicJWK(v *vector) string {
	return `{"kid":"` + v.JWK.KID + `","kty":"AKP","alg":"` + v.JWK.Alg + `","pub":"` + v.JWK.Pub + `"}`
}

func flattened(protected, payload, signature string) []byte {
	return []byte(`{"protected":"` + protected + `","payload":"` + payload + `","signature":"` + signature + `"}`)
}

// signParts signs the given protected header and payload, returning the three
// base64url-encoded members of the Flattened JWS JSON Serialization. sk is an
// ML-DSA key, an ECDSA key for ES256 or ES384, or an RSA key for RS256.
func signParts(t *testing.T, sk crypto.Signer, protected, payload string) (p, pl, s string) {
	t.Helper()
	p, pl = b64(protected), b64(payload)
	input := []byte(p + "." + pl)
	var sig []byte
	var err error
	switch sk := sk.(type) {
	case *mldsa.PrivateKey:
		sig, err = sk.SignDeterministic(input, nil)
	case *ecdsa.PrivateKey:
		var digest []byte
		switch sk.Curve {
		case elliptic.P256():
			h := sha256.Sum256(input)
			digest = h[:]
		case elliptic.P384():
			h := sha512.Sum384(input)
			digest = h[:]
		default:
			t.Fatalf("unsupported curve %s", sk.Params().Name)
		}
		size := sk.Params().BitSize / 8
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, sk, digest)
		if err == nil {
			sig = make([]byte, 2*size)
			r.FillBytes(sig[:size])
			s.FillBytes(sig[size:])
		}
	case *rsa.PrivateKey:
		h := sha256.Sum256(input)
		sig, err = rsa.SignPKCS1v15(nil, sk, crypto.SHA256, h[:])
	default:
		t.Fatalf("unsupported key type %T", sk)
	}
	if err != nil {
		t.Fatal(err)
	}
	return p, pl, b64(string(sig))
}

func sign(t *testing.T, sk crypto.Signer, protected, payload string) []byte {
	t.Helper()
	return flattened(signParts(t, sk, protected, payload))
}

// verifyKID parses body, requires a kid, and verifies it with pub, mirroring
// how the CA handles kid-authenticated requests.
func verifyKID(body []byte, pub crypto.PublicKey) (string, *jws.JWS, acmeerrors.Error) {
	u, err := jws.Parse(body)
	if err != nil {
		return "", nil, err
	}
	kid, err := u.KID()
	if err != nil {
		return "", nil, err
	}
	r, err := u.Verify(pub)
	if err != nil {
		return "", nil, err
	}
	return kid, r, nil
}

// verifyJWK parses body, requires an embedded JWK, and verifies it with that
// key, mirroring how the CA handles jwk-authenticated requests.
func verifyJWK(body []byte) (crypto.PublicKey, *jws.JWS, acmeerrors.Error) {
	u, err := jws.Parse(body)
	if err != nil {
		return nil, nil, err
	}
	pub, err := u.JWK()
	if err != nil {
		return nil, nil, err
	}
	r, err := u.Verify(pub)
	if err != nil {
		return nil, nil, err
	}
	return pub, r, nil
}

var allParams = []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}

// TestRFC9964Vectors verifies the RFC 9964 Appendix A examples verbatim, after
// converting them from compact to flattened serialization.
func TestRFC9964Vectors(t *testing.T) {
	for _, params := range allParams {
		t.Run(params.String(), func(t *testing.T) {
			v, sk := loadVector(t, params)
			pub := sk.PublicKey()

			parts := strings.Split(v.JWS, ".")
			if len(parts) != 3 {
				t.Fatalf("compact JWS has %d parts", len(parts))
			}
			if got, want := parts[0]+"."+parts[1], string(unhex(t, v.RawToBeSigned)); got != want {
				t.Errorf("signing input %q, want %q", got, want)
			}
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sig, unhex(t, v.RawSignature)) {
				t.Error("signature does not match raw_signature")
			}
			if len(sig) != params.SignatureSize() {
				t.Errorf("signature is %d bytes, want %d", len(sig), params.SignatureSize())
			}
			body := flattened(parts[0], parts[1], parts[2])

			kid, r, err := verifyKID(body, pub)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if string(r.Payload) != frodo {
				t.Errorf("payload %q, want %q", r.Payload, frodo)
			}
			if r.Nonce != "" || r.URL != "" {
				t.Errorf("nonce %q url %q, want empty", r.Nonce, r.URL)
			}
			if kid != v.JWK.KID {
				t.Errorf("kid %q, want %q", kid, v.JWK.KID)
			}

			if _, _, err := verifyJWK(body); err == nil {
				t.Error("JWK accepted a kid-authenticated JWS")
			}

			for _, other := range allParams {
				if other == params {
					continue
				}
				_, otherKey := loadVector(t, other)
				if _, _, err := verifyKID(body, otherKey.PublicKey()); err == nil {
					t.Errorf("Verify accepted the %s JWS with a %s key", params, other)
				}
			}

			corrupted := []byte(parts[2])
			corrupted[len(corrupted)/2] ^= 1
			if _, _, err := verifyKID(flattened(parts[0], parts[1], string(corrupted)), pub); err == nil {
				t.Error("Verify accepted a corrupted signature")
			}
		})
	}
}

// TestRFC8555Examples replays the request examples of RFC 8555, Section 7,
// with "alg" changed from ES256 to ML-DSA-44 and the account key replaced by
// the RFC 9964 ML-DSA-44 example key.
func TestRFC8555Examples(t *testing.T) {
	v44, sk44 := loadVector(t, mldsa.MLDSA44())
	v65, sk65 := loadVector(t, mldsa.MLDSA65())
	pub44 := sk44.PublicKey()
	const account = "https://example.com/acme/acct/evOfKhNU60wg"

	t.Run("7.3 new-account", func(t *testing.T) {
		protected := `{
       "alg": "ML-DSA-44",
       "jwk": ` + publicJWK(v44) + `,
       "nonce": "6S8IqOGY7eL2lsGoTZYifg",
       "url": "https://example.com/acme/new-account"
     }`
		payload := `{
       "termsOfServiceAgreed": true,
       "contact": [
         "mailto:cert-admin@example.org",
         "mailto:admin@example.org"
       ]
     }`
		body := sign(t, sk44, protected, payload)

		pub, r, err := verifyJWK(body)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if !pub44.Equal(pub) {
			t.Error("returned public key does not match the JWK")
		}
		if r.Nonce != "6S8IqOGY7eL2lsGoTZYifg" {
			t.Errorf("nonce %q", r.Nonce)
		}
		if r.URL != "https://example.com/acme/new-account" {
			t.Errorf("url %q", r.URL)
		}
		if string(r.Payload) != payload {
			t.Errorf("payload %q", r.Payload)
		}

		if _, _, err := verifyKID(body, pub44); err == nil {
			t.Error("KID accepted a jwk-authenticated JWS")
		}
	})

	t.Run("7.3.2 account update", func(t *testing.T) {
		protected := `{
       "alg": "ML-DSA-44",
       "kid": "` + account + `",
       "nonce": "ax5RnthDqp_Yf4_HZnFLmA",
       "url": "` + account + `"
     }`
		payload := `{
       "contact": [
         "mailto:certificates@example.org",
         "mailto:admin@example.org"
       ]
     }`
		body := sign(t, sk44, protected, payload)

		kid, r, err := verifyKID(body, pub44)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if kid != account {
			t.Errorf("kid %q, want %q", kid, account)
		}
		if r.Nonce != "ax5RnthDqp_Yf4_HZnFLmA" {
			t.Errorf("nonce %q", r.Nonce)
		}
		if r.URL != account {
			t.Errorf("url %q", r.URL)
		}
		if string(r.Payload) != payload {
			t.Errorf("payload %q", r.Payload)
		}

		if _, _, err := verifyJWK(body); err == nil {
			t.Error("JWK accepted a kid-authenticated JWS")
		}
		if _, _, err := verifyKID(body, sk65.PublicKey()); err == nil {
			t.Error("Verify accepted the JWS with a key of the wrong parameter set")
		}
	})

	t.Run("7.3.5 key-change", func(t *testing.T) {
		// The new key is the RFC 9964 ML-DSA-65 example key, and the old
		// (account) key is the ML-DSA-44 one.
		innerProtected := `{
         "alg": "ML-DSA-65",
         "jwk": ` + publicJWK(v65) + `,
         "url": "https://example.com/acme/key-change"
       }`
		innerPayload := `{
         "account": "` + account + `",
         "oldKey": ` + publicJWK(v44) + `
       }`
		inner := sign(t, sk65, innerProtected, innerPayload)

		outerProtected := `{
       "alg": "ML-DSA-44",
       "kid": "` + account + `",
       "nonce": "S9XaOcxP5McpnTcWPIhYuB",
       "url": "https://example.com/acme/key-change"
     }`
		outer := sign(t, sk44, outerProtected, string(inner))

		_, r, err := verifyKID(outer, pub44)
		if err != nil {
			t.Fatalf("Verify(outer): %v", err)
		}
		if r.Nonce != "S9XaOcxP5McpnTcWPIhYuB" || r.URL != "https://example.com/acme/key-change" {
			t.Errorf("outer nonce %q url %q", r.Nonce, r.URL)
		}
		if !bytes.Equal(r.Payload, inner) {
			t.Error("outer payload is not the inner JWS")
		}

		innerPub, ri, err := verifyJWK(r.Payload)
		if err != nil {
			t.Fatalf("Verify(inner): %v", err)
		}
		if !sk65.PublicKey().Equal(innerPub) {
			t.Error("inner public key is not the new key")
		}
		if ri.Nonce != "" {
			t.Errorf("inner nonce %q, want empty", ri.Nonce)
		}
		if ri.URL != r.URL {
			t.Errorf("inner url %q does not match outer url %q", ri.URL, r.URL)
		}
		if string(ri.Payload) != innerPayload {
			t.Errorf("inner payload %q", ri.Payload)
		}
	})

	t.Run("7.4.2 POST-as-GET", func(t *testing.T) {
		protected := `{
       "alg": "ML-DSA-44",
       "kid": "` + account + `",
       "nonce": "uQpSjlRb4vQVCjVYAyyUWg",
       "url": "https://example.com/acme/cert/mAt3xBGaobw"
     }`
		body := sign(t, sk44, protected, "")
		if !bytes.Contains(body, []byte(`"payload":""`)) {
			t.Fatalf("expected an empty payload member in %s", body)
		}
		_, r, err := verifyKID(body, pub44)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if len(r.Payload) != 0 {
			t.Errorf("payload %q, want empty", r.Payload)
		}
		if r.URL != "https://example.com/acme/cert/mAt3xBGaobw" {
			t.Errorf("url %q", r.URL)
		}
	})

	t.Run("7.5.1 challenge response", func(t *testing.T) {
		protected := `{
       "alg": "ML-DSA-44",
       "kid": "` + account + `",
       "nonce": "Q_s3MWoqT05TrdkM2MTDcw",
       "url": "https://example.com/acme/chall/prV_B7yEyA4"
     }`
		_, r, err := verifyKID(sign(t, sk44, protected, "{}"), pub44)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if string(r.Payload) != "{}" {
			t.Errorf("payload %q, want {}", r.Payload)
		}
	})

	t.Run("7.6 revoke-cert with certificate key", func(t *testing.T) {
		protected := `{
       "alg": "ML-DSA-65",
       "jwk": ` + publicJWK(v65) + `,
       "nonce": "JHb54aT_KTXBWQOzGYkt9A",
       "url": "https://example.com/acme/revoke-cert"
     }`
		payload := `{
       "certificate": "MIIEDTCCAvegAwIBAgIRAP8...",
       "reason": 1
     }`
		pub, r, err := verifyJWK(sign(t, sk65, protected, payload))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if !sk65.PublicKey().Equal(pub) {
			t.Error("returned public key does not match the JWK")
		}
		if r.Nonce != "JHb54aT_KTXBWQOzGYkt9A" || string(r.Payload) != payload {
			t.Errorf("nonce %q payload %q", r.Nonce, r.Payload)
		}
	})
}

// TestAllParameterSets runs the new-account and account update examples with
// each ML-DSA parameter set.
func TestAllParameterSets(t *testing.T) {
	for _, params := range allParams {
		t.Run(params.String(), func(t *testing.T) {
			v, sk := loadVector(t, params)
			alg := params.String()

			body := sign(t, sk, `{"alg":"`+alg+`","jwk":`+publicJWK(v)+`,"nonce":"6S8IqOGY7eL2lsGoTZYifg","url":"https://example.com/acme/new-account"}`,
				`{"termsOfServiceAgreed":true}`)
			pub, _, err := verifyJWK(body)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !sk.PublicKey().Equal(pub) {
				t.Error("returned public key does not match")
			}

			body = sign(t, sk, `{"alg":"`+alg+`","kid":"https://example.com/acme/acct/evOfKhNU60wg","nonce":"ax5RnthDqp_Yf4_HZnFLmA","url":"https://example.com/acme/acct/evOfKhNU60wg"}`,
				`{"contact":["mailto:admin@example.org"]}`)
			if _, _, err := verifyKID(body, sk.PublicKey()); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

// TestReject checks that malformed and non-conforming JWS are rejected, and
// that the intended check is the one that fires.
func TestReject(t *testing.T) {
	v44, sk44 := loadVector(t, mldsa.MLDSA44())
	v65, sk65 := loadVector(t, mldsa.MLDSA65())
	pub44 := sk44.PublicKey()
	const account = "https://example.com/acme/acct/evOfKhNU60wg"

	kidHeader := func(alg string) string {
		return `{"alg":"` + alg + `","kid":"` + account + `","nonce":"ax5RnthDqp_Yf4_HZnFLmA","url":"` + account + `"}`
	}
	jwkHeader := func(alg, jwk string) string {
		return `{"alg":"` + alg + `","jwk":` + jwk + `,"nonce":"6S8IqOGY7eL2lsGoTZYifg","url":"https://example.com/acme/new-account"}`
	}
	const payload = `{"contact":["mailto:admin@example.org"]}`
	p, pl, s := signParts(t, sk44, kidHeader("ML-DSA-44"), payload)

	corruptedSig := []byte(s)
	corruptedSig[len(corruptedSig)/2] ^= 1
	tamperedPub := []byte(sk44.PublicKey().Bytes())
	tamperedPub[100] ^= 1
	jwk44 := publicJWK(v44)
	withMember := func(jwk, member string) string {
		return strings.TrimSuffix(jwk, "}") + "," + member + "}"
	}

	tests := []struct {
		name string
		body []byte
		jwk  bool   // verify with verifyJWK instead of verifyKID
		want string // substring of the error, if it comes from the package
	}{
		// Signature and encoding.
		{"tampered payload", flattened(p, b64(`{"contact":["mailto:evil@example.org"]}`), s), false, "invalid signature"},
		{"tampered protected header", flattened(b64(strings.Replace(kidHeader("ML-DSA-44"), "ax5R", "bx5R", 1)), pl, s), false, "invalid signature"},
		{"corrupted signature", flattened(p, pl, string(corruptedSig)), false, "invalid signature"},
		{"truncated signature", flattened(p, pl, s[:len(s)-8]), false, "invalid signature length"},
		{"empty signature", flattened(p, pl, ""), false, "invalid signature length"},
		{"padded base64url", flattened(p, pl+"=", s), false, "illegal base64"},
		{"standard base64 alphabet", flattened(p, strings.NewReplacer("-", "+", "_", "/").Replace(s), pl), false, "illegal base64"},
		{"newline in base64url", []byte(`{"protected":"` + p + `","payload":"` + pl[:4] + `\n` + pl[4:] + `","signature":"` + s + `"}`), false, "illegal character"},
		{"payload is a number", []byte(`{"protected":"` + p + `","payload":123,"signature":"` + s + `"}`), false, ""},
		{"payload is an object", []byte(`{"protected":"` + p + `","payload":{},"signature":"` + s + `"}`), false, ""},

		// JWS JSON serialization.
		{"empty body", []byte(""), false, ""},
		{"not an object", []byte(`[]`), false, ""},
		{"invalid JSON", []byte(`{"protected":`), false, ""},
		{"compact serialization", []byte(p + "." + pl + "." + s), false, ""},
		{"unprotected header", []byte(`{"protected":"` + p + `","payload":"` + pl + `","signature":"` + s + `","header":{"kid":"` + account + `"}}`), false, "unknown object member name"},
		{"general serialization", []byte(`{"payload":"` + pl + `","signatures":[{"protected":"` + p + `","signature":"` + s + `"}]}`), false, "unknown object member name"},
		{"unknown member", []byte(`{"protected":"` + p + `","payload":"` + pl + `","signature":"` + s + `","x":1}`), false, "unknown object member name"},
		{"duplicate member", []byte(`{"protected":"` + p + `","payload":"` + pl + `","payload":"` + pl + `","signature":"` + s + `"}`), false, "duplicate object member name"},
		{"missing protected", []byte(`{"payload":"` + pl + `","signature":"` + s + `"}`), false, ""},

		// Protected header.
		{"protected is not JSON", sign(t, sk44, "hello", payload), false, ""},
		{"protected is not an object", sign(t, sk44, `"alg"`, payload), false, ""},
		{"protected with invalid UTF-8", sign(t, sk44, "{\"alg\":\"ML-DSA-44\",\"kid\":\"\xff\"}", payload), false, "invalid UTF-8"},
		{"duplicate header parameter", sign(t, sk44, `{"alg":"ML-DSA-44","alg":"ML-DSA-44","kid":"k"}`, payload), false, "duplicate object member name"},
		{"crit header parameter", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"k","crit":["url"],"url":"u"}`, payload), false, "unknown object member name"},
		{"b64 header parameter", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"k","b64":false}`, payload), false, "unknown object member name"},
		{"typ header parameter", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"k","typ":"JOSE"}`, payload), false, "unknown object member name"},
		{"alg none", sign(t, sk44, kidHeader("none"), payload), false, "unsupported algorithm: none"},
		{"alg ES512", sign(t, sk44, kidHeader("ES512"), payload), false, "unsupported algorithm: ES512"},
		{"alg RS384", sign(t, sk44, kidHeader("RS384"), payload), false, "unsupported algorithm: RS384"},
		{"alg PS256", sign(t, sk44, kidHeader("PS256"), payload), false, "unsupported algorithm: PS256"},
		{"alg EdDSA", sign(t, sk44, kidHeader("EdDSA"), payload), false, "unsupported algorithm: EdDSA"},
		{"alg lowercase", sign(t, sk44, kidHeader("ml-dsa-44"), payload), false, "unsupported algorithm"},
		{"alg missing", sign(t, sk44, `{"kid":"k"}`, payload), false, "unsupported algorithm"},
		{"alg does not match key", sign(t, sk44, kidHeader("ML-DSA-65"), payload), false, "do not match"},
		{"kid missing", sign(t, sk44, `{"alg":"ML-DSA-44","nonce":"n","url":"u"}`, payload), false, "KID or JWK is required"},
		{"kid empty", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"","nonce":"n","url":"u"}`, payload), false, "KID or JWK is required"},
		{"kid and jwk", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"k","jwk":`+jwk44+`}`, payload), false, "mutually exclusive"},
		{"kid and jwk (JWK)", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"k","jwk":`+jwk44+`}`, payload), true, "mutually exclusive"},
		{"jwk missing (JWK)", sign(t, sk44, kidHeader("ML-DSA-44"), payload), true, "JWK is required"},
		{"jwk null (JWK)", sign(t, sk44, `{"alg":"ML-DSA-44","jwk":null}`, payload), true, "KID or JWK is required"},
		{"kid missing (KID)", sign(t, sk44, jwkHeader("ML-DSA-44", jwk44), payload), false, "KID is required"},

		// Embedded JWK.
		{"jwk kty EC", sign(t, sk44, jwkHeader("ML-DSA-44", strings.Replace(jwk44, `"kty":"AKP"`, `"kty":"EC"`, 1)), payload), true, "members of another KTY"},
		{"jwk kty OKP", sign(t, sk44, jwkHeader("ML-DSA-44", strings.Replace(jwk44, `"kty":"AKP"`, `"kty":"OKP"`, 1)), payload), true, "KTY must be AKP, EC, or RSA"},
		{"jwk kty missing", sign(t, sk44, jwkHeader("ML-DSA-44", strings.Replace(jwk44, `"kty":"AKP",`, "", 1)), payload), true, "KTY must be AKP, EC, or RSA"},
		{"jwk alg missing", sign(t, sk44, jwkHeader("ML-DSA-44", strings.Replace(jwk44, `"alg":"ML-DSA-44",`, "", 1)), payload), true, "unsupported AKP JWK alg"},
		{"jwk alg does not match header", sign(t, sk44, jwkHeader("ML-DSA-44", publicJWK(v65)), payload), true, "does not match protected header alg"},
		{"jwk alg does not match key size", sign(t, sk44, jwkHeader("ML-DSA-65", strings.Replace(jwk44, "ML-DSA-44", "ML-DSA-65", 1)), payload), true, "invalid public key"},
		{"jwk alg unsupported", sign(t, sk44, jwkHeader("ES256", strings.Replace(jwk44, "ML-DSA-44", "ES256", 1)), payload), true, "unsupported AKP JWK alg"},
		{"jwk pub missing", sign(t, sk44, jwkHeader("ML-DSA-44", `{"kty":"AKP","alg":"ML-DSA-44"}`), payload), true, "invalid public key"},
		{"jwk pub short", sign(t, sk44, jwkHeader("ML-DSA-44", `{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA"}`), payload), true, "invalid public key"},
		{"jwk pub padded", sign(t, sk44, jwkHeader("ML-DSA-44", strings.Replace(jwk44, v44.JWK.Pub, v44.JWK.Pub+"==", 1)), payload), true, "illegal base64"},
		{"jwk pub tampered", sign(t, sk44, jwkHeader("ML-DSA-44", `{"kty":"AKP","alg":"ML-DSA-44","pub":"`+b64(string(tamperedPub))+`"}`), payload), true, "invalid signature"},
		{"jwk with priv", sign(t, sk44, jwkHeader("ML-DSA-44", withMember(jwk44, `"priv":"`+v44.JWK.Priv+`"`)), payload), true, "unknown object member name"},
		{"jwk with use", sign(t, sk44, jwkHeader("ML-DSA-44", withMember(jwk44, `"use":"sig"`)), payload), true, "unknown object member name"},
		{"jwk with key_ops", sign(t, sk44, jwkHeader("ML-DSA-44", withMember(jwk44, `"key_ops":["sign"]`)), payload), true, "unknown object member name"},
		{"jwk with x5c", sign(t, sk44, jwkHeader("ML-DSA-44", withMember(jwk44, `"x5c":[]`)), payload), true, "unknown object member name"},
		{"jwk signed by another key", sign(t, sk65, jwkHeader("ML-DSA-44", jwk44), payload), true, "invalid signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err acmeerrors.Error
			if tt.jwk {
				_, _, err = verifyJWK(tt.body)
			} else {
				_, _, err = verifyKID(tt.body, pub44)
			}
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestErrorTypes(t *testing.T) {
	v44, sk44 := loadVector(t, mldsa.MLDSA44())
	_, _, err := verifyKID(sign(t, sk44, `{"alg":"ES512","kid":"k"}`, ""), sk44.PublicKey())
	if err == nil {
		t.Fatal("Verify accepted ES512")
	}
	if err.Type() != "urn:ietf:params:acme:error:badSignatureAlgorithm" || err.Status() != 400 {
		t.Errorf("Verify returned %v (status %d), want badSignatureAlgorithm with status 400", err, err.Status())
	}
	if algs, ok := err.Fields()["algorithms"].([]string); !ok || len(algs) != 6 {
		t.Errorf("Verify error fields %v, want algorithms list", err.Fields())
	}

	_, _, err = verifyJWK(sign(t, sk44, `{"alg":"ML-DSA-44","jwk":{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA"}}`, ""))
	if err == nil {
		t.Fatal("Parse accepted invalid public key")
	}
	if err.Type() != "urn:ietf:params:acme:error:badPublicKey" || err.Status() != 400 {
		t.Errorf("Parse returned %v (status %d), want badPublicKey with status 400", err, err.Status())
	}

	_, _, err = verifyJWK(sign(t, sk44, `{"alg":"ML-DSA-44","jwk":`+publicJWK(v44)+`}`, ""))
	if err != nil {
		t.Errorf("Verify: %v", err)
	}
}

// TestJWKThumbprint checks the thumbprint against the kid values of the RFC 9964
// examples, which per Appendix A are the JWK Thumbprints of the keys.
func TestJWKThumbprint(t *testing.T) {
	for _, params := range allParams {
		t.Run(params.String(), func(t *testing.T) {
			v, sk := loadVector(t, params)
			if got := jws.JWKThumbprint(sk.PublicKey()); got != v.JWK.KID {
				t.Errorf("thumbprint %q, want %q", got, v.JWK.KID)
			}
		})
	}
}

// TestParse checks that Parse extracts the kid or JWK without verifying the
// signature, so that callers can look up the account key before Verify, and
// that Verify refuses a key that does not match the embedded JWK.
func TestParse(t *testing.T) {
	v44, sk44 := loadVector(t, mldsa.MLDSA44())
	_, sk65 := loadVector(t, mldsa.MLDSA65())
	const account = "https://example.com/acme/acct/evOfKhNU60wg"
	p, pl, s := signParts(t, sk44, `{"alg":"ML-DSA-44","kid":"`+account+`","nonce":"n","url":"u"}`, "{}")

	corrupted := []byte(s)
	corrupted[len(corrupted)/2] ^= 1
	for _, body := range [][]byte{flattened(p, pl, string(corrupted)), flattened(p, pl, "")} {
		u, err := jws.Parse(body)
		if err != nil {
			t.Fatalf("Parse with an invalid signature: %v", err)
		}
		if kid, err := u.KID(); err != nil || kid != account {
			t.Errorf("KID returned %q, %v", kid, err)
		}
		if _, err := u.JWK(); err == nil {
			t.Error("JWK accepted a kid-authenticated JWS")
		}
		if _, err := u.Verify(sk44.PublicKey()); err == nil {
			t.Error("Verify accepted an invalid signature")
		}
	}

	u, err := jws.Parse(sign(t, sk44, `{"alg":"ML-DSA-44","jwk":`+publicJWK(v44)+`}`, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.KID(); err == nil {
		t.Error("KID accepted a jwk-authenticated JWS")
	}
	pub, err := u.JWK()
	if err != nil || !sk44.PublicKey().Equal(pub) {
		t.Errorf("JWK returned %v, %v", pub, err)
	}
	if _, err := u.Verify(sk65.PublicKey()); err == nil {
		t.Error("Verify accepted a key that does not match the JWK")
	}
	if _, err := u.Verify(pub); err != nil {
		t.Errorf("Verify: %v", err)
	}

	for _, tt := range []struct {
		name string
		body []byte
		want string
	}{
		{"kid and jwk", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"k","jwk":`+publicJWK(v44)+`}`, ""), "mutually exclusive"},
		{"kid missing", sign(t, sk44, `{"alg":"ML-DSA-44"}`, ""), "KID or JWK is required"},
		{"kid empty", sign(t, sk44, `{"alg":"ML-DSA-44","kid":""}`, ""), "KID or JWK is required"},
		{"unknown header parameter", sign(t, sk44, `{"alg":"ML-DSA-44","kid":"k","typ":"JOSE"}`, ""), "unknown object member name"},
		{"invalid body", []byte("{"), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u, err := jws.Parse(tt.body)
			if err == nil {
				t.Fatalf("accepted, returned %+v", u)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

// rfc7515Vector is one of the JWS examples from RFC 7515, Appendix A.2 (RS256)
// and A.3 (ES256), as stored in testdata. Each example is a JWS in compact
// serialization, along with the private JWK that signed it.
type rfc7515Vector struct {
	JWK map[string]string `json:"jwk"`
	JWS string            `json:"jws"`
}

func loadRFC7515(t *testing.T, name string) *rfc7515Vector {
	t.Helper()
	data, err := os.ReadFile("testdata/rfc7515-" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v rfc7515Vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// loadRSA returns the RSA key of RFC 7515, Appendix A.2, and its public JWK.
func loadRSA(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	v := loadRFC7515(t, "a2")
	n := func(name string) *big.Int { return new(big.Int).SetBytes(unb64(t, v.JWK[name])) }
	sk := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n("n"), E: int(n("e").Int64())},
		D:         n("d"),
		Primes:    []*big.Int{n("p"), n("q")},
	}
	if err := sk.Validate(); err != nil {
		t.Fatal(err)
	}
	return sk, `{"kty":"RSA","n":"` + v.JWK["n"] + `","e":"` + v.JWK["e"] + `"}`
}

// loadEC returns the P-256 key of RFC 7515, Appendix A.3, and its public JWK.
func loadEC(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	v := loadRFC7515(t, "a3")
	sk, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), unb64(t, v.JWK["d"]))
	if err != nil {
		t.Fatal(err)
	}
	return sk, `{"kty":"EC","crv":"P-256","x":"` + v.JWK["x"] + `","y":"` + v.JWK["y"] + `"}`
}

// generateP384 returns a new P-384 key and its public JWK.
func generateP384(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	sk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := sk.X.FillBytes(make([]byte, 48)), sk.Y.FillBytes(make([]byte, 48))
	return sk, `{"kty":"EC","crv":"P-384","x":"` + b64(string(x)) + `","y":"` + b64(string(y)) + `"}`
}

// TestRFC7515Vectors verifies the signatures of the RFC 7515 Appendix A.2 and
// A.3 examples. Their protected headers have neither "kid" nor "jwk", so Parse
// rejects them, and the test verifies the signatures directly.
func TestRFC7515Vectors(t *testing.T) {
	_, rsaJWK := loadRSA(t)
	_, ecJWK := loadEC(t)
	for _, tt := range []struct{ name, alg, jwk string }{
		{"a2", "RS256", rsaJWK},
		{"a3", "ES256", ecJWK},
	} {
		t.Run(tt.alg, func(t *testing.T) {
			parts := strings.Split(loadRFC7515(t, tt.name).JWS, ".")
			if len(parts) != 3 {
				t.Fatalf("compact JWS has %d parts", len(parts))
			}
			if got, want := string(unb64(t, parts[0])), `{"alg":"`+tt.alg+`"}`; got != want {
				t.Errorf("protected header %q, want %q", got, want)
			}
			pub, err := jws.ParseJWK([]byte(tt.jwk))
			if err != nil {
				t.Fatalf("ParseJWK: %v", err)
			}
			if got := jws.Alg(pub); got != tt.alg {
				t.Errorf("Alg = %q, want %q", got, tt.alg)
			}
			input, sig := []byte(parts[0]+"."+parts[1]), unb64(t, parts[2])
			if err := jws.VerifySignature(pub, input, sig); err != nil {
				t.Errorf("signature does not verify: %v", err)
			}
			sig[len(sig)/2] ^= 1
			if err := jws.VerifySignature(pub, input, sig); err == nil {
				t.Error("corrupted signature verifies")
			}

			_, err = jws.Parse(flattened(parts[0], parts[1], parts[2]))
			if err == nil || !strings.Contains(err.Error(), "KID or JWK is required") {
				t.Errorf("Parse returned %v, want an error for the missing kid and jwk", err)
			}
		})
	}
}

// TestECDSAAndRSA runs the new-account and account update examples of RFC
// 8555 with the RFC 7515 example keys, and with a P-384 key.
func TestECDSAAndRSA(t *testing.T) {
	_, sk44 := loadVector(t, mldsa.MLDSA44())
	rsaKey, rsaJWK := loadRSA(t)
	ecKey, ecJWK := loadEC(t)
	p384Key, p384JWK := generateP384(t)
	keys := []struct {
		alg string
		sk  crypto.Signer
		jwk string
	}{
		{"RS256", rsaKey, rsaJWK},
		{"ES256", ecKey, ecJWK},
		{"ES384", p384Key, p384JWK},
	}
	for _, k := range keys {
		t.Run(k.alg, func(t *testing.T) {
			withAlg := strings.TrimSuffix(k.jwk, "}") + `,"alg":"` + k.alg + `"}`
			for _, jwk := range []string{k.jwk, withAlg} {
				body := sign(t, k.sk, `{"alg":"`+k.alg+`","jwk":`+jwk+`,"nonce":"6S8IqOGY7eL2lsGoTZYifg","url":"https://example.com/acme/new-account"}`,
					`{"termsOfServiceAgreed":true}`)
				pub, r, err := verifyJWK(body)
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if !k.sk.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(pub) {
					t.Error("returned public key does not match")
				}
				if got := jws.Alg(pub); got != k.alg {
					t.Errorf("Alg = %q, want %q", got, k.alg)
				}
				if r.Nonce != "6S8IqOGY7eL2lsGoTZYifg" || r.URL != "https://example.com/acme/new-account" {
					t.Errorf("nonce %q url %q", r.Nonce, r.URL)
				}
				if string(r.Payload) != `{"termsOfServiceAgreed":true}` {
					t.Errorf("payload %q", r.Payload)
				}
			}

			const account = "https://example.com/acme/acct/evOfKhNU60wg"
			body := sign(t, k.sk, `{"alg":"`+k.alg+`","kid":"`+account+`","nonce":"ax5RnthDqp_Yf4_HZnFLmA","url":"`+account+`"}`,
				`{"contact":["mailto:admin@example.org"]}`)
			kid, _, err := verifyKID(body, k.sk.Public())
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if kid != account {
				t.Errorf("kid %q, want %q", kid, account)
			}
			for _, other := range keys {
				if other.alg == k.alg {
					continue
				}
				if _, _, err := verifyKID(body, other.sk.Public()); err == nil || !strings.Contains(err.Error(), "do not match") {
					t.Errorf("Verify with the %s key returned %v, want an alg mismatch", other.alg, err)
				}
			}
			if _, _, err := verifyKID(body, sk44.PublicKey()); err == nil || !strings.Contains(err.Error(), "do not match") {
				t.Errorf("Verify with an ML-DSA key returned %v, want an alg mismatch", err)
			}
		})
	}
}

// TestRejectECDSAAndRSA is TestReject for the EC and RSA keys, JWKs, and
// signatures.
func TestRejectECDSAAndRSA(t *testing.T) {
	v44, sk44 := loadVector(t, mldsa.MLDSA44())
	rsaKey, rsaJWK := loadRSA(t)
	ecKey, ecJWK := loadEC(t)
	p384Key, p384JWK := generateP384(t)
	a2, a3 := loadRFC7515(t, "a2").JWK, loadRFC7515(t, "a3").JWK
	const account = "https://example.com/acme/acct/evOfKhNU60wg"
	const payload = `{"contact":["mailto:admin@example.org"]}`

	kidHeader := func(alg string) string {
		return `{"alg":"` + alg + `","kid":"` + account + `","nonce":"ax5RnthDqp_Yf4_HZnFLmA","url":"` + account + `"}`
	}
	jwkHeader := func(alg, jwk string) string {
		return `{"alg":"` + alg + `","jwk":` + jwk + `,"nonce":"6S8IqOGY7eL2lsGoTZYifg","url":"https://example.com/acme/new-account"}`
	}
	withMember := func(jwk, member string) string {
		return strings.TrimSuffix(jwk, "}") + "," + member + "}"
	}
	ec := func(x, y string) string {
		return `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `"}`
	}
	rs := func(n, e string) string {
		return `{"kty":"RSA","n":"` + n + `","e":"` + e + `"}`
	}
	x, n := unb64(t, a3["x"]), unb64(t, a2["n"])
	evenN := bytes.Clone(n)
	evenN[len(evenN)-1] &^= 1

	// resign replaces the signature of a JWS with a signature of its SHA-256
	// digest.
	resign := func(sk crypto.Signer, protected string, sig func(digest []byte) ([]byte, error)) []byte {
		t.Helper()
		p, pl, _ := signParts(t, sk, protected, payload)
		h := sha256.Sum256([]byte(p + "." + pl))
		s, err := sig(h[:])
		if err != nil {
			t.Fatal(err)
		}
		return flattened(p, pl, b64(string(s)))
	}
	ecP, ecPl, ecS := signParts(t, ecKey, kidHeader("ES256"), payload)
	rsaP, rsaPl, rsaS := signParts(t, rsaKey, kidHeader("RS256"), payload)
	p384P, p384Pl, p384S := signParts(t, p384Key, kidHeader("ES384"), payload)
	corrupt := func(s string) string {
		b := []byte(s)
		if b[len(b)/2] == 'A' {
			b[len(b)/2] = 'B'
		} else {
			b[len(b)/2] = 'A'
		}
		return string(b)
	}

	tests := []struct {
		name string
		body []byte
		pub  crypto.PublicKey // verify with verifyKID, or with verifyJWK if nil
		want string           // substring of the error
	}{
		// Algorithm and key.
		{"RS256 with EC key", sign(t, ecKey, kidHeader("RS256"), payload), ecKey.Public(), "do not match"},
		{"ES256 with RSA key", sign(t, rsaKey, kidHeader("ES256"), payload), rsaKey.Public(), "do not match"},
		{"ML-DSA-44 with EC key", sign(t, ecKey, kidHeader("ML-DSA-44"), payload), ecKey.Public(), "do not match"},
		{"ES256 with ML-DSA key", sign(t, sk44, kidHeader("ES256"), payload), sk44.Public(), "do not match"},
		{"RS256 with EC jwk", sign(t, ecKey, jwkHeader("RS256", ecJWK), payload), nil, "does not match protected header alg"},
		{"ES256 with RSA jwk", sign(t, rsaKey, jwkHeader("ES256", rsaJWK), payload), nil, "does not match protected header alg"},
		{"ES256 with ML-DSA jwk", sign(t, sk44, jwkHeader("ES256", publicJWK(v44)), payload), nil, "does not match protected header alg"},
		{"ML-DSA-44 with EC jwk", sign(t, ecKey, jwkHeader("ML-DSA-44", ecJWK), payload), nil, "does not match protected header alg"},
		{"ES384 with P-256 key", sign(t, ecKey, kidHeader("ES384"), payload), ecKey.Public(), "do not match"},
		{"ES256 with P-384 key", sign(t, p384Key, kidHeader("ES256"), payload), p384Key.Public(), "do not match"},
		{"ES384 with P-256 jwk", sign(t, ecKey, jwkHeader("ES384", ecJWK), payload), nil, "does not match protected header alg"},
		{"ES256 with P-384 jwk", sign(t, p384Key, jwkHeader("ES256", p384JWK), payload), nil, "does not match protected header alg"},

		// ES256 signatures.
		{"ES256 corrupted signature", flattened(ecP, ecPl, corrupt(ecS)), ecKey.Public(), "invalid signature"},
		{"ES256 truncated signature", flattened(ecP, ecPl, ecS[:len(ecS)-2]), ecKey.Public(), "invalid signature length"},
		{"ES256 empty signature", flattened(ecP, ecPl, ""), ecKey.Public(), "invalid signature length"},
		{"ES256 ASN.1 signature", resign(ecKey, kidHeader("ES256"), func(digest []byte) ([]byte, error) {
			return ecdsa.SignASN1(rand.Reader, ecKey, digest)
		}), ecKey.Public(), "invalid signature length"},
		{"ES256 signed by another key", sign(t, ecKey, jwkHeader("ES256", ec(a3["y"], a3["x"])), payload), nil, "invalid public key"},

		// ES384 signatures.
		{"ES384 corrupted signature", flattened(p384P, p384Pl, corrupt(p384S)), p384Key.Public(), "invalid signature"},
		{"ES384 truncated signature", flattened(p384P, p384Pl, p384S[:len(p384S)-2]), p384Key.Public(), "invalid signature length"},
		{"ES384 signature of the SHA-256 digest", resign(p384Key, kidHeader("ES384"), func(digest []byte) ([]byte, error) {
			r, s, err := ecdsa.Sign(rand.Reader, p384Key, digest)
			if err != nil {
				return nil, err
			}
			return append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...), nil
		}), p384Key.Public(), "invalid signature"},
		{"ES384 signed by a P-256 key", sign(t, ecKey, jwkHeader("ES384", p384JWK), payload), nil, "invalid signature length"},

		// RS256 signatures.
		{"RS256 corrupted signature", flattened(rsaP, rsaPl, corrupt(rsaS)), rsaKey.Public(), "signature verification failed"},
		{"RS256 truncated signature", flattened(rsaP, rsaPl, rsaS[:len(rsaS)-4]), rsaKey.Public(), "signature verification failed"},
		{"RS256 empty signature", flattened(rsaP, rsaPl, ""), rsaKey.Public(), "signature verification failed"},
		{"RS256 PSS signature", resign(rsaKey, kidHeader("RS256"), func(digest []byte) ([]byte, error) {
			return rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, digest, nil)
		}), rsaKey.Public(), "signature verification failed"},
		{"RS256 SHA-384 signature", resign(rsaKey, kidHeader("RS256"), func(digest []byte) ([]byte, error) {
			return rsa.SignPKCS1v15(nil, rsaKey, crypto.SHA384, make([]byte, 48))
		}), rsaKey.Public(), "signature verification failed"},

		// EC JWK.
		{"EC jwk alg ES384", sign(t, ecKey, jwkHeader("ES256", withMember(ecJWK, `"alg":"ES384"`)), payload), nil, "alg must be ES256"},
		{"EC jwk alg RS256", sign(t, ecKey, jwkHeader("RS256", withMember(ecJWK, `"alg":"RS256"`)), payload), nil, "alg must be ES256"},
		{"EC jwk crv P-521", sign(t, ecKey, jwkHeader("ES256", strings.Replace(ecJWK, "P-256", "P-521", 1)), payload), nil, "crv must be P-256 or P-384"},
		{"EC jwk crv P-384 with a P-256 point", sign(t, ecKey, jwkHeader("ES384", strings.Replace(ecJWK, "P-256", "P-384", 1)), payload), nil, "coordinates must be 48 bytes"},
		{"EC jwk crv P-256 with a P-384 point", sign(t, p384Key, jwkHeader("ES256", strings.Replace(p384JWK, "P-384", "P-256", 1)), payload), nil, "coordinates must be 32 bytes"},
		{"EC jwk P-384 alg ES256", sign(t, p384Key, jwkHeader("ES256", withMember(p384JWK, `"alg":"ES256"`)), payload), nil, "alg must be ES384"},
		{"EC jwk crv missing", sign(t, ecKey, jwkHeader("ES256", strings.Replace(ecJWK, `"crv":"P-256",`, "", 1)), payload), nil, "crv must be P-256"},
		{"EC jwk y missing", sign(t, ecKey, jwkHeader("ES256", `{"kty":"EC","crv":"P-256","x":"`+a3["x"]+`"}`), payload), nil, "coordinates must be 32 bytes"},
		{"EC jwk x short", sign(t, ecKey, jwkHeader("ES256", ec(b64(string(x[1:])), a3["y"])), payload), nil, "coordinates must be 32 bytes"},
		{"EC jwk x long", sign(t, ecKey, jwkHeader("ES256", ec(b64("\x00"+string(x)), a3["y"])), payload), nil, "coordinates must be 32 bytes"},
		{"EC jwk off curve", sign(t, ecKey, jwkHeader("ES256", ec(a3["x"], a3["x"])), payload), nil, "invalid public key"},
		{"EC jwk point at infinity", sign(t, ecKey, jwkHeader("ES256", ec(b64(string(make([]byte, 32))), b64(string(make([]byte, 32))))), payload), nil, "invalid public key"},
		{"EC jwk with d", sign(t, ecKey, jwkHeader("ES256", withMember(ecJWK, `"d":"`+a3["d"]+`"`)), payload), nil, "unknown object member name"},
		{"EC jwk with pub", sign(t, ecKey, jwkHeader("ES256", withMember(ecJWK, `"pub":"AAAA"`)), payload), nil, "members of another KTY"},
		{"EC jwk with n", sign(t, ecKey, jwkHeader("ES256", withMember(ecJWK, `"n":"AAAA"`)), payload), nil, "members of another KTY"},
		{"AKP jwk with x", sign(t, sk44, jwkHeader("ML-DSA-44", withMember(publicJWK(v44), `"x":"`+a3["x"]+`"`)), payload), nil, "members of another KTY"},

		// RSA JWK.
		{"RSA jwk alg PS256", sign(t, rsaKey, jwkHeader("RS256", withMember(rsaJWK, `"alg":"PS256"`)), payload), nil, "alg must be RS256"},
		{"RSA jwk alg ES256", sign(t, rsaKey, jwkHeader("ES256", withMember(rsaJWK, `"alg":"ES256"`)), payload), nil, "alg must be RS256"},
		{"RSA jwk n with leading zero", sign(t, rsaKey, jwkHeader("RS256", rs(b64("\x00"+string(n)), "AQAB")), payload), nil, "not minimally encoded"},
		{"RSA jwk n missing", sign(t, rsaKey, jwkHeader("RS256", `{"kty":"RSA","e":"AQAB"}`), payload), nil, "not minimally encoded"},
		{"RSA jwk e with leading zero", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], "AAEAAQ")), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e missing", sign(t, rsaKey, jwkHeader("RS256", `{"kty":"RSA","n":"`+a2["n"]+`"}`), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e empty", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], "")), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e even", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], "AQAA")), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e 3", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], "Aw")), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e 65539", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], "AQAD")), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e 1", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], "AQ")), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e 2^31 + 1", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], b64("\x80\x00\x00\x01"))), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk e 2^32 + 1", sign(t, rsaKey, jwkHeader("RS256", rs(a2["n"], b64("\x01\x00\x00\x00\x01"))), payload), nil, "RSA exponent is not 65537"},
		{"RSA jwk 1024-bit modulus", sign(t, rsaKey, jwkHeader("RS256", rs(b64(string(n[:128])), "AQAB")), payload), nil, "RSA modulus is 1024 bits"},
		{"RSA jwk 2047-bit modulus", sign(t, rsaKey, jwkHeader("RS256", rs(b64("\x7f"+string(n[1:])), "AQAB")), payload), nil, "RSA modulus is 2047 bits"},
		{"RSA jwk 4097-bit modulus", sign(t, rsaKey, jwkHeader("RS256", rs(b64("\x01"+strings.Repeat(string(n), 2)), "AQAB")), payload), nil, "RSA modulus is 4097 bits"},
		{"RSA jwk even modulus", sign(t, rsaKey, jwkHeader("RS256", rs(b64(string(evenN)), "AQAB")), payload), nil, "RSA modulus is even"},
		{"RSA jwk with d", sign(t, rsaKey, jwkHeader("RS256", withMember(rsaJWK, `"d":"`+a2["d"]+`"`)), payload), nil, "unknown object member name"},
		{"RSA jwk with crv", sign(t, rsaKey, jwkHeader("RS256", withMember(rsaJWK, `"crv":"P-256"`)), payload), nil, "members of another KTY"},
		{"RSA jwk with pub", sign(t, rsaKey, jwkHeader("RS256", withMember(rsaJWK, `"pub":"AAAA"`)), payload), nil, "members of another KTY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err acmeerrors.Error
			if tt.pub == nil {
				_, _, err = verifyJWK(tt.body)
			} else {
				_, _, err = verifyKID(tt.body, tt.pub)
			}
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

// TestJWKThumbprintRSAAndEC checks the thumbprint of the RSA key in the RFC
// 7638, Section 3.1 example. For P-256 and P-384 keys, it checks the
// thumbprint against the hash of the JSON object in RFC 7638, Section 3.2.
func TestJWKThumbprintRSAAndEC(t *testing.T) {
	data, err := os.ReadFile("testdata/rfc7638.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		JWK        json.RawMessage `json:"jwk"`
		Thumbprint string          `json:"thumbprint"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	pub, e := jws.ParseJWK(v.JWK)
	if e != nil {
		t.Fatalf("ParseJWK: %v", e)
	}
	if got := jws.JWKThumbprint(pub); got != v.Thumbprint {
		t.Errorf("RSA thumbprint %q, want %q", got, v.Thumbprint)
	}

	// The x-coordinate of the second key starts with a zero byte. It is the
	// Debian weak key le64/secp256r1/secp256r1_144_nornd_le64.key.
	ecKey, _ := loadEC(t)
	zeroKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), unhex(t, "a71c755dc26eed85df63733b076cd2155b416500845e7c49688dc076ed11c469"))
	if err != nil {
		t.Fatal(err)
	}
	p384Key, _ := generateP384(t)
	for _, sk := range []*ecdsa.PrivateKey{ecKey, zeroKey, p384Key} {
		crv, size := sk.Params().Name, sk.Params().BitSize/8
		x := b64(string(sk.X.FillBytes(make([]byte, size))))
		y := b64(string(sk.Y.FillBytes(make([]byte, size))))
		pub, e := jws.ParseJWK([]byte(`{"kty":"EC","crv":"` + crv + `","x":"` + x + `","y":"` + y + `"}`))
		if e != nil {
			t.Fatalf("ParseJWK: %v", e)
		}
		if !sk.PublicKey.Equal(pub) {
			t.Error("ParseJWK returned a different key")
		}
		h := sha256.Sum256([]byte(`{"crv":"` + crv + `","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
		if got, want := jws.JWKThumbprint(pub), b64(string(h[:])); got != want {
			t.Errorf("EC thumbprint %q, want %q", got, want)
		}
	}
	if zeroKey.X.BitLen() > 248 {
		t.Errorf("x-coordinate has %d bits, want a leading zero byte", zeroKey.X.BitLen())
	}
}

// TestRSAModulusSize checks the accepted sizes of an RSA modulus with integers
// made from the RFC 7515 modulus, which are not real keys.
func TestRSAModulusSize(t *testing.T) {
	n := unb64(t, loadRFC7515(t, "a2").JWK["n"])
	if len(n) != 256 || n[0]&0x80 == 0 {
		t.Fatal("the RFC 7515 modulus is not 2048 bits")
	}
	for _, tt := range []struct {
		modulus string
		bits    int
		ok      bool
	}{
		{string(n[:128]), 1024, false},
		{"\x7f" + string(n[1:]), 2047, false},
		{string(n), 2048, true},
		{"\x01" + string(n), 2049, false},
		{"\x80" + string(n), 2056, false},
		{string(n[:127]) + string(n), 3064, false},
		{"\x7f" + string(n[1:128]) + string(n), 3071, false},
		{string(n[:128]) + string(n), 3072, true},
		{"\x01" + string(n[:128]) + string(n), 3073, false},
		{"\x7f" + string(n[1:]) + string(n), 4095, false},
		{string(n) + string(n), 4096, true},
		{"\x01" + string(n) + string(n), 4097, false},
		{strings.Repeat(string(n), 4), 8192, false},
	} {
		pub, err := jws.ParseJWK([]byte(`{"kty":"RSA","n":"` + b64(tt.modulus) + `","e":"AQAB"}`))
		switch {
		case tt.ok && err != nil:
			t.Errorf("%d-bit modulus: %v", tt.bits, err)
		case tt.ok && pub.(*rsa.PublicKey).N.BitLen() != tt.bits:
			t.Errorf("modulus has %d bits, want %d", pub.(*rsa.PublicKey).N.BitLen(), tt.bits)
		case !tt.ok && (err == nil || !strings.Contains(err.Error(), fmt.Sprintf("RSA modulus is %d bits, not", tt.bits))):
			t.Errorf("%d-bit modulus: got %v, want an error for its size", tt.bits, err)
		}
	}
}
