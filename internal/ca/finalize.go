package ca

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"geomys.org/magnolia/internal/acmeerrors"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/mtc"
	"geomys.org/magnolia/internal/weakkeys"
)

func (ca *CA) handleFinalize(payload []byte, r *http.Request) (*response, acmeerrors.Error) {
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, acmeerrors.New("malformed", 400, "invalid JSON payload")
	}
	ord, err := ca.loadOrder(r.PathValue("order"), r)
	if err != nil {
		return nil, err
	}
	if status, _, _ := ord.status(); status != "ready" {
		return nil, acmeerrors.New("orderNotReady", 403, "order is %s, not ready", status)
	}
	acct, err := ca.accounts.get(r.Context(), ord.account)
	if err != nil {
		return nil, err
	}
	pub, err := verifyCSR(ord, req.CSR, acct.key, !ca.shadowExperiment)
	if err != nil {
		return nil, err
	}
	if err := weakkeys.Check(pub); err != nil {
		return nil, acmeerrors.New("badCSR", 400, "public key is not acceptable: %w", err)
	}

	// A ready order stops being ready only by being finalized, so it's enough
	// to check that no other request started finalizing it in the meantime.
	issuedAt := time.Now()
	ord.mu.Lock()
	if !ord.issuedAt.IsZero() || ord.err != nil {
		ord.mu.Unlock()
		return nil, acmeerrors.New("orderNotReady", 403, "order is already being finalized")
	}
	ord.issuedAt = issuedAt
	ord.mu.Unlock()

	// TODO: EvidenceLeaf, a minimal record of the authorizations.
	evidence := []byte(ca.orderURL(ord))
	token := certToken()
	dnsNames, ips := ord.names()
	// The response waits for the certificate, however long the entry takes to
	// be sequenced, while the order is processing for any other request. If
	// the client goes away, issuance carries on regardless of the request's
	// context, and the order becomes valid.
	//
	// TODO: consider responding with the processing order and a Retry-After
	// after a few seconds, for when the wait is longer than the client's or
	// the server's timeout.
	ctx := context.WithoutCancel(r.Context())
	index, err := ca.issuer.issue(ctx, pub, dnsNames, ips, issuedAt, token, evidence)

	ord.mu.Lock()
	switch {
	case errors.Is(err, lockstep.ErrPoolFull):
		// The entry was not added, so the order can be finalized again.
		ord.issuedAt = time.Time{}
	case err != nil:
		ord.err = err
	default:
		ord.index = index
		ord.token = token
	}
	ord.mu.Unlock()
	if err != nil {
		return nil, err
	}

	return respond(200, ca.renderOrder(ord)).
		WithHeader("Location", ca.orderURL(ord)), nil
}

// verifyCSR checks that the base64url-encoded CSR is for a key that the
// profile allows, other than the account key, and requests exactly the order's
// identifiers. It returns the CSR's public key.
//
// If checkSignature is set, the CSR must be validly signed by its key.
func verifyCSR(ord *order, b64 string, accountKey *mldsa.PublicKey, checkSignature bool) (crypto.PublicKey, acmeerrors.Error) {
	der, err := base64.RawURLEncoding.Strict().DecodeString(b64)
	// The decoder ignores CR and LF, even in strict mode.
	if err != nil || len(b64) != base64.RawURLEncoding.EncodedLen(len(der)) {
		return nil, acmeerrors.New("badCSR", 400, "CSR is not valid base64url")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, acmeerrors.New("badCSR", 400, "couldn't parse CSR: %w", err)
	}
	if checkSignature {
		if err := csr.CheckSignature(); err != nil {
			return nil, acmeerrors.New("badCSR", 400, "invalid CSR signature: %w", err)
		}
	}
	if err := mtc.CheckPublicKey(csr.PublicKey); err != nil {
		return nil, acmeerrors.New("badCSR", 400, "CSR public key is not acceptable: %w", err)
	}
	if accountKey.Equal(csr.PublicKey) {
		return nil, acmeerrors.New("badCSR", 400, "CSR public key must not be the account key")
	}
	if len(csr.EmailAddresses) != 0 || len(csr.URIs) != 0 {
		return nil, acmeerrors.New("badCSR", 400, "CSR must only request DNS names and IP addresses")
	}
	if cn := csr.Subject.CommonName; cn != "" && !slices.Contains(csr.DNSNames, cn) {
		return nil, acmeerrors.New("badCSR", 400, "CSR common name %q is not one of its DNS names", cn)
	}
	var got []identifier
	for _, name := range csr.DNSNames {
		got = append(got, identifier{Type: "dns", Value: name})
	}
	for _, ip := range csr.IPAddresses {
		addr, _ := netip.AddrFromSlice(ip)
		got = append(got, identifier{Type: "ip", Value: addr.String()})
	}
	slices.SortFunc(got, identifier.compare)
	got = slices.Compact(got)
	want := slices.SortedFunc(slices.Values(ord.identifiers), identifier.compare)
	if !slices.Equal(got, want) {
		return nil, acmeerrors.New("badCSR", 400, "CSR identifiers %v don't match the order identifiers %v", got, want)
	}
	return csr.PublicKey, nil
}
