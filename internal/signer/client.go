package signer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// A Client makes requests to a [Signer] served by [Signer.Serve].
//
// Its methods return the same errors as the methods of [Signer].
type Client struct {
	url string
	hc  *http.Client
}

// NewClient returns a Client for the signer at url. The config should be from
// [TLSConfig].
func NewClient(url string, config *tls.Config) *Client {
	return &Client{url: url, hc: &http.Client{
		Transport: &http.Transport{TLSClientConfig: config},
		Timeout:   30 * time.Second,
	}}
}

// Heads returns the heads of all the logs, by origin.
func (c *Client) Heads(ctx context.Context) (map[string]tlog.Tree, error) {
	var resp HeadsResponse
	if err := c.post(ctx, "/heads", HeadsRequest{}, &resp); err != nil {
		return nil, err
	}
	heads := make(map[string]tlog.Tree)
	for origin, head := range resp.Heads {
		heads[origin] = tlog.Tree(head)
	}
	return heads, nil
}

// Update applies all the updates, or none of them. If the error is not
// [ErrConflict] or [ErrInconsistent], the updates might or might not have been
// applied.
func (c *Client) Update(ctx context.Context, updates []LogUpdate) error {
	return c.post(ctx, "/update", UpdateRequest{updates}, &UpdateResponse{})
}

// SignCheckpoint signs tree, which must be the head of the log. See
// [Signer.SignCheckpoint].
func (c *Client) SignCheckpoint(ctx context.Context, key, origin string, tree tlog.Tree) ([]byte, error) {
	var resp SignCheckpointResponse
	err := c.post(ctx, "/sign-checkpoint", SignCheckpointRequest{key, origin, Tree(tree)}, &resp)
	return resp.Signature, err
}

// SignSubtree signs a subtree of tree, which must be the head of the log. See
// [Signer.SignSubtree].
func (c *Client) SignSubtree(ctx context.Context, key, origin string, tree tlog.Tree, start, end int64, hash tlog.Hash, proof torchwood.SubtreeProof) ([]byte, error) {
	var resp SignSubtreeResponse
	err := c.post(ctx, "/sign-subtree", SignSubtreeRequest{key, origin, Tree(tree), start, end, hash, proof}, &resp)
	return resp.Signature, err
}

// SignCRL signs a CRL. tbs is the DER encoding of its TBSCertList. See
// [Signer.SignCRL].
func (c *Client) SignCRL(ctx context.Context, key string, tbs []byte) ([]byte, error) {
	var resp SignCRLResponse
	err := c.postBytes(ctx, "/sign-crl?key="+url.QueryEscape(key), tbs, &resp)
	return resp.Signature, err
}

func (c *Client) post(ctx context.Context, path string, req, resp any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return c.postBytes(ctx, path, body, resp)
}

func (c *Client) postBytes(ctx context.Context, path string, body []byte, resp any) error {
	r, err := http.NewRequestWithContext(ctx, "POST", c.url+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	res, err := c.hc.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 1<<10))
		err := errors.New(res.Status)
		for _, e := range []error{ErrForbidden, ErrNotFound, ErrConflict, ErrInconsistent} {
			if res.StatusCode == errorStatus(e) {
				err = e
			}
		}
		return fmt.Errorf("signer: %w: %s", err, bytes.TrimSpace(msg))
	}
	return json.UnmarshalRead(res.Body, resp)
}
