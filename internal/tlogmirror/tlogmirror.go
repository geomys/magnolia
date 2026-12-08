// Package tlogmirror is a client for c2sp.org/tlog-mirror. Each method is
// the protocol's request of the same name.
package tlogmirror

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A Client submits to one mirror. Its methods are safe for concurrent use.
type Client struct {
	prefix   string
	verifier *torchwood.CosignatureVerifier
	hc       *http.Client
}

// NewClient returns a Client for the mirror with the given submission prefix
// and cosigner key. If hc is nil, http.DefaultClient is used.
func NewClient(prefix string, verifier *torchwood.CosignatureVerifier, hc *http.Client) (*Client, error) {
	u, err := url.Parse(prefix)
	if err != nil {
		return nil, fmt.Errorf("invalid submission prefix: %w", err)
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return nil, errors.New("submission prefix must be an http or https URL")
	case u.Host == "":
		return nil, errors.New("submission prefix must have a host")
	case strings.ContainsAny(prefix, "?#") || u.User != nil:
		return nil, errors.New("submission prefix must not have a query, fragment, or userinfo")
	case strings.HasSuffix(u.Path, "/"):
		return nil, errors.New("submission prefix must not have a trailing slash")
	}
	if verifier == nil {
		return nil, errors.New("missing mirror cosigner key")
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{prefix: prefix, verifier: verifier, hc: hc}, nil
}

// Verifier returns the mirror's cosigner key.
func (c *Client) Verifier() *torchwood.CosignatureVerifier {
	return c.verifier
}

// A ConflictError is returned by AddCheckpoint.
type ConflictError struct {
	Size int64 // of the mirror's pending checkpoint
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("the mirror's pending checkpoint has size %d", e.Size)
}

// An EntriesError is returned by AddEntries.
type EntriesError struct {
	Size   int64  // of a pending checkpoint the mirror accepts uploads up to
	Next   int64  // the first entry the mirror is missing
	Ticket []byte // to pass to the next AddEntries
}

func (e *EntriesError) Error() string {
	return fmt.Sprintf("the mirror accepts uploads up to size %d and is missing entry %d", e.Size, e.Next)
}

// A StatusError is any other unsuccessful response, such as a 422 for a
// proof that does not verify.
type StatusError struct {
	StatusCode int
	Body       string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the mirror responded with status %d: %q", e.StatusCode, e.Body)
}

// maxProofHashes is the maximum number of hashes in any proof of the
// protocol.
const maxProofHashes = 63

// AddCheckpoint submits checkpoint, signed by the log, as the mirror's
// pending checkpoint, with the consistency proof from the tree of size old.
//
// If old is not the size of the mirror's pending checkpoint, it returns a
// *ConflictError with that size.
func (c *Client) AddCheckpoint(ctx context.Context, old int64, proof tlog.TreeProof, checkpoint []byte) error {
	if old < 0 {
		return fmt.Errorf("invalid old size %d", old)
	}
	if len(proof) > maxProofHashes {
		return fmt.Errorf("consistency proof has %d hashes, the maximum is %d", len(proof), maxProofHashes)
	}
	var body bytes.Buffer
	fmt.Fprintf(&body, "old %d\n", old)
	for _, h := range proof {
		fmt.Fprintf(&body, "%s\n", h)
	}
	body.WriteString("\n")
	body.Write(checkpoint)

	resp, err := c.post(ctx, "add-checkpoint", body.Bytes(), textHeader)
	if err != nil {
		return err
	}
	switch resp.status {
	case http.StatusOK:
		// A mirror doesn't cosign until the entries are uploaded. A mirror
		// that is also a witness can respond with witness cosignatures, which
		// are ignored.
		return nil
	case http.StatusConflict:
		if resp.contentType != "text/x.tlog.size" {
			return resp.statusError()
		}
		line, rest, ok := strings.Cut(resp.body, "\n")
		size, err := parseSize(line)
		if !ok || rest != "" || err != nil {
			return resp.statusError()
		}
		return &ConflictError{Size: size}
	default:
		return resp.statusError()
	}
}

// A Package is an entry package: consecutive entries that end at or before
// the next multiple of 256, and the subtree consistency proof from the
// subtree that starts at the previous multiple of 256 and ends with them, to
// the tree of the checkpoint.
type Package struct {
	Entries [][]byte
	Proof   torchwood.SubtreeProof
}

// PackagesFromTiles returns the canonical sequence of entry packages for the
// entries from start to the size of tree. It reads the entries from the tiles
// of the log, one entry bundle at a time.
//
// tiles must return entry bundles (tiles with level -1) uncompressed. The
// hashes are verified against tree, but the entries are not: the mirror
// checks them against the proof of their package.
func PackagesFromTiles(ctx context.Context, tree tlog.Tree, start int64, tiles torchwood.TileReader) iter.Seq2[Package, error] {
	hashes := torchwood.TileHashReaderWithContext(ctx, tree, tiles)
	return func(yield func(Package, error) bool) {
		for pos := start; pos < tree.N; {
			tileStart := pos - pos%torchwood.TileWidth
			end := min(tree.N, tileStart+torchwood.TileWidth)
			p, err := packageFromTile(ctx, tree, tileStart, pos, end, tiles, hashes)
			if !yield(p, err) || err != nil {
				return
			}
			pos = end
		}
	}
}

// packageFromTile returns the entry package for the entries [start, end) of
// the tile that starts at tileStart.
func packageFromTile(ctx context.Context, tree tlog.Tree, tileStart, start, end int64, tiles torchwood.TileReader, hashes tlog.HashReader) (Package, error) {
	tile := tlog.Tile{H: torchwood.TileHeight, L: -1, N: tileStart / torchwood.TileWidth, W: int(end - tileStart)}
	data, err := tiles.ReadTiles(ctx, []tlog.Tile{tile})
	if err != nil {
		return Package{}, err
	}
	if len(data) != 1 {
		return Package{}, fmt.Errorf("got %d tiles, expected one", len(data))
	}
	var p Package
	bundle := data[0]
	for i := tileStart; i < end; i++ {
		var e []byte
		e, bundle, err = torchwood.ReadTileEntry(bundle)
		if err != nil {
			return Package{}, fmt.Errorf("entry %d: %w", i, err)
		}
		if i >= start {
			p.Entries = append(p.Entries, e)
		}
	}
	p.Proof, err = torchwood.ProveSubtree(tree.N, tileStart, end, hashes)
	if err != nil {
		return Package{}, err
	}
	return p, nil
}

// maxPackages is the maximum number of entry packages in a request.
const maxPackages = 32

// AddEntries uploads the entries from start to the size of checkpoint, the
// mirror's pending checkpoint. Once the mirror has committed them, it returns
// the checkpoint with the mirror's cosignature as its only signature.
//
// packages is the canonical sequence of entry packages for that interval.
// ticket is the Ticket of a previous *EntriesError, if any. If start is the
// size of checkpoint, there are no packages, and AddEntries only asks the
// mirror for its cosignature.
//
// If the mirror does not complete the upload, AddEntries returns an
// *EntriesError with where the mirror stands.
func (c *Client) AddEntries(ctx context.Context, checkpoint []byte, start int64, ticket []byte, packages iter.Seq2[Package, error]) (cosigned []byte, err error) {
	text, cp, err := parseCheckpoint(checkpoint)
	if err != nil {
		return nil, err
	}
	if start < 0 || start > cp.N {
		return nil, fmt.Errorf("can't upload from %d to a checkpoint of size %d", start, cp.N)
	}
	// The entries are uploaded a tile at a time: each package carries the
	// 256 entries of one tile. The first package is shorter if start is in
	// the middle of a tile, and the last package is shorter if the checkpoint
	// ends in the middle of a tile. The packages are sent in order, at most
	// 32 per request.
	//
	// pending are the encoded packages of the next request, for the entries
	// from pos to end.
	var pending []byte
	pos, end := start, start
	// send makes a request with the pending packages. If the upload is
	// complete, it returns the cosigned checkpoint. Otherwise, it returns
	// the mirror-info describing where the mirror stands after saving the
	// packages.
	send := func() ([]byte, *EntriesError, error) {
		b := &cryptobyte.Builder{}
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(cp.Origin)) })
		b.AddUint64(uint64(pos))
		b.AddUint64(uint64(cp.N))
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ticket) })
		b.AddBytes(pending)
		body, err := b.Bytes()
		if err != nil {
			return nil, nil, fmt.Errorf("couldn't encode the add-entries request: %w", err)
		}
		compressed, err := compress(body)
		if err != nil {
			return nil, nil, err
		}
		resp, err := c.post(ctx, "add-entries", compressed, http.Header{
			"Content-Type":     {"application/octet-stream"},
			"Content-Encoding": {"gzip"},
		})
		if err != nil {
			return nil, nil, err
		}
		switch resp.status {
		case http.StatusOK:
			cosigned, err := c.cosigned(text, resp.body)
			return cosigned, nil, err
		case http.StatusAccepted:
			info, err := parseMirrorInfo(resp)
			if err != nil {
				return nil, nil, resp.statusError()
			}
			return nil, info, nil
		case http.StatusConflict:
			info, err := parseMirrorInfo(resp)
			if err != nil {
				return nil, nil, resp.statusError()
			}
			return nil, nil, info
		default:
			return nil, nil, resp.statusError()
		}
	}

	for p, err := range packages {
		if err != nil {
			return nil, fmt.Errorf("couldn't get the entry package at %d: %w", end, err)
		}
		if end == cp.N {
			break
		}
		if end/torchwood.TileWidth-pos/torchwood.TileWidth == maxPackages {
			cosigned, info, err := send()
			// The mirror can respond with its cosignature early, if it got
			// the rest of the entries from someone else.
			if err != nil || cosigned != nil {
				return cosigned, err
			}
			// The upload only goes on if the mirror saved exactly the
			// packages of the request, towards the same checkpoint.
			if info.Size != cp.N || info.Next != end {
				return nil, info
			}
			pos, ticket = end, info.Ticket
			pending = pending[:0]
		}
		packageEnd := min(cp.N, end-end%torchwood.TileWidth+torchwood.TileWidth)
		if int64(len(p.Entries)) != packageEnd-end {
			return nil, fmt.Errorf("entry package at %d has %d entries, expected %d", end, len(p.Entries), packageEnd-end)
		}
		if len(p.Proof) > maxProofHashes {
			return nil, fmt.Errorf("entry package at %d has a proof of %d hashes, the maximum is %d", end, len(p.Proof), maxProofHashes)
		}
		for _, e := range p.Entries {
			pending, err = torchwood.AppendTileEntry(pending, e)
			if err != nil {
				return nil, fmt.Errorf("entry package at %d: %w", end, err)
			}
		}
		pending = append(pending, byte(len(p.Proof)))
		for _, h := range p.Proof {
			pending = append(pending, h[:]...)
		}
		end = packageEnd
	}
	if end == pos && end < cp.N {
		return nil, fmt.Errorf("no entry packages to upload from %d to %d", pos, cp.N)
	}
	cosigned, info, err := send()
	if err != nil || cosigned != nil {
		return cosigned, err
	}
	return nil, info
}

// cosigned returns the checkpoint with the given text, with the mirror's
// cosignature as its only signature. The cosignature comes from sigs, the
// signature lines of a response. Lines from other keys are ignored.
func (c *Client) cosigned(text, sigs string) ([]byte, error) {
	n, err := note.Open([]byte(text+"\n"+sigs), note.VerifierList(c.verifier))
	if err != nil {
		return nil, fmt.Errorf("couldn't verify the mirror's cosignature: %w", err)
	}
	// note.Open doesn't reject non-canonical base64.
	if _, err := decodeBase64(n.Sigs[0].Base64); err != nil {
		return nil, fmt.Errorf("malformed mirror cosignature: %w", err)
	}
	return note.Sign(&note.Note{Text: text, Sigs: n.Sigs[:1]})
}

// SignSubtree requests the mirror's cosignature on the subtree [start, end),
// with its subtree consistency proof to cosigned, a checkpoint returned by
// AddEntries. The signature is verified against the mirror's key.
func (c *Client) SignSubtree(ctx context.Context, cosigned []byte, start, end int64, hash tlog.Hash, proof torchwood.SubtreeProof) (signature []byte, err error) {
	_, cp, err := parseCheckpoint(cosigned)
	if err != nil {
		return nil, err
	}
	if start < 0 || !torchwood.ValidSubtree(start, end) || end > cp.N {
		return nil, fmt.Errorf("[%d, %d) is not a subtree of a tree of size %d", start, end, cp.N)
	}
	if len(proof) > maxProofHashes {
		return nil, fmt.Errorf("subtree consistency proof has %d hashes, the maximum is %d", len(proof), maxProofHashes)
	}
	var body bytes.Buffer
	fmt.Fprintf(&body, "subtree %d %d\n", start, end)
	fmt.Fprintf(&body, "%s\n", hash)
	for _, h := range proof {
		fmt.Fprintf(&body, "%s\n", h)
	}
	body.WriteString("\n")
	body.Write(cosigned)

	resp, err := c.post(ctx, "sign-subtree", body.Bytes(), textHeader)
	if err != nil {
		return nil, err
	}
	if resp.status != http.StatusOK {
		return nil, resp.statusError()
	}
	line, rest, ok := strings.Cut(resp.body, "\n")
	if !ok || rest != "" {
		return nil, fmt.Errorf("malformed sign-subtree response %q", resp.body)
	}
	signature, err = decodeBase64(line)
	if err != nil {
		return nil, fmt.Errorf("malformed sign-subtree response %q: %w", resp.body, err)
	}
	if !c.verifier.VerifySubtreeRaw(cp.Origin, start, end, hash, signature) {
		return nil, fmt.Errorf("the mirror's cosignature on subtree [%d, %d) doesn't verify", start, end)
	}
	return signature, nil
}

// parseCheckpoint returns the text of a signed checkpoint, and its contents.
// It doesn't verify any signature.
func parseCheckpoint(signed []byte) (text string, cp torchwood.Checkpoint, err error) {
	i := bytes.LastIndex(signed, []byte("\n\n"))
	if i < 0 {
		return "", torchwood.Checkpoint{}, errors.New("malformed checkpoint: no signatures")
	}
	text = string(signed[:i+1])
	cp, err = torchwood.ParseCheckpoint(text)
	if err != nil {
		return "", torchwood.Checkpoint{}, err
	}
	return text, cp, nil
}

// parseMirrorInfo parses a text/x.tlog.mirror-info response body.
func parseMirrorInfo(resp *response) (*EntriesError, error) {
	if resp.contentType != "text/x.tlog.mirror-info" {
		return nil, errors.New("not a mirror-info response")
	}
	lines := strings.Split(resp.body, "\n")
	if len(lines) != 4 || lines[3] != "" {
		return nil, errors.New("malformed mirror-info response")
	}
	size, err := parseSize(lines[0])
	if err != nil {
		return nil, err
	}
	next, err := parseSize(lines[1])
	if err != nil {
		return nil, err
	}
	ticket, err := decodeBase64(lines[2])
	if err != nil {
		return nil, err
	}
	return &EntriesError{Size: size, Next: next, Ticket: ticket}, nil
}

// decodeBase64 decodes canonical standard base64, which the protocol requires.
func decodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	// The decoder ignores CR and LF, even in strict mode.
	if len(s) != base64.StdEncoding.EncodedLen(len(b)) {
		return nil, errors.New("non-canonical base64")
	}
	return b, nil
}

// parseSize parses a tree size or entry index in decimal, with no leading
// zeroes.
func parseSize(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || s != strconv.FormatInt(n, 10) {
		return 0, fmt.Errorf("malformed size %q", s)
	}
	return n, nil
}

// maxResponseSize is the maximum size of a response body. The largest
// legitimate one is a handful of ML-DSA signature lines.
const maxResponseSize = 1 << 20 // 1 MiB

type response struct {
	status      int
	contentType string // the media type, in lowercase and without parameters
	body        string
}

func (r *response) statusError() error {
	return &StatusError{StatusCode: r.status, Body: r.body}
}

// textHeader is the header of the requests with a textual body, add-checkpoint
// and sign-subtree. The specifications don't ask for a Content-Type, but some
// mirrors require it.
var textHeader = http.Header{"Content-Type": {"text/plain"}}

// post sends a POST request to an endpoint of the mirror, and returns the
// response, whatever its status.
func (c *Client) post(ctx context.Context, endpoint string, body []byte, header http.Header) (*response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.prefix+"/"+endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	maps.Copy(req.Header, header)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("couldn't read the %s response: %w", endpoint, err)
	}
	if len(b) > maxResponseSize {
		return nil, fmt.Errorf("the %s response is larger than %d bytes", endpoint, maxResponseSize)
	}
	contentType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return &response{
		status:      resp.StatusCode,
		contentType: contentType,
		body:        string(b),
	}, nil
}

func compress(data []byte) ([]byte, error) {
	b := &bytes.Buffer{}
	w := gzip.NewWriter(b)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
