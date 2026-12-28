// Package signer implements the stateful service in front of the HSM. It
// guarantees that the keys on the HSM never sign a split view of a log, even if
// an attacker controls the CA.
//
// For each log, identified by its origin, the signer stores a head, which is the
// latest tree of that log. There are two invariants:
//
//  1. When a key signs a tree, that tree must already be the durable head of the
//     log, or a subtree of it. If the power is cut during the signature, the head
//     is still there afterwards.
//  2. All the trees that the keys ever sign for a log must be consistent.
//
// The second follows from the first, because a head can only be replaced by a
// tree that extends it, as shown by a consistency proof.
//
// The signer has no opinion on the entries of the logs. The CA can log anything,
// but it can't take it back.
//
// # Batches
//
// [Signer.Update] replaces the heads of any number of logs in one transaction,
// so logs that are updated together never get out of step.
//
// Update doesn't sign anything. The new heads are durable before any key can
// sign them, so there are no signatures to discard if the transaction fails, or
// if the machine loses power. The client can ask for the signatures again.
//
// # CRLs
//
// A CA signs its CRLs with the key that signs its logs. [Signer.SignCRL] checks
// that a message is a CRL, so that it can't be mistaken for a tree or a
// certificate. The signer has no opinion on the contents of the CRL.
//
// # Durability
//
// The security of the signer depends on its database never going back to an
// earlier state. In particular, the database must never be restored from a
// backup. If it is lost, the keys must be destroyed, because a new database
// accepts any tree as the first one of a log. See [Open] for how the signer
// handles crashes and I/O errors.
//
// # Protocol
//
// [Signer.Serve] serves the methods of [Signer] over HTTPS, and [Client] calls
// them. Each request is a POST with a JSON body, such as [UpdateRequest]. Only a
// [SignCRLRequest] has a DER-encoded TBSCertList as its body. The two sides pin
// each other's TLS certificate.
//
// Unknown fields are errors, so a new field can relax a check without the risk
// that an older signer ignores it.
//
// # Extensions
//
// These would be compatible with existing clients and databases.
//
// Receipts would let a client sign a tree after the head moved on, like a mirror
// that cosigns a checkpoint once it has the entries. Update would return a
// receipt for each tree, which is an HMAC with a key made at startup, and
// SignCheckpoint would accept an older tree along with its receipt. The signer
// would have to remember the largest checkpoint that each key signed, and refuse
// smaller ones. SignSubtree could instead accept the key's own signature on the
// tree.
//
// Views would be separate sets of heads in the same database, each with its own
// keys. A key must never move between views, so the database would have to record
// the view of each key, starting with the existing ones, before it accepts keys
// for a second view.
package signer

import (
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"filippo.io/torchwood"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/mod/sumdb/tlog"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

var (
	// ErrNotFound means that the log or key doesn't exist.
	ErrNotFound = errors.New("not found")

	// ErrForbidden means that the key can't sign the log, or the message. See
	// [Key].
	ErrForbidden = errors.New("the key can't sign this")

	// ErrConflict means that a request is not relative to the current head of
	// the log.
	ErrConflict = errors.New("not the current head")

	// ErrInconsistent means that a proof doesn't verify against the head of the
	// log.
	ErrInconsistent = errors.New("not consistent with the head")
)

// A Signer signs the heads of the logs in its database.
//
// Its methods can be used concurrently.
type Signer struct {
	keys map[string]Key // by ID

	mu     sync.Mutex
	conn   *sqlite.Conn
	failed error // first error returned by conn
}

// A Key signs a single log, or any log in the database. It might also sign CRLs.
type Key struct {
	*torchwood.CosignatureSigner

	// Origin is the origin of the log, or [AnyOrigin].
	Origin string

	// CRLSigner is the private key of the CosignatureSigner. It is nil if the
	// key can't sign CRLs.
	CRLSigner crypto.Signer
}

// AnyOrigin is the Origin of a [Key] that can sign any log.
const AnyOrigin = "*"

// emptyTree is the head of a log that is not in the database.
var emptyTree = tlog.Tree{N: 0, Hash: sha256.Sum256(nil)}

// Create creates a database with no logs at path. It fails if there already is
// one.
func Create(path string) error {
	s, err := openDatabase(path, sqlite.OpenCreate)
	if err != nil {
		return err
	}
	defer s.conn.Close()
	if err := s.exec(`CREATE TABLE heads (
		origin TEXT PRIMARY KEY,
		size   INTEGER NOT NULL,
		hash   BLOB NOT NULL
	) STRICT`, nil); err != nil {
		return fmt.Errorf("couldn't create table: %w", err)
	}
	return nil
}

// Open returns a [Signer] for the keys, with the state in the database at path,
// which must have been created by [Create].
//
// If the database returns any error after Open, the state on disk is unknown,
// and the Signer refuses all requests until the database is opened again.
func Open(path string, keys []Key) (*Signer, error) {
	s, err := openDatabase(path, 0)
	if err != nil {
		return nil, err
	}
	if _, err := s.heads(); err != nil {
		s.conn.Close()
		return nil, fmt.Errorf("couldn't read heads: %w", err)
	}
	for _, k := range keys {
		s.keys[KeyID(k.Verifier())] = k
	}
	return s, nil
}

// KeyID returns the ID of a key in the requests to the signer. It is the name
// and key hash of the verifier, as in the first two fields of a vkey.
func KeyID(v *torchwood.CosignatureVerifier) string {
	return fmt.Sprintf("%s+%08x", v.Name(), v.KeyHash())
}

// openDatabase opens the database at path, which can be a SQLite URI.
func openDatabase(path string, flags sqlite.OpenFlags) (*Signer, error) {
	conn, err := sqlite.OpenConn(path, sqlite.OpenReadWrite, sqlite.OpenURI, flags)
	if err != nil {
		return nil, fmt.Errorf("couldn't open database: %w", err)
	}
	// If another process has the database open, fail instead of waiting.
	conn.SetBusyTimeout(0)
	s := &Signer{keys: make(map[string]Key), conn: conn}
	for _, q := range []struct{ query, result string }{
		// Delete the old journal, after SQLite rolls it back if necessary. If a
		// previous signer failed to sync the journal at the end of a commit, the
		// disk might still have a valid one. If VACUUM overwrote it, a power cut
		// could leave a mix of the two, and SQLite would roll back only some of
		// the pages. SQLite only deletes the journal when it leaves PERSIST mode
		// without an exclusive lock.
		{"PRAGMA journal_mode = PERSIST", "persist"},
		{"PRAGMA journal_mode = DELETE", "delete"},

		// Keep the database locked until it's closed, so that there is only
		// ever one signer using it.
		{"PRAGMA locking_mode = EXCLUSIVE", "exclusive"},

		// A transaction is committed by overwriting the header of the rollback
		// journal, and then syncing it. By that time, the database has already
		// been synced. FULL makes COMMIT wait for all those syncs.
		//
		// Don't use a write-ahead log. SQLite ignores the transactions that
		// follow a corrupted WAL frame, instead of returning an error, and that
		// would bring back old heads.
		{"PRAGMA journal_mode = PERSIST", "persist"},
		{"PRAGMA synchronous = FULL", ""},
		{"PRAGMA synchronous", "2"},

		// On macOS, fsync doesn't flush the cache of the drive.
		{"PRAGMA fullfsync = TRUE", ""},
		{"PRAGMA fullfsync", "1"},

		// If a previous signer failed to sync the database, the page cache of
		// the operating system might have changes that are not on disk, and that
		// will never be written to disk. VACUUM writes and syncs every page, so
		// that everything we read from here on is durable.
		{"PRAGMA temp_store = MEMORY", ""},
		{"VACUUM", ""},

		{"PRAGMA integrity_check", "ok"},
	} {
		var result string
		if err := s.exec(q.query, func(stmt *sqlite.Stmt) error {
			result = stmt.ColumnText(0)
			return nil
		}); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%s: %w", q.query, err)
		}
		if result != q.result {
			conn.Close()
			return nil, fmt.Errorf("%s returned %q, expected %q", q.query, result, q.result)
		}
	}
	return s, nil
}

// Close closes the database.
func (s *Signer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil {
		s.failed = errors.New("signer is closed")
	}
	return s.conn.Close()
}

// checkFailed returns an error if the database returned one. s.mu must be held.
func (s *Signer) checkFailed() error {
	if s.failed != nil {
		return fmt.Errorf("signer stopped after a database error: %w", s.failed)
	}
	return nil
}

// exec executes a query. All accesses to the database go through exec, which
// does nothing after the first error. s.mu must be held.
func (s *Signer) exec(query string, row func(*sqlite.Stmt) error, args ...any) error {
	if err := s.checkFailed(); err != nil {
		return err
	}
	s.failed = sqlitex.Execute(s.conn, query, &sqlitex.ExecOptions{Args: args, ResultFunc: row})
	return s.failed
}

// Heads returns the heads of all the logs, by origin.
func (s *Signer) Heads() (map[string]tlog.Tree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heads()
}

func (s *Signer) heads() (map[string]tlog.Tree, error) {
	heads := make(map[string]tlog.Tree)
	if err := s.exec("SELECT origin, size, hash FROM heads", func(stmt *sqlite.Stmt) error {
		head := tlog.Tree{N: stmt.GetInt64("size")}
		if n := stmt.GetBytes("hash", head.Hash[:]); n != len(head.Hash) || stmt.GetLen("hash") != n {
			return errors.New("invalid hash in database")
		}
		heads[stmt.GetText("origin")] = head
		return nil
	}); err != nil {
		return nil, err
	}
	return heads, nil
}

// Tree is a [tlog.Tree] in the requests and responses of the API.
type Tree struct {
	N    int64     `json:"size"`
	Hash tlog.Hash `json:"hash"`
}

// A LogUpdate replaces the head of a log.
type LogUpdate struct {
	Origin string `json:"origin"`

	// OldSize is the size of the current head. If the log is not in the
	// database, OldSize must be zero, and the update adds the log.
	OldSize int64 `json:"old_size"`

	// Tree is the new head.
	Tree Tree `json:"tree"`

	// Proof is a consistency proof from the current head to Tree. If OldSize is
	// zero, Proof must be empty.
	Proof tlog.TreeProof `json:"proof"`
}

// Update applies all the updates, in order, or none of them.
//
// When Update returns nil, the new heads are durable. If the error is not
// [ErrConflict] or [ErrInconsistent], the updates might or might not have been
// applied.
func (s *Signer) Update(updates []LogUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.exec("BEGIN IMMEDIATE", nil); err != nil {
		return err
	}
	// This also runs if update panics, so that the other methods never see
	// heads that are not committed.
	defer func() {
		if !s.conn.AutocommitEnabled() {
			s.exec("ROLLBACK", nil)
		}
	}()
	for _, u := range updates {
		if err := s.update(u); err != nil {
			return fmt.Errorf("log %q: %w", u.Origin, err)
		}
	}
	return s.exec("COMMIT", nil)
}

func (s *Signer) update(u LogUpdate) error {
	heads, err := s.heads()
	if err != nil {
		return err
	}
	head, ok := heads[u.Origin]
	if !ok {
		head = emptyTree
	}
	if u.OldSize != head.N {
		return fmt.Errorf("%w: head has size %d, not %d", ErrConflict, head.N, u.OldSize)
	}
	tree := tlog.Tree(u.Tree)
	if err := checkTree(u.Proof, tree, head); err != nil {
		return fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	// An origin with a newline could make the checkpoint of one log look like
	// the checkpoint of another.
	c := torchwood.Checkpoint{Origin: u.Origin, Tree: tree}
	if parsed, err := torchwood.ParseCheckpoint(c.String()); err != nil || parsed != c {
		return fmt.Errorf("%w: origin or tree is not valid in a checkpoint", ErrInconsistent)
	}
	return s.exec(`INSERT INTO heads (origin, size, hash) VALUES (?, ?, ?)
		ON CONFLICT DO UPDATE SET size = excluded.size, hash = excluded.hash`, nil,
		u.Origin, tree.N, tree.Hash[:])
}

// maxSize is the largest tree size supported by [torchwood.CheckSubtree].
// [tlog.CheckTree] doesn't terminate with larger ones.
const maxSize = 1 << 62

// checkTree checks that p proves that tree extends head. Unlike
// [tlog.CheckTree], it accepts an empty head, which every tree extends.
func checkTree(p tlog.TreeProof, tree, head tlog.Tree) error {
	if tree.N > maxSize {
		return errors.New("tree is too large")
	}
	if head.N > 0 {
		return tlog.CheckTree(p, tree.N, tree.Hash, head.N, head.Hash)
	}
	if len(p) != 0 {
		return errors.New("proof from the empty tree is not empty")
	}
	if tree.N == 0 && tree.Hash != head.Hash {
		return errors.New("wrong hash for the empty tree")
	}
	return nil
}

// keyForHead returns the key with the given ID, if it can sign the log, and tree
// is the head of the log.
// s.mu must be held until the key has signed tree.
func (s *Signer) keyForHead(key, origin string, tree tlog.Tree) (*torchwood.CosignatureSigner, error) {
	heads, err := s.heads()
	if err != nil {
		return nil, err
	}
	k, ok := s.keys[key]
	if !ok {
		return nil, fmt.Errorf("key %q: %w", key, ErrNotFound)
	}
	if k.Origin != AnyOrigin && k.Origin != origin {
		return nil, fmt.Errorf("key %q, log %q: %w", key, origin, ErrForbidden)
	}
	head, ok := heads[origin]
	if !ok {
		return nil, fmt.Errorf("log %q: %w", origin, ErrNotFound)
	}
	if tree != head {
		return nil, fmt.Errorf("%w: tree of size %d is not the head, which has size %d", ErrConflict, tree.N, head.N)
	}
	return k.CosignatureSigner, nil
}

// SignCheckpoint returns a c2sp.org/tlog-cosignature signature of the checkpoint
// of tree, including the timestamp. The tree must be the head of the log, or
// SignCheckpoint returns [ErrConflict].
func (s *Signer) SignCheckpoint(key, origin string, tree tlog.Tree) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.keyForHead(key, origin, tree)
	if err != nil {
		return nil, err
	}
	sig, err := k.Sign([]byte(torchwood.Checkpoint{Origin: origin, Tree: tree}.String()))
	if err != nil {
		return nil, fmt.Errorf("couldn't sign checkpoint: %w", err)
	}
	return sig, nil
}

// SignSubtree returns a c2sp.org/tlog-cosignature signature of the subtree
// [start, end) of tree. The tree must be the head of the log, or SignSubtree
// returns [ErrConflict]. The proof must be a subtree consistency proof from the
// subtree to tree.
func (s *Signer) SignSubtree(key, origin string, tree tlog.Tree, start, end int64, hash tlog.Hash, proof torchwood.SubtreeProof) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.keyForHead(key, origin, tree)
	if err != nil {
		return nil, err
	}
	if err := torchwood.CheckSubtree(proof, tree.N, tree.Hash, start, end, hash); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	sig, err := k.SignSubtreeRaw(origin, start, end, hash)
	if err != nil {
		return nil, fmt.Errorf("couldn't sign subtree: %w", err)
	}
	return sig, nil
}

// SignCRL returns the signature of a CRL. tbs is the DER encoding of its
// TBSCertList. If the key can't sign CRLs, or if tbs is something else, SignCRL
// returns [ErrForbidden].
func (s *Signer) SignCRL(key string, tbs []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkFailed(); err != nil {
		return nil, err
	}
	k, ok := s.keys[key]
	if !ok {
		return nil, fmt.Errorf("key %q: %w", key, ErrNotFound)
	}
	if k.CRLSigner == nil {
		return nil, fmt.Errorf("key %q, CRL: %w", key, ErrForbidden)
	}
	if !isCRL(tbs) {
		return nil, fmt.Errorf("key %q, not a CRL: %w", key, ErrForbidden)
	}
	sig, err := k.CRLSigner.Sign(nil, tbs, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("couldn't sign CRL: %w", err)
	}
	return sig, nil
}

// isCRL returns whether tbs starts like the TBSCertList of a v2 CRL. No other
// message that the key could sign has the same start.
//
//   - A cosigned message starts with a text label, not with a SEQUENCE.
//   - In a v3 TBSCertificate, and in an OCSP ResponseData, the first field is not
//     an INTEGER.
//   - In a v1 TBSCertificate, the first field is the serial number, which could be
//     the same INTEGER as the version of a CRL. But the fourth field is the
//     validity, which is a SEQUENCE.
func isCRL(tbs []byte) bool {
	var crl, thisUpdate cryptobyte.String
	var version int64
	var tag asn1.Tag
	s := cryptobyte.String(tbs)
	return s.ReadASN1(&crl, asn1.SEQUENCE) && s.Empty() &&
		crl.ReadASN1Integer(&version) && version == 1 && // v2
		crl.SkipASN1(asn1.SEQUENCE) && // signature
		crl.SkipASN1(asn1.SEQUENCE) && // issuer
		crl.ReadAnyASN1(&thisUpdate, &tag) && (tag == asn1.UTCTime || tag == asn1.GeneralizedTime)
}
