package ca

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"geomys.org/magnolia/internal/acmeerrors"
	"geomys.org/magnolia/internal/durable"
	"geomys.org/magnolia/internal/jws"
	"geomys.org/magnolia/internal/weakkeys"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

// accountStore keeps ACME accounts in a SQLite database.
type accountStore struct {
	pool *sqlitex.Pool
}

type account struct {
	kid         string
	key         *mldsa.PublicKey
	deactivated bool
}

// createCompromisedKeys creates the table of the keys that were reported as
// compromised, by the [weakkeys.Hash] of the key.
const createCompromisedKeys = `
	CREATE TABLE IF NOT EXISTS compromised_keys (
		hash BLOB PRIMARY KEY,
		added INTEGER NOT NULL, -- Unix time
		comment TEXT NOT NULL
	) STRICT, WITHOUT ROWID;`

// CreateAccounts creates the accounts database at path.
// It fails if the file already exists.
func CreateAccounts(path string) error {
	if err := durable.CreateFile(path, nil, 0o600); err != nil {
		return err
	}
	conn, err := sqlite.OpenConn(path, sqlite.OpenReadWrite)
	if err != nil {
		return err
	}
	// TODO: set PRAGMA user_version and check it in openAccountStore, so the
	// schema can be migrated. For doc/sqlite-replication.md, make the table
	// WITHOUT ROWID, and send schema changes as ddl records.
	if err := sqlitex.ExecuteTransient(conn, `
		CREATE TABLE accounts (
			kid TEXT PRIMARY KEY,
			thumbprint TEXT NOT NULL UNIQUE,
			alg TEXT NOT NULL,
			key BLOB NOT NULL,
			deactivated INTEGER NOT NULL DEFAULT 0
		) STRICT;`, nil); err != nil {
		conn.Close()
		return err
	}
	if err := sqlitex.ExecuteTransient(conn, createCompromisedKeys, nil); err != nil {
		conn.Close()
		return err
	}
	return conn.Close()
}

// openAccountStore opens a database created with [CreateAccounts].
func openAccountStore(path string) (*accountStore, error) {
	if path == "" {
		// SQLite would open a separate temporary database per connection.
		return nil, errors.New("accounts database path must be set")
	}
	pool, err := sqlitex.NewPool(path, sqlitex.PoolOptions{
		Flags: sqlite.OpenReadWrite | sqlite.OpenWAL | sqlite.OpenURI,
		PrepareConn: func(conn *sqlite.Conn) error {
			// Accounts are authoritative, so make every commit durable.
			return sqlitex.ExecuteTransient(conn, `PRAGMA synchronous = FULL;`, nil)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open accounts database: %w", err)
	}
	conn, err := pool.Take(context.Background())
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("failed to open accounts database: %w", err)
	}
	err = sqlitex.ExecuteTransient(conn, `SELECT kid, thumbprint, alg, key, deactivated FROM accounts LIMIT 0;`, nil)
	if err == nil {
		// Databases made before the table of compromised keys don't have it.
		err = sqlitex.ExecuteTransient(conn, createCompromisedKeys, nil)
	}
	if err == nil {
		err = sqlitex.ExecuteTransient(conn, `SELECT hash, added, comment FROM compromised_keys LIMIT 0;`, nil)
	}
	pool.Put(conn)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("invalid accounts database: %w", err)
	}
	return &accountStore{pool: pool}, nil
}

// AddCompromisedKey records in the accounts database at path that the private
// key of pk was reported as compromised, so that the CA doesn't accept pk in
// CSRs or as an account key. comment says who reported it and how. It reports
// whether the key was added, rather than already there.
//
// A CA that has the database open applies it to the following requests.
func AddCompromisedKey(path string, pk crypto.PublicKey, comment string) (added bool, err error) {
	hash, err := weakkeys.Hash(pk)
	if err != nil {
		return false, err
	}
	s, err := openAccountStore(path)
	if err != nil {
		return false, err
	}
	defer s.Close()
	conn, err := s.pool.Take(context.Background())
	if err != nil {
		return false, err
	}
	defer s.pool.Put(conn)
	if err := sqlitex.Execute(conn, `INSERT INTO compromised_keys (hash, added, comment) VALUES (?, ?, ?)
		ON CONFLICT DO NOTHING`, &sqlitex.ExecOptions{Args: []any{hash[:], time.Now().Unix(), comment}}); err != nil {
		return false, err
	}
	return conn.Changes() == 1, nil
}

// compromised reports whether the key with the given [weakkeys.Hash] was
// reported as compromised.
func (s *accountStore) compromised(ctx context.Context, hash [sha256.Size]byte) (bool, acmeerrors.Error) {
	conn, err := take(ctx, s.pool)
	if err != nil {
		return false, err
	}
	defer s.pool.Put(conn)
	var found bool
	if err := sqlitex.Execute(conn, `SELECT 1 FROM compromised_keys WHERE hash = ?`, &sqlitex.ExecOptions{
		Args: []any{hash[:]},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			found = true
			return nil
		},
	}); err != nil {
		return false, acmeerrors.Internal("failed to look up compromised key: %w", err)
	}
	return found, nil
}

func (s *accountStore) Close() error {
	return s.pool.Close()
}

// scanAccount decodes an account row selected with kid, alg, key, and
// deactivated columns.
func scanAccount(stmt *sqlite.Stmt) (*account, error) {
	params, err := parametersByName(stmt.GetText("alg"))
	if err != nil {
		return nil, err
	}
	encoding := make([]byte, stmt.GetLen("key"))
	stmt.GetBytes("key", encoding)
	key, err := mldsa.NewPublicKey(params, encoding)
	if err != nil {
		return nil, fmt.Errorf("invalid stored key for account %q: %w", stmt.GetText("kid"), err)
	}
	return &account{
		kid:         stmt.GetText("kid"),
		key:         key,
		deactivated: stmt.GetBool("deactivated"),
	}, nil
}

func parametersByName(alg string) (mldsa.Parameters, error) {
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), nil
	case "ML-DSA-65":
		return mldsa.MLDSA65(), nil
	case "ML-DSA-87":
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("unknown stored algorithm %q", alg)
	}
}

const selectAccount = `SELECT kid, alg, key, deactivated FROM accounts WHERE `

const accountDoesNotExist = "urn:ietf:params:acme:error:accountDoesNotExist"

// take returns a connection from pool, which the caller must return with Put.
func take(ctx context.Context, pool *sqlitex.Pool) (*sqlite.Conn, acmeerrors.Error) {
	conn, err := pool.Take(ctx)
	if err != nil {
		return nil, acmeerrors.Internal("failed to get a database connection: %w", err)
	}
	return conn, nil
}

// transact runs fn in an IMMEDIATE transaction, which serializes writers
// and sees the latest committed state. The transaction is committed if fn
// returns nil, and rolled back otherwise.
func transact(conn *sqlite.Conn, fn func() acmeerrors.Error) acmeerrors.Error {
	err := func() (err error) {
		endFn, err := sqlitex.ImmediateTransaction(conn)
		if err != nil {
			return err
		}
		// endFn recovers panics and reports COMMIT failures through err.
		defer endFn(&err)
		return fn()
	}()
	if err == nil {
		return nil
	}
	if err, ok := err.(acmeerrors.Error); ok {
		return err
	}
	return acmeerrors.Internal("transaction failed: %w", err)
}

// get returns the account at kid, or an accountDoesNotExist or unauthorized
// error if it doesn't exist or is deactivated.
func (s *accountStore) get(ctx context.Context, kid string) (*account, acmeerrors.Error) {
	conn, err := take(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	defer s.pool.Put(conn)
	acct, err := getAccount(conn, kid)
	if err != nil {
		return nil, err
	}
	if acct.deactivated {
		return nil, acmeerrors.New("unauthorized", 401, "account is deactivated")
	}
	return acct, nil
}

// getAccount returns the account at kid, even if deactivated, or an
// accountDoesNotExist error.
func getAccount(conn *sqlite.Conn, kid string) (*account, acmeerrors.Error) {
	return selectOne(conn, selectAccount+`kid = ?`, kid)
}

// lookup returns the account whose key is pub, even if deactivated, or an
// accountDoesNotExist error.
func (s *accountStore) lookup(ctx context.Context, pub *mldsa.PublicKey) (*account, acmeerrors.Error) {
	conn, err := take(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	defer s.pool.Put(conn)
	return lookupAccount(conn, pub)
}

func lookupAccount(conn *sqlite.Conn, pub *mldsa.PublicKey) (*account, acmeerrors.Error) {
	return selectOne(conn, selectAccount+`thumbprint = ?`, jws.JWKThumbprint(pub))
}

func selectOne(conn *sqlite.Conn, query string, arg any) (*account, acmeerrors.Error) {
	var acct *account
	err := sqlitex.Execute(conn, query, &sqlitex.ExecOptions{
		Args: []any{arg},
		ResultFunc: func(stmt *sqlite.Stmt) (err error) {
			acct, err = scanAccount(stmt)
			return err
		},
	})
	if err != nil {
		return nil, acmeerrors.Internal("failed to look up account: %w", err)
	}
	if acct == nil {
		return nil, acmeerrors.New("accountDoesNotExist", 400, "unknown account")
	}
	return acct, nil
}

// create returns the account for pub, creating it at kid if none exists.
// created reports whether the account was created by this call.
func (s *accountStore) create(ctx context.Context, pub *mldsa.PublicKey, kid string) (acct *account, created bool, err acmeerrors.Error) {
	conn, err := take(ctx, s.pool)
	if err != nil {
		return nil, false, err
	}
	defer s.pool.Put(conn)
	err = transact(conn, func() acmeerrors.Error {
		var err acmeerrors.Error
		acct, err = lookupAccount(conn, pub)
		if err == nil {
			return nil
		} else if err.Type() != accountDoesNotExist {
			return err
		}
		if err := sqlitex.Execute(conn, `INSERT INTO accounts (kid, thumbprint, alg, key) VALUES (?, ?, ?, ?)`,
			&sqlitex.ExecOptions{Args: []any{kid, jws.JWKThumbprint(pub), pub.Parameters().String(), pub.Bytes()}}); err != nil {
			return acmeerrors.Internal("failed to create account: %w", err)
		}
		acct, created = &account{kid: kid, key: pub}, true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return acct, created, nil
}

// deactivate marks the account at kid as deactivated.
func (s *accountStore) deactivate(ctx context.Context, kid string) acmeerrors.Error {
	conn, err := take(ctx, s.pool)
	if err != nil {
		return err
	}
	defer s.pool.Put(conn)
	if err := sqlitex.Execute(conn, `UPDATE accounts SET deactivated = 1 WHERE kid = ?`,
		&sqlitex.ExecOptions{Args: []any{kid}}); err != nil {
		return acmeerrors.Internal("failed to deactivate account: %w", err)
	}
	if conn.Changes() == 0 {
		return acmeerrors.New("accountDoesNotExist", 400, "unknown account")
	}
	return nil
}

// rekey replaces the key of the account at kid with newKey. The key being
// replaced must be oldKey. If newKey already belongs to an account, the
// badPublicKey error carries that account's URL in a Location header.
func (s *accountStore) rekey(ctx context.Context, kid string, oldKey, newKey *mldsa.PublicKey) acmeerrors.Error {
	conn, err := take(ctx, s.pool)
	if err != nil {
		return err
	}
	defer s.pool.Put(conn)
	return transact(conn, func() acmeerrors.Error {
		acct, err := getAccount(conn, kid)
		if err != nil {
			return err
		}
		if !oldKey.Equal(acct.key) {
			return acmeerrors.New("unauthorized", 403, "old key does not match current key")
		}
		if newKey.Equal(oldKey) {
			return acmeerrors.New("malformed", 400, "new key is the same as the current key")
		}
		existing, err := lookupAccount(conn, newKey)
		if err == nil {
			return acmeerrors.New("badPublicKey", 409, "key is already in use by another account").
				WithHeader("Location", existing.kid)
		} else if err.Type() != accountDoesNotExist {
			return err
		}
		if err := sqlitex.Execute(conn, `UPDATE accounts SET thumbprint = ?, alg = ?, key = ? WHERE kid = ?`,
			&sqlitex.ExecOptions{Args: []any{jws.JWKThumbprint(newKey), newKey.Parameters().String(), newKey.Bytes(), kid}}); err != nil {
			return acmeerrors.Internal("failed to change account key: %w", err)
		}
		return nil
	})
}
