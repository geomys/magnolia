package weakkeys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"sort"
	"sync/atomic"
	"time"

	"geomys.org/magnolia/internal/durable"
	"github.com/prometheus/client_golang/prometheus"
)

// ErrKnown is the reason a key in a [Table] is rejected.
var ErrKnown = errors.New("public key is in a table of weak or compromised keys")

// Hash returns the hash that identifies pk in tables of weak keys: the SHA-256
// of the modulus of an RSA key or of the x-coordinate of an ECDSA key, as
// big-endian integers without leading zeroes, or of the encoding of an ML-DSA
// key.
//
// This is the format used by badkeys and by
// https://github.com/CVE-2008-0166/dwk_blocklists.
func Hash(pk crypto.PublicKey) ([sha256.Size]byte, error) {
	switch pk := pk.(type) {
	case *rsa.PublicKey:
		if pk == nil || pk.N == nil || pk.N.Sign() <= 0 {
			return [sha256.Size]byte{}, errors.New("missing public key")
		}
		return sha256.Sum256(pk.N.Bytes()), nil
	case *ecdsa.PublicKey:
		if pk == nil || pk.X == nil {
			return [sha256.Size]byte{}, errors.New("missing public key")
		}
		return sha256.Sum256(pk.X.Bytes()), nil
	case *mldsa.PublicKey:
		if pk == nil {
			return [sha256.Size]byte{}, errors.New("missing public key")
		}
		return sha256.Sum256(pk.Bytes()), nil
	default:
		return [sha256.Size]byte{}, fmt.Errorf("unsupported public key type %T", pk)
	}
}

// A table file is a 32-byte header followed by the records, in increasing
// order with no duplicates.
//
// The header is
//
//	 8 bytes   "weakkey1"
//	16 bytes   cookie, random bytes that identify the contents
//	 8 bytes   number of records, big-endian
//
// and a record is
//
//	15 bytes   truncated Hash of a key
//	 1 byte    ignored
//
// The records are in the format of the blocklist.dat file of badkeys, where
// the last byte is the list a key is from.
const (
	magic      = "weakkey1"
	cookieSize = 16
	headerSize = len(magic) + cookieSize + 8
	recordSize = 16
	prefixSize = 15

	// maxRecords is the number of records of a table of 1 GiB.
	maxRecords = 1 << 26
)

// reloadInterval is how often [Table.Run] checks if the file was replaced.
const reloadInterval = time.Minute

// A Table is a set of known weak keys, such as the Debian weak keys that the
// Baseline Requirements, Section 6.1.1.3, require a CA to reject, or the keys
// that were reported as compromised. It is loaded in memory from one or more
// files made by [WriteFile], and [Table.Run] reloads each file when it is
// replaced.
//
// A Table must be made with [Open]. It is safe for concurrent use, except that
// only one call to [Table.Run] may be active at a time.
type Table struct {
	files  []*file
	logger *slog.Logger

	records      *prometheus.GaugeVec
	loadTime     *prometheus.GaugeVec
	reloadErrors *prometheus.CounterVec
}

// A file is one of the files of a [Table].
type file struct {
	path    string
	current atomic.Pointer[contents]
}

type contents struct {
	cookie  [cookieSize]byte
	records []byte
}

// Open loads the table files at paths, which can't be empty. If logger is nil,
// nothing is logged.
func Open(paths []string, logger *slog.Logger) (*Table, error) {
	if len(paths) == 0 {
		return nil, errors.New("no tables of known weak keys")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	t := &Table{
		logger: logger,
		records: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "weak_keys_table_records",
			Help: "Number of records in each table of known weak keys.",
		}, []string{"path"}),
		loadTime: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "weak_keys_table_load_timestamp_seconds",
			Help: "Unix time each table of known weak keys was last loaded.",
		}, []string{"path"}),
		reloadErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "weak_keys_table_reload_errors_total",
			Help: "Number of failed attempts to reload each table of known weak keys.",
		}, []string{"path"}),
	}
	for _, path := range paths {
		f := &file{path: path}
		if _, err := t.load(f); err != nil {
			return nil, fmt.Errorf("failed to load the table of known weak keys at %s: %w", path, err)
		}
		t.reloadErrors.WithLabelValues(path) // export the counter at zero
		t.files = append(t.files, f)
	}
	return t, nil
}

// Metrics returns the metrics to register for the table.
func (t *Table) Metrics() []prometheus.Collector {
	return []prometheus.Collector{t.records, t.loadTime, t.reloadErrors}
}

// Run loads each file of the table again when it is replaced, checking once a
// minute, until ctx is canceled. If a file can't be loaded, the error is
// logged, and the keys last loaded from its path stay in the table.
//
// A file must be replaced atomically, like [WriteFile] does, and with a
// different cookie.
func (t *Table) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(reloadInterval):
		}
		for _, f := range t.files {
			loaded, err := t.load(f)
			if err != nil {
				t.reloadErrors.WithLabelValues(f.path).Inc()
				t.logger.Error("failed to load the new table of known weak keys", "path", f.path, "err", err)
			} else if loaded {
				t.logger.Info("loaded a new table of known weak keys", "path", f.path,
					"records", len(f.current.Load().records)/recordSize)
			}
		}
	}
}

// load loads the file, unless its cookie matches the current contents.
func (t *Table) load(file *file) (loaded bool, err error) {
	f, err := os.Open(file.path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	header := make([]byte, headerSize)
	if _, err := io.ReadFull(f, header); err != nil {
		return false, fmt.Errorf("failed to read header: %w", err)
	}
	if string(header[:len(magic)]) != magic {
		return false, errors.New("not a table of weak keys")
	}
	c := &contents{cookie: [cookieSize]byte(header[len(magic):])}
	if current := file.current.Load(); current != nil && current.cookie == c.cookie {
		return false, nil
	}
	count := binary.BigEndian.Uint64(header[len(magic)+cookieSize:])
	if count > maxRecords {
		return false, fmt.Errorf("too many records: %d", count)
	}
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if size := int64(headerSize) + int64(count)*recordSize; info.Size() != size {
		return false, fmt.Errorf("file is %d bytes, expected %d for %d records", info.Size(), size, count)
	}
	// The records are read from the file handle the header was read from, even
	// if the file with that name is replaced in the meantime.
	c.records = make([]byte, count*recordSize)
	if _, err := io.ReadFull(f, c.records); err != nil {
		return false, fmt.Errorf("failed to read %d records: %w", count, err)
	}
	for i := recordSize; i < len(c.records); i += recordSize {
		if bytes.Compare(c.records[i-recordSize:i], c.records[i:i+recordSize]) >= 0 {
			return false, fmt.Errorf("record %d is out of order", i/recordSize)
		}
	}
	file.current.Store(c)
	t.records.WithLabelValues(file.path).Set(float64(count))
	t.loadTime.WithLabelValues(file.path).Set(float64(time.Now().Unix()))
	return true, nil
}

// Contains reports whether the key with the given [Hash] is in the table.
func (t *Table) Contains(hash [sha256.Size]byte) bool {
	for _, f := range t.files {
		records := f.current.Load().records
		record := func(i int) []byte { return records[i*recordSize:][:prefixSize] }
		n := len(records) / recordSize
		i := sort.Search(n, func(i int) bool {
			return bytes.Compare(record(i), hash[:prefixSize]) >= 0
		})
		if i < n && bytes.Equal(record(i), hash[:prefixSize]) {
			return true
		}
	}
	return false
}

// WriteFile makes a table file at path with the keys with the given hashes,
// replacing it atomically if it exists.
func WriteFile(path string, hashes [][sha256.Size]byte) error {
	prefixes := make([][prefixSize]byte, len(hashes))
	for i, h := range hashes {
		prefixes[i] = [prefixSize]byte(h[:])
	}
	slices.SortFunc(prefixes, func(a, b [prefixSize]byte) int { return bytes.Compare(a[:], b[:]) })
	prefixes = slices.Compact(prefixes)

	data := make([]byte, 0, headerSize+len(prefixes)*recordSize)
	data = append(data, magic...)
	data = data[:len(data)+cookieSize]
	rand.Read(data[len(magic):])
	data = binary.BigEndian.AppendUint64(data, uint64(len(prefixes)))
	for _, p := range prefixes {
		data = append(data, p[:]...)
		data = append(data, 0)
	}
	return durable.WriteFile(path, data, 0o644)
}
