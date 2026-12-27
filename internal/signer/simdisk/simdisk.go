// Package simdisk is a deterministic simulation of the storage stack below
// SQLite, for tests. It is a SQLite VFS that keeps files in memory, and tracks
// what is in the page cache separately from what is on the disk.
//
// The simulation is at least as hostile as Linux with a disk that honors
// flushes. In particular:
//
//   - Changes that were not synced survive a power cut or not independently of
//     each other, by 512-byte sector, in any version the sector went through.
//     The size of the file is independent of its contents.
//   - A created or deleted file that was not synced can disappear or come back.
//   - After a failed sync, the changes are only in the page cache, no future sync
//     writes them to disk, and reads return them until the next power cut. See
//     https://www.usenix.org/conference/atc20/presentation/rebello.
package simdisk

import (
	"bytes"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"modernc.org/libc"
	sqlite3 "modernc.org/sqlite/lib"
)

const sectorSize = 512

// A Disk is a simulated disk, along with the operating system's cache of it.
type Disk struct {
	id string

	// All fields are protected by the global mu, since the methods are called
	// both by the tests and by SQLite.
	rand  *rand.Rand
	epoch int  // incremented by Kill and PowerCut, to invalidate open files
	off   bool // the power is out

	cached map[string]*file // directory in the page cache
	stored map[string]*file // directory on disk

	hook func(Op) Fault
	ops  int

	changes int
}

type file struct {
	cached []byte
	stored []byte
	// dirty has all the contents the sectors went through since the last sync,
	// by sector index. sizes has all the sizes the file went through.
	dirty map[int][][]byte
	sizes []int

	locks map[uintptr]int32 // by handle
}

// An Op is an operation on a [Disk].
type Op struct {
	// N is the number of operations before this one, since the [Disk] was
	// created or since the last call to [Disk.SetHook].
	N int
	// Kind is one of "create", "read", "write", "truncate", "sync", "delete".
	Kind string
	// File is the name of the file, such as "signer.db" or "signer.db-journal".
	File string
}

func (op Op) String() string { return fmt.Sprintf("%d: %s %s", op.N, op.Kind, op.File) }

// A Fault is what happens to an [Op].
type Fault int

const (
	// None makes the operation succeed.
	None Fault = iota
	// Error makes the operation fail with an I/O error. A failed write can
	// change some of the sectors.
	Error
	// CutBefore cuts the power just before the operation.
	CutBefore
	// CutAfter cuts the power just after the operation succeeded.
	CutAfter
)

var (
	mu       sync.Mutex
	lastID   int
	disks    = make(map[string]*Disk)
	handles  = make(map[uintptr]*handle)
	register = sync.OnceFunc(registerVFS)
)

type handle struct {
	d     *Disk
	f     *file
	name  string
	epoch int
}

// New returns an empty Disk. The seed selects what happens to the changes that
// are not synced. The seeds 0 and 1 always lose or keep all of them.
func New(seed uint64) *Disk {
	register()
	mu.Lock()
	defer mu.Unlock()
	return newDisk(seed)
}

func newDisk(seed uint64) *Disk {
	lastID++
	d := &Disk{
		id:     fmt.Sprintf("disk%d", lastID),
		rand:   newRand(seed),
		cached: make(map[string]*file), stored: make(map[string]*file),
	}
	disks[d.id] = d
	return d
}

func newRand(seed uint64) *rand.Rand {
	switch seed {
	case 0:
		return rand.New(constant(0))
	case 1:
		return rand.New(constant(1<<64 - 1))
	default:
		return rand.New(rand.NewPCG(seed, 0))
	}
}

// constant is a source that makes pick always return the first or last element.
type constant uint64

func (c constant) Uint64() uint64 { return uint64(c) }

// pick returns one of n choices, from the oldest to the newest.
func (d *Disk) pick(n int) int { return int(d.rand.Float64() * float64(n)) }

// Remove releases the resources of the Disk.
func (d *Disk) Remove() {
	mu.Lock()
	defer mu.Unlock()
	delete(disks, d.id)
	maps.DeleteFunc(handles, func(_ uintptr, h *handle) bool { return h.d == d })
}

// Path returns the SQLite URI of a file.
func (d *Disk) Path(name string) string {
	return fmt.Sprintf("file:/%s/%s?vfs=simdisk", d.id, name)
}

// SetHook sets the function that selects the fault for each operation, or
// removes it if hook is nil. The hook can't call methods of the Disk.
func (d *Disk) SetHook(hook func(Op) Fault) {
	mu.Lock()
	defer mu.Unlock()
	d.hook, d.ops = hook, 0
}

// Reseed replaces the seed passed to [New].
func (d *Disk) Reseed(seed uint64) {
	mu.Lock()
	defer mu.Unlock()
	d.rand = newRand(seed)
}

// Changes returns a number that is different after every operation that isn't a
// read. If synced is true, a power cut would not change anything.
func (d *Disk) Changes() (n int, synced bool) {
	mu.Lock()
	defer mu.Unlock()
	synced = maps.Equal(d.cached, d.stored)
	for _, f := range d.cached {
		if !bytes.Equal(f.cached, f.stored) || len(f.dirty) > 0 || len(f.sizes) > 0 {
			synced = false
		}
	}
	return d.changes, synced
}

// Off returns whether a [CutBefore] or [CutAfter] fault cut the power. All
// operations fail until [Disk.PowerCut] is called.
func (d *Disk) Off() bool {
	mu.Lock()
	defer mu.Unlock()
	return d.off
}

// Kill simulates the process dying without the power being cut. All open files
// become invalid, but the changes to them stay in the page cache.
func (d *Disk) Kill() {
	mu.Lock()
	defer mu.Unlock()
	d.kill()
}

func (d *Disk) kill() {
	d.epoch++
	for _, f := range d.cached {
		clear(f.locks)
	}
}

// PowerCut simulates a power cut, and then turns the power back on.
func (d *Disk) PowerCut() {
	mu.Lock()
	defer mu.Unlock()
	d.kill()
	d.off = false
	d.changes++
	names := make(map[string]*file)
	for _, name := range slices.Sorted(maps.Keys(d.stored)) {
		// If the names differ, the file was deleted or replaced.
		if d.cached[name] == d.stored[name] || d.pick(2) == 0 {
			names[name] = d.stored[name]
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.cached)) {
		if names[name] == nil && d.pick(2) == 1 {
			names[name] = d.cached[name]
		}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		f := names[name]
		d.writeBack(f)
		f.cached = slices.Clone(f.stored)
	}
	d.cached, d.stored = names, maps.Clone(names)
}

// writeBack writes some of the changes to f to disk, and forgets the others.
func (d *Disk) writeBack(f *file) {
	size := append([]int{len(f.stored)}, f.sizes...)[d.pick(1+len(f.sizes))]
	for _, i := range slices.Sorted(maps.Keys(f.dirty)) {
		if n := d.pick(1 + len(f.dirty[i])); n > 0 {
			f.stored = grow(f.stored, (i+1)*sectorSize)
			copy(f.stored[i*sectorSize:], f.dirty[i][n-1])
		}
	}
	f.stored = grow(f.stored, size)[:size]
	f.dirty, f.sizes = nil, nil
}

// sync writes the changes since the last sync to disk. The page cache might also
// have older changes, from before a failed sync, which are not written.
func (f *file) sync() {
	size := len(f.stored)
	for i, versions := range f.dirty {
		size = max(size, min((i+1)*sectorSize, len(f.cached)))
		f.stored = grow(f.stored, (i+1)*sectorSize)
		copy(f.stored[i*sectorSize:], versions[len(versions)-1])
	}
	if len(f.sizes) > 0 {
		size = len(f.cached)
	}
	f.stored = grow(f.stored, size)[:size]
	f.dirty, f.sizes = nil, nil
}

// Clone returns a copy of the disk and of the page cache, with a new seed.
func (d *Disk) Clone(seed uint64) *Disk {
	mu.Lock()
	defer mu.Unlock()
	c := newDisk(seed)
	files := make(map[*file]*file)
	clone := func(names map[string]*file) map[string]*file {
		out := make(map[string]*file)
		for name, f := range names {
			if files[f] == nil {
				files[f] = &file{
					cached: slices.Clone(f.cached), stored: slices.Clone(f.stored),
					// The versions of the sectors are never modified.
					dirty: make(map[int][][]byte), sizes: slices.Clone(f.sizes),
					locks: make(map[uintptr]int32),
				}
				for i, v := range f.dirty {
					files[f].dirty[i] = slices.Clone(v)
				}
			}
			out[name] = files[f]
		}
		return out
	}
	c.cached, c.stored = clone(d.cached), clone(d.stored)
	return c
}

func grow(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	return append(b, make([]byte, size-len(b))...)
}

// change records that the bytes [start, end) of the page cache changed.
func (f *file) change(start, end int) {
	if f.dirty == nil {
		f.dirty = make(map[int][][]byte)
	}
	for i := start / sectorSize; i*sectorSize < end; i++ {
		sector := make([]byte, sectorSize)
		if i*sectorSize < len(f.cached) {
			copy(sector, f.cached[i*sectorSize:])
		}
		f.dirty[i] = append(f.dirty[i], sector)
	}
}

func (f *file) resize(size int) {
	old := len(f.cached)
	if size == old {
		return
	}
	f.cached = grow(f.cached, size)[:size:size]
	f.sizes = append(f.sizes, size)
	if size < old {
		// If the file grows again, it must not have the old contents.
		f.change(size, old)
	}
}

func (f *file) write(b []byte, off int) {
	if len(b) == 0 {
		return
	}
	if off+len(b) > len(f.cached) {
		f.resize(off + len(b))
	}
	copy(f.cached[off:], b)
	f.change(off, off+len(b))
}

// do runs an operation, and returns whether it succeeded.
func (d *Disk) do(kind, name string, op func(), fail func()) bool {
	if d.off {
		return false
	}
	fault := None
	if d.hook != nil {
		fault = d.hook(Op{N: d.ops, Kind: kind, File: name})
	}
	d.ops++
	if kind != "read" {
		d.changes++
	}
	switch fault {
	case Error:
		if fail != nil {
			fail()
		}
		return false
	case CutBefore:
		d.off = true
		return false
	case CutAfter:
		op()
		d.off = true
		return true
	default:
		op()
		return true
	}
}

// The functions below are the methods of sqlite3_vfs and sqlite3_io_methods.
// See https://www.sqlite.org/c3ref/vfs.html and
// https://www.sqlite.org/c3ref/io_methods.html.

// at converts a C pointer to a Go one.
func at[T any](p uintptr) *T { return *(**T)(unsafe.Pointer(&p)) }

// funcPointer returns the C representation of a top-level function.
func funcPointer[F any](f F) uintptr { return *(*uintptr)(unsafe.Pointer(&f)) }

var ioMethods uintptr

func registerVFS() {
	tls := libc.NewTLS()
	ioMethods = libc.Xcalloc(tls, 1, libc.Tsize_t(unsafe.Sizeof(sqlite3.Tsqlite3_io_methods{})))
	*at[sqlite3.Tsqlite3_io_methods](ioMethods) = sqlite3.Tsqlite3_io_methods{
		FiVersion:               1,
		FxClose:                 funcPointer(xClose),
		FxRead:                  funcPointer(xRead),
		FxWrite:                 funcPointer(xWrite),
		FxTruncate:              funcPointer(xTruncate),
		FxSync:                  funcPointer(xSync),
		FxFileSize:              funcPointer(xFileSize),
		FxLock:                  funcPointer(xLock),
		FxUnlock:                funcPointer(xUnlock),
		FxCheckReservedLock:     funcPointer(xCheckReservedLock),
		FxFileControl:           funcPointer(xFileControl),
		FxSectorSize:            funcPointer(xSectorSize),
		FxDeviceCharacteristics: funcPointer(xDeviceCharacteristics),
	}
	name, err := libc.CString("simdisk")
	if err != nil {
		panic(err)
	}
	vfs := libc.Xcalloc(tls, 1, libc.Tsize_t(unsafe.Sizeof(sqlite3.Tsqlite3_vfs{})))
	*at[sqlite3.Tsqlite3_vfs](vfs) = sqlite3.Tsqlite3_vfs{
		FiVersion:          2,
		FszOsFile:          int32(unsafe.Sizeof(uintptr(0))),
		FmxPathname:        512,
		FzName:             name,
		FxOpen:             funcPointer(xOpen),
		FxDelete:           funcPointer(xDelete),
		FxAccess:           funcPointer(xAccess),
		FxFullPathname:     funcPointer(xFullPathname),
		FxRandomness:       funcPointer(xRandomness),
		FxSleep:            funcPointer(xSleep),
		FxCurrentTime:      funcPointer(xCurrentTime),
		FxGetLastError:     funcPointer(xGetLastError),
		FxCurrentTimeInt64: funcPointer(xCurrentTimeInt64),
	}
	if rc := sqlite3.Xsqlite3_vfs_register(tls, vfs, 0); rc != sqlite3.SQLITE_OK {
		panic(fmt.Sprintf("simdisk: sqlite3_vfs_register returned %d", rc))
	}
}

// lookup returns the disk and file name of a path returned by [Disk.Path].
func lookup(zName uintptr) (*Disk, string) {
	id, name, ok := strings.Cut(strings.TrimPrefix(libc.GoString(zName), "/"), "/")
	if !ok || disks[id] == nil {
		return nil, ""
	}
	return disks[id], name
}

// open returns the handle for an open file, or nil if it's not valid anymore.
func open(pFile uintptr) *handle {
	h := handles[pFile]
	if h == nil || h.epoch != h.d.epoch {
		return nil
	}
	return h
}

func xOpen(tls *libc.TLS, pVfs, zName, pFile uintptr, flags int32, pOutFlags uintptr) int32 {
	mu.Lock()
	defer mu.Unlock()
	*at[uintptr](pFile) = 0
	if zName == 0 {
		return sqlite3.SQLITE_CANTOPEN // temporary files are not supported
	}
	d, name := lookup(zName)
	if d == nil || d.off {
		return sqlite3.SQLITE_CANTOPEN
	}
	if d.cached[name] == nil {
		if flags&sqlite3.SQLITE_OPEN_CREATE == 0 || !d.do("create", name, func() {
			d.cached[name] = &file{locks: make(map[uintptr]int32)}
		}, nil) {
			return sqlite3.SQLITE_CANTOPEN
		}
	}
	if pOutFlags != 0 {
		*at[int32](pOutFlags) = flags
	}
	handles[pFile] = &handle{d, d.cached[name], name, d.epoch}
	*at[uintptr](pFile) = ioMethods
	return sqlite3.SQLITE_OK
}

func xDelete(tls *libc.TLS, pVfs, zName uintptr, syncDir int32) int32 {
	mu.Lock()
	defer mu.Unlock()
	d, name := lookup(zName)
	if d == nil || d.off {
		return sqlite3.SQLITE_IOERR_DELETE
	}
	if d.cached[name] == nil {
		return sqlite3.SQLITE_IOERR_DELETE_NOENT
	}
	if !d.do("delete", name, func() {
		delete(d.cached, name)
		if syncDir != 0 {
			delete(d.stored, name)
		}
	}, nil) {
		return sqlite3.SQLITE_IOERR_DELETE
	}
	return sqlite3.SQLITE_OK
}

func xAccess(tls *libc.TLS, pVfs, zName uintptr, flags int32, pResOut uintptr) int32 {
	mu.Lock()
	defer mu.Unlock()
	d, name := lookup(zName)
	if d == nil || d.off {
		return sqlite3.SQLITE_IOERR_ACCESS
	}
	*at[int32](pResOut) = 0
	// Like the unix VFS, report that empty files don't exist.
	if f := d.cached[name]; f != nil && len(f.cached) > 0 {
		*at[int32](pResOut) = 1
	}
	return sqlite3.SQLITE_OK
}

func xFullPathname(tls *libc.TLS, pVfs, zName uintptr, nOut int32, zOut uintptr) int32 {
	name := libc.GoString(zName)
	if len(name)+1 > int(nOut) {
		return sqlite3.SQLITE_CANTOPEN
	}
	copy(unsafe.Slice(at[byte](zOut), nOut), name+"\x00")
	return sqlite3.SQLITE_OK
}

// xRandomness is deterministic. SQLite only uses it for the nonce of the
// journal, and for the names of temporary files.
func xRandomness(tls *libc.TLS, pVfs uintptr, nByte int32, zOut uintptr) int32 {
	for i := range unsafe.Slice(at[byte](zOut), nByte) {
		unsafe.Slice(at[byte](zOut), nByte)[i] = byte(i*7 + 1)
	}
	return nByte
}

func xSleep(tls *libc.TLS, pVfs uintptr, microseconds int32) int32 { return microseconds }

func xCurrentTime(tls *libc.TLS, pVfs, pTime uintptr) int32 {
	*at[float64](pTime) = 2461000.5
	return sqlite3.SQLITE_OK
}

func xCurrentTimeInt64(tls *libc.TLS, pVfs, pTime uintptr) int32 {
	*at[int64](pTime) = 2461000.5 * 86400000
	return sqlite3.SQLITE_OK
}

func xGetLastError(tls *libc.TLS, pVfs uintptr, nBuf int32, zBuf uintptr) int32 { return 0 }

func xClose(tls *libc.TLS, pFile uintptr) int32 {
	mu.Lock()
	defer mu.Unlock()
	if h := handles[pFile]; h != nil {
		delete(h.f.locks, pFile)
		delete(handles, pFile)
	}
	return sqlite3.SQLITE_OK
}

func xRead(tls *libc.TLS, pFile, zBuf uintptr, iAmt int32, iOfst int64) int32 {
	mu.Lock()
	defer mu.Unlock()
	h := open(pFile)
	b := unsafe.Slice(at[byte](zBuf), iAmt)
	var n int
	if h == nil || !h.d.do("read", h.name, func() {
		if iOfst < int64(len(h.f.cached)) {
			n = copy(b, h.f.cached[iOfst:])
		}
	}, nil) {
		return sqlite3.SQLITE_IOERR_READ
	}
	if n < len(b) {
		clear(b[n:])
		return sqlite3.SQLITE_IOERR_SHORT_READ
	}
	return sqlite3.SQLITE_OK
}

func xWrite(tls *libc.TLS, pFile, zBuf uintptr, iAmt int32, iOfst int64) int32 {
	mu.Lock()
	defer mu.Unlock()
	h := open(pFile)
	b := unsafe.Slice(at[byte](zBuf), iAmt)
	if h == nil || !h.d.do("write", h.name, func() {
		h.f.write(b, int(iOfst))
	}, func() {
		h.f.write(b[:h.d.pick(1+len(b)/sectorSize)*sectorSize], int(iOfst))
	}) {
		return sqlite3.SQLITE_IOERR_WRITE
	}
	return sqlite3.SQLITE_OK
}

func xTruncate(tls *libc.TLS, pFile uintptr, size int64) int32 {
	mu.Lock()
	defer mu.Unlock()
	h := open(pFile)
	if h == nil || !h.d.do("truncate", h.name, func() { h.f.resize(int(size)) }, nil) {
		return sqlite3.SQLITE_IOERR_TRUNCATE
	}
	return sqlite3.SQLITE_OK
}

func xSync(tls *libc.TLS, pFile uintptr, flags int32) int32 {
	mu.Lock()
	defer mu.Unlock()
	h := open(pFile)
	if h == nil || !h.d.do("sync", h.name, func() {
		h.f.sync()
		if h.d.cached[h.name] == h.f {
			h.d.stored[h.name] = h.f
		}
	}, func() {
		h.d.writeBack(h.f)
	}) {
		return sqlite3.SQLITE_IOERR_FSYNC
	}
	return sqlite3.SQLITE_OK
}

func xFileSize(tls *libc.TLS, pFile, pSize uintptr) int32 {
	mu.Lock()
	defer mu.Unlock()
	h := open(pFile)
	if h == nil || h.d.off {
		return sqlite3.SQLITE_IOERR_FSTAT
	}
	*at[int64](pSize) = int64(len(h.f.cached))
	return sqlite3.SQLITE_OK
}

func xLock(tls *libc.TLS, pFile uintptr, level int32) int32 {
	mu.Lock()
	defer mu.Unlock()
	h := open(pFile)
	if h == nil {
		return sqlite3.SQLITE_IOERR_LOCK
	}
	for other, l := range h.f.locks {
		if other == pFile {
			continue
		}
		if level == sqlite3.SQLITE_LOCK_EXCLUSIVE && l >= sqlite3.SQLITE_LOCK_SHARED ||
			level == sqlite3.SQLITE_LOCK_RESERVED && l >= sqlite3.SQLITE_LOCK_RESERVED ||
			l >= sqlite3.SQLITE_LOCK_PENDING {
			return sqlite3.SQLITE_BUSY
		}
	}
	h.f.locks[pFile] = max(level, h.f.locks[pFile])
	return sqlite3.SQLITE_OK
}

func xUnlock(tls *libc.TLS, pFile uintptr, level int32) int32 {
	mu.Lock()
	defer mu.Unlock()
	if h := open(pFile); h != nil {
		h.f.locks[pFile] = level
	}
	return sqlite3.SQLITE_OK
}

func xCheckReservedLock(tls *libc.TLS, pFile, pResOut uintptr) int32 {
	mu.Lock()
	defer mu.Unlock()
	h := open(pFile)
	if h == nil {
		return sqlite3.SQLITE_IOERR_CHECKRESERVEDLOCK
	}
	*at[int32](pResOut) = 0
	for _, l := range h.f.locks {
		if l >= sqlite3.SQLITE_LOCK_RESERVED {
			*at[int32](pResOut) = 1
		}
	}
	return sqlite3.SQLITE_OK
}

func xFileControl(tls *libc.TLS, pFile uintptr, op int32, pArg uintptr) int32 {
	return sqlite3.SQLITE_NOTFOUND
}

func xSectorSize(tls *libc.TLS, pFile uintptr) int32 { return 4096 }

// xDeviceCharacteristics returns the same value as the unix VFS.
func xDeviceCharacteristics(tls *libc.TLS, pFile uintptr) int32 {
	return sqlite3.SQLITE_IOCAP_POWERSAFE_OVERWRITE
}
