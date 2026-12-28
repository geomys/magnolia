// Package vmtest cuts the power of a virtual machine that runs the signer, with
// a real Linux kernel, ZFS, SQLite VFS, and network stack. It also tests that the
// signer only runs while its network card is locked down, and its ZFS pool is not
// degraded.
//
// Build the image with image/build.sh, then run
//
//	go test ./internal/signer/vmtest -v -timeout 0 -image DIR -cuts 1000
//
// The image is not modified. Each cut takes the time of a boot.
package vmtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/signer"
	"golang.org/x/mod/sumdb/tlog"
)

var (
	image = flag.String("image", "", "directory of the image built by image/build.sh")
	cuts  = flag.Int("cuts", 6, "number of power cuts")
	load  = flag.Duration("load", 5*time.Second, "how long to update the logs for before each batch of power cuts")
	batch = flag.Int("batch", 3, "number of power cuts to simulate from each recording of the state disk")
	seed  = flag.Uint64("seed", rand.Uint64(), "seed of the random choices")
)

var logs = []string{"example.com/issuance", "example.com/evidence"}

// A machine is a running virtual machine.
type machine struct {
	cmd    *exec.Cmd
	stdin  io.Writer // of the console
	runs   int       // number of calls to run
	url    string
	client *signer.Client // set by wait

	mu     sync.Mutex
	output bytes.Buffer
}

// boot starts the image with the given disks.
func boot(t *testing.T, dir, root, state string) *machine {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	m := &machine{cmd: exec.Command(filepath.Join(dir, "run.sh")), url: fmt.Sprintf("https://127.0.0.1:%d", port)}
	m.cmd.Env = append(os.Environ(), "ROOT="+root, "STATE="+state, fmt.Sprintf("PORT=%d", port))
	out, err := m.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	m.cmd.Stderr = m.cmd.Stdout
	if m.stdin, err = m.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := m.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.cut)
	go func() {
		for s := bufio.NewScanner(out); s.Scan(); {
			m.mu.Lock()
			fmt.Fprintln(&m.output, s.Text())
			m.mu.Unlock()
		}
	}()
	return m
}

// bootTimeout is much longer than a boot without hardware virtualization.
const bootTimeout = 10 * time.Minute

// wait waits for the signer to respond.
func (m *machine) wait(t *testing.T, tlsConfig *tls.Config) {
	t.Helper()
	m.client = signer.NewClient(m.url, tlsConfig)
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_, err := m.client.Heads(ctx)
		cancel()
		if err == nil {
			return
		}
		if time.Since(start) > bootTimeout {
			t.Fatalf("the signer didn't start: %v\n%s", err, m.log())
		}
	}
}

// waitFirst waits for the signer to respond at the first boot, and returns the TLS
// configuration of its client, and the public keys of the signer.
func (m *machine) waitFirst(t *testing.T, client tls.Certificate) (*tls.Config, []*torchwood.CosignatureVerifier) {
	t.Helper()
	for start := time.Now(); m.field("cert") == nil && time.Since(start) < bootTimeout; {
		time.Sleep(100 * time.Millisecond)
	}
	vkeys, certs := m.field("vkey"), m.field("cert")
	if len(vkeys) != 3 || len(certs) != 1 {
		t.Fatalf("unexpected first boot:\n%s", m.log())
	}
	der, err := base64.StdEncoding.DecodeString(certs[0])
	if err != nil {
		t.Fatal(err)
	}
	server, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var keys []*torchwood.CosignatureVerifier
	for _, s := range vkeys {
		v, err := torchwood.NewCosignatureVerifier(s)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, v)
	}
	tlsConfig := signer.TLSConfig(client, server)
	m.wait(t, tlsConfig)
	return tlsConfig, keys
}

func (m *machine) log() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.output.String()
}

// cut kills the virtual machine.
func (m *machine) cut() {
	m.cmd.Process.Kill()
	m.cmd.Wait()
}

// controls are the escape sequences and carriage returns of the console.
var controls = regexp.MustCompile("\x1b\\[[?0-9;]*[a-zA-Z]|[\r\x00]")

// run runs a shell command on the console, and returns whether it succeeded,
// along with its output.
func (m *machine) run(t *testing.T, command string) (bool, string) {
	t.Helper()
	m.runs++
	// The console echoes the command, but not with these at the start of a line,
	// and followed by a newline and a number.
	result := regexp.MustCompile(fmt.Sprintf(`(?ms)^BEGIN%d\n(.*)^END%d (\d+)$`, m.runs, m.runs))
	fmt.Fprintf(m.stdin, "echo; echo BEGIN%d; (%s) 2>&1; echo END%d $?\n", m.runs, command, m.runs)
	for start := time.Now(); time.Since(start) < bootTimeout; time.Sleep(50 * time.Millisecond) {
		if r := result.FindStringSubmatch(controls.ReplaceAllString(m.log(), "")); r != nil {
			return r[2] == "0", r[1]
		}
	}
	t.Fatalf("no response to %q on the console:\n%s", command, m.log())
	panic("unreachable")
}

// field returns the values printed by firstboot.sh.
func (m *machine) field(name string) (values []string) {
	for line := range strings.Lines(m.log()) {
		if _, v, ok := strings.Cut(line, "SIGNER "+name+" "); ok {
			values = append(values, strings.TrimSpace(v))
		}
	}
	return values
}

// A history has the trees of a log with known entries, and lets the test make
// proofs for them.
type history struct {
	name   string
	hashes []tlog.Hash
	n      int64
}

func (h *history) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, x := range indexes {
		if x >= int64(len(h.hashes)) {
			return nil, errors.New("index out of range")
		}
		out[i] = h.hashes[x]
	}
	return out, nil
}

func (h *history) grow(n int64) {
	for ; h.n < n; h.n++ {
		hh, err := tlog.StoredHashes(h.n, fmt.Appendf(nil, "%s %d", h.name, h.n), h)
		if err != nil {
			panic(err)
		}
		h.hashes = append(h.hashes, hh...)
	}
}

func (h *history) tree(t *testing.T, n int64) tlog.Tree {
	t.Helper()
	h.grow(n)
	hash, err := tlog.TreeHash(n, h)
	if err != nil {
		t.Fatal(err)
	}
	return tlog.Tree{N: n, Hash: hash}
}

func (h *history) update(t *testing.T, old, n int64) signer.LogUpdate {
	t.Helper()
	u := signer.LogUpdate{Origin: h.name, OldSize: old, Tree: signer.Tree(h.tree(t, n))}
	if old > 0 {
		p, err := tlog.ProveTree(n, old, h)
		if err != nil {
			t.Fatal(err)
		}
		u.Proof = p
	}
	return u
}

// A signature is the size of a tree that was signed, and the number of entries
// in the recording of the state disk by the time the client got the signature.
type signature struct {
	size  int64
	entry int
}

func TestPowerCuts(t *testing.T) {
	if *image == "" {
		t.Skip("no -image")
	}
	t.Logf("-seed=%d", *seed)
	r := rand.New(rand.NewPCG(*seed, 0))
	dir, err := filepath.Abs(*image)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	cp := []string{"cp"}
	if runtime.GOOS == "darwin" {
		cp = []string{"cp", "-c"} // clone the file, like the default on Linux
	}
	run := func(name string, args ...string) {
		if name == "cp" {
			name, args = cp[0], append(cp[1:], args...)
		}
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}

	// The first boot creates the keys, and syncs the root disk. Its disks are the base of all the others.
	root, state := filepath.Join(tmp, "root.qcow2"), filepath.Join(tmp, "state.raw")
	run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", filepath.Join(dir, "root.qcow2"), root)
	run("qemu-img", "convert", "-O", "raw", filepath.Join(dir, "state.qcow2"), state)
	raw := func(path string) string { return "driver=raw,discard=unmap,file.driver=file,file.filename=" + path }
	first := boot(t, dir, "driver=qcow2,file.driver=file,file.filename="+root, raw(state))
	tlsConfig, keys := first.waitFirst(t, cert)
	first.cut()

	histories := []*history{{name: logs[0]}, {name: logs[1]}}
	overlay := func(i int) string {
		path := filepath.Join(tmp, fmt.Sprintf("root%d.qcow2", i))
		run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", root, path)
		return "driver=qcow2,file.driver=file,file.filename=" + path
	}

	head := int64(0) // size of the logs in state
	for cut := 0; cut < *cuts; {
		// Record all the writes to the state disk, while updating the logs.
		base := filepath.Join(tmp, "base.raw")
		run("cp", state, base)
		record := filepath.Join(tmp, "record")
		if err := os.WriteFile(record, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		m := boot(t, dir, overlay(cut), "driver=blklogwrites,discard=unmap,file.driver=file,file.filename="+state+
			",log.driver=file,log.filename="+record+",log-super-update-interval=1")
		m.wait(t, tlsConfig)
		var signed []signature
		for start := time.Now(); time.Since(start) < *load; {
			next := head + 1 + r.Int64N(20)
			if err := m.client.Update(t.Context(), []signer.LogUpdate{
				histories[0].update(t, head, next), histories[1].update(t, head, next)}); err != nil {
				t.Fatalf("%v\n%s", err, m.log())
			}
			head = next
			for i, h := range histories {
				checkpoint(t, m, keys[i], h, head)
			}
			signed = append(signed, signature{head, recordedEntries(t, record)})
		}
		m.cut()
		entries := readRecord(t, record)
		t.Logf("%d updates and %d writes to the state disk", len(signed), len(entries))

		var recovered string
		for range *batch {
			if cut++; cut > *cuts {
				break
			}
			// Cut the power at a random point after the first signature. The
			// writes since the last flush might be on disk or not.
			at := signed[0].entry + r.IntN(len(entries)-signed[0].entry+1)
			crashed := filepath.Join(tmp, fmt.Sprintf("crashed%d.raw", cut))
			run("cp", base, crashed)
			lost := replay(t, crashed, entries[:at], r)
			var last int64
			for _, s := range signed {
				if s.entry <= at {
					last = s.size
				}
			}
			m := boot(t, dir, overlay(1000+cut), raw(crashed))
			m.wait(t, tlsConfig)
			size := checkRecovered(t, m, keys, histories, last)
			t.Logf("cut %d: after %d of %d writes, losing %d: signed size %d, recovered size %d",
				cut, at, len(entries), lost, last, size)
			m.cut()
			head, recovered = size, crashed
		}
		// Continue from the last crashed disk, to accumulate power cuts.
		if recovered != "" {
			run("cp", recovered, state)
		}
		files, _ := filepath.Glob(filepath.Join(tmp, "crashed*.raw"))
		overlays, _ := filepath.Glob(filepath.Join(tmp, "root?*.qcow2"))
		for _, f := range append(files, overlays...) {
			if f != root {
				os.Remove(f)
			}
		}
	}
}

func checkpoint(t *testing.T, m *machine, k *torchwood.CosignatureVerifier, h *history, size int64) {
	t.Helper()
	tree := h.tree(t, size)
	sig, err := m.client.SignCheckpoint(context.Background(), signer.KeyID(k), h.name, tree)
	if err != nil {
		t.Fatalf("%v\n%s", err, m.log())
	}
	if !k.Verify([]byte(torchwood.Checkpoint{Origin: h.name, Tree: tree}.String()), sig) {
		t.Fatal("invalid signature")
	}
}

// checkRecovered checks that the logs are at least as large as the last signed
// tree, tries to get a split view, and returns the size of the logs.
func checkRecovered(t *testing.T, m *machine, keys []*torchwood.CosignatureVerifier, histories []*history, signed int64) int64 {
	t.Helper()
	heads, err := m.client.Heads(t.Context())
	if err != nil {
		t.Fatalf("%v\n%s", err, m.log())
	}
	size := heads[logs[0]].N
	for _, h := range histories {
		if n := heads[h.name].N; n < signed {
			t.Fatalf("SPLIT VIEW: the head of %s has size %d, but the signer signed size %d", h.name, n, signed)
		}
		if heads[h.name] != h.tree(t, size) {
			t.Fatalf("logs are not in lockstep: %v", heads)
		}
	}
	fork := &history{name: histories[0].name, n: 0}
	fork.hashes = append(fork.hashes, tlog.RecordHash([]byte("fork")))
	fork.n = 1
	if err := m.client.Update(t.Context(), []signer.LogUpdate{fork.update(t, size, size+1)}); !errors.Is(err, signer.ErrInconsistent) {
		t.Fatalf("SPLIT VIEW: updating to a fork returned %v", err)
	}
	for i, h := range histories {
		checkpoint(t, m, keys[i], h, size)
		// The mirror key was made with -any-origin.
		checkpoint(t, m, keys[2], h, size)
	}
	// The issuance key was made with -crl, and the evidence key without. This is
	// the start of a TBSCertList, with an empty signature algorithm and issuer. It
	// is followed by as much data as a million certificates.
	crl := binary.BigEndian.AppendUint32([]byte{0x30, 0x84}, 22+40_000_000)
	crl = append(crl, "\x02\x01\x01\x30\x00\x30\x00\x17\x0d261228000000Z"...)
	crl = append(crl, make([]byte, 40_000_000)...)
	start := time.Now()
	sig, err := m.client.SignCRL(t.Context(), signer.KeyID(keys[0]), crl)
	if err != nil {
		t.Fatalf("signing a CRL: %v\n%s", err, m.log())
	}
	t.Logf("signed a CRL of %d bytes in %v", len(crl), time.Since(start))
	if err := mldsa.Verify(keys[0].PublicKey().(*mldsa.PublicKey), crl, sig, nil); err != nil {
		t.Error(err)
	}
	if _, err := m.client.SignCRL(t.Context(), signer.KeyID(keys[1]), crl); !errors.Is(err, signer.ErrForbidden) {
		t.Errorf("signing a CRL with the evidence key: got %v, want ErrForbidden", err)
	}
	return size
}

// The state disk is recorded by the blklogwrites driver of QEMU, in the format
// of dm-log-writes. See https://docs.kernel.org/admin-guide/device-mapper/log-writes.html.
const (
	recordMagic = 0x6a736677736872
	flagFlush   = 1
	flagFUA     = 2
	flagDiscard = 4
)

type entry struct {
	offset int64
	flags  uint64
	data   []byte // nil for flushes and discards
}

func recordHeader(t *testing.T, r io.ReaderAt) (entries int, sectorSize int64) {
	t.Helper()
	b := make([]byte, 28)
	if _, err := r.ReadAt(b, 0); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(b) != recordMagic {
		t.Fatal("invalid recording of the state disk")
	}
	return int(binary.LittleEndian.Uint64(b[16:])), int64(binary.LittleEndian.Uint32(b[24:]))
}

func recordedEntries(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, _ := recordHeader(t, f)
	return n
}

func readRecord(t *testing.T, path string) []entry {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n, sectorSize := recordHeader(t, bytes.NewReader(b))
	b = b[sectorSize:]
	var entries []entry
	for range n {
		sector, sectors, flags := binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:]), binary.LittleEndian.Uint64(b[16:])
		b = b[sectorSize:]
		e := entry{offset: int64(sector) * sectorSize, flags: flags}
		if size := int64(sectors) * sectorSize; flags&flagDiscard == 0 && size > 0 {
			e.data, b = b[:size], b[size:]
		}
		entries = append(entries, e)
	}
	return entries
}

// replay applies entries to the disk. The writes after the last flush are
// applied or lost at random, by 4 KiB block. It returns how many were lost.
func replay(t *testing.T, path string, entries []entry, r *rand.Rand) (lost int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	flushed := 0
	for i, e := range entries {
		if e.flags&flagFlush != 0 {
			flushed = i + 1
		}
	}
	p := r.Float64() // probability that a write is lost
	for i, e := range entries {
		for off := 0; off < len(e.data); off += 4096 {
			if i >= flushed && e.flags&flagFUA == 0 && r.Float64() < p {
				lost++
				continue
			}
			if _, err := f.WriteAt(e.data[off:min(off+4096, len(e.data))], e.offset+int64(off)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return lost
}

func TestLockdown(t *testing.T) {
	if *image == "" {
		t.Skip("no -image")
	}
	dir, err := filepath.Abs(*image)
	if err != nil {
		t.Fatal(err)
	}
	client, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	overlay := func(name string) string {
		path := filepath.Join(tmp, name)
		out, err := exec.Command("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", filepath.Join(dir, name), path).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return "driver=qcow2,file.driver=file,file.filename=" + path
	}
	m := boot(t, dir, overlay("root.qcow2"), overlay("state.qcow2"))
	tlsConfig, _ := m.waitFirst(t, client)

	check := func(want bool, command string) {
		t.Helper()
		if ok, out := m.run(t, command); ok != want {
			_, status := m.run(t, "systemctl status --no-pager -n 20 'magnolia-signer*'")
			t.Fatalf("%s: succeeded = %v, want %v\n%s\n%s", command, ok, want, out, status)
		}
	}
	const receivedNothing = "systemctl start magnolia-signer-check"

	check(false, "ip link show card0") // it's in the other namespace
	check(false, "ip netns exec card ip -o addr show card0 | grep inet")
	check(true, receivedNothing)

	// The signer restarts if the link goes down.
	check(true, "ip -n card link set card0 down")
	m.wait(t, tlsConfig)
	check(true, receivedNothing)

	check(true, "systemctl restart magnolia-signer-lockdown")
	m.wait(t, tlsConfig)
	check(true, receivedNothing)

	// The tc filter is enough without the nftables rule.
	check(true, "ip netns exec card nft flush ruleset")
	m.wait(t, tlsConfig)
	check(true, receivedNothing)

	// The nftables rule is enough without the tc filter, and is separate from the
	// rules of the host.
	check(true, "systemctl restart magnolia-signer-lockdown")
	m.wait(t, tlsConfig)
	check(true, "tc -n card qdisc del dev card0 ingress && nft flush ruleset")
	m.wait(t, tlsConfig)
	check(true, receivedNothing)

	// Without both, the check fails.
	check(true, "ip netns exec card nft flush ruleset")
	m.wait(t, tlsConfig)
	check(false, receivedNothing)

	// The signer doesn't start while the pool is missing a disk.
	check(true, "truncate -s 2G /root/disk && zpool attach -w tank virtio-state /root/disk")
	check(true, "systemctl restart magnolia-signer")
	check(true, "zpool offline tank /root/disk")
	check(false, "systemctl restart magnolia-signer")
	check(false, "systemctl is-active magnolia-signer")
	check(true, "zpool online tank /root/disk")
	m.wait(t, tlsConfig)

	// Without the lockdown, the signer doesn't run, and the link is down.
	check(true, "systemctl stop magnolia-signer-lockdown")
	check(false, "systemctl is-active magnolia-signer")
	check(true, "for i in $(seq 100); do ip link show card0 && exit; sleep 0.1; done; exit 1")
	check(false, "ip link show up card0 | grep card0")

	// The lockdown fails if the IOMMU is not in strict mode.
	check(true, "echo DMA-FQ > /sys/class/net/card0/device/iommu_group/type")
	check(false, "systemctl start magnolia-signer")
	check(false, "systemctl is-active magnolia-signer")
	check(false, "ip link show up card0 | grep card0")
}
