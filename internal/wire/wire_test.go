package wire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

var (
	serverMAC = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	clientMAC = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	serverIP  = netip.MustParsePrefix("10.0.9.2/24")
	clientIP  = netip.MustParsePrefix("10.0.9.1/24")
)

// cable is one end of an in-memory Ethernet cable.
type cable struct {
	in, out chan []byte
	tap     func([]byte) bool // returns false to lose the frame
}

func newCable() (a, b *cable) {
	x, y := make(chan []byte, 1024), make(chan []byte, 1024)
	return &cable{in: x, out: y}, &cable{in: y, out: x}
}

func (c *cable) Read(p []byte) (int, error) { return copy(p, <-c.in), nil }

func (c *cable) Write(p []byte) (int, error) {
	if c.tap == nil || c.tap(p) {
		select {
		case c.out <- append([]byte(nil), p...):
		default: // full, like a real queue
		}
	}
	return len(p), nil
}

// serve runs an HTTPS server on l, with a throwaway certificate.
func serve(l net.Listener) error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello\n")
	})
	mux.HandleFunc("/blob", func(w http.ResponseWriter, r *http.Request) {
		io.CopyN(w, rand.Reader, 1<<20)
	})
	srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}}
	return srv.ServeTLS(l, "", "")
}

// start runs a server on one end and returns a client for the other.
func start(t testing.TB, serverEnd, clientEnd io.ReadWriter) *http.Client {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	l, err := Listen(serverEnd, serverMAC, serverIP, 443)
	must(err)
	go serve(l)
	cli, ch, err := newStack(clientMAC, clientIP)
	must(err)
	go send(clientEnd, ch)
	go receive(clientEnd, ch)
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return gonet.DialContextTCP(ctx, cli, tcpip.FullAddress{
				NIC: 1, Addr: serverIP.Addr(), Port: 443}, ipv4.ProtocolNumber)
		},
	}}
}

func get(t testing.TB, c *http.Client, path string, want int) {
	t.Helper()
	resp, err := c.Get("https://10.0.9.2" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || len(b) < want {
		t.Fatalf("GET %s: status %d, %d bytes, err %v", path, resp.StatusCode, len(b), err)
	}
}

func TestTLSOverNetstack(t *testing.T) {
	a, b := newCable()
	c := start(t, a, b)
	get(t, c, "/", 5)
	get(t, c, "/blob", 1<<20)
}

func TestLossyCable(t *testing.T) {
	a, b := newCable()
	var n, lost atomic.Int64
	a.tap = func([]byte) bool {
		if n.Add(1)%50 == 0 {
			lost.Add(1)
			return false
		}
		return true
	}
	c := start(t, a, b)
	get(t, c, "/blob", 1<<20)
	if lost.Load() == 0 {
		t.Fatal("no frames were lost, so this tested nothing")
	}
}

func TestReadError(t *testing.T) {
	r, w := io.Pipe()
	l, err := Listen(struct {
		io.Reader
		io.Writer
	}{r, io.Discard}, serverMAC, serverIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(10*time.Millisecond, func() { w.CloseWithError(io.ErrUnexpectedEOF) })
	if err := serve(l); err == nil {
		t.Error("the server didn't stop after a read error")
	}
}

// FuzzFrames throws mutated frames at a live server. Any panic in netstack
// kills the process, which the fuzzer reports. Checksums are repaired so that
// mutations get past the first check.
func FuzzFrames(f *testing.F) {
	a, b := newCable()
	var mu sync.Mutex
	var seeds [][]byte
	recording := true
	b.tap = func(p []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if recording {
			seeds = append(seeds, append([]byte(nil), p...))
		}
		return true
	}
	c := start(f, a, b)
	get(f, c, "/", 5)
	mu.Lock()
	recording = false
	for _, s := range seeds {
		f.Add(s)
	}
	mu.Unlock()
	var n int
	f.Fuzz(func(t *testing.T, frame []byte) {
		if len(frame) > mtu+14 {
			return
		}
		// Forged ARP for the client's address cuts it off for a few seconds,
		// as on any Ethernet segment. That is known, so do not trip over it.
		if len(frame) >= 32 && frame[12] == 8 && frame[13] == 6 && bytes.Equal(frame[28:32], clientIP.Addr().AsSlice()) {
			return
		}
		frame = append([]byte(nil), frame...)
		fixChecksums(frame)
		a.in <- frame // blocks when full, so nothing is skipped
		if n++; n%5000 == 0 {
			get(t, c, "/", 5) // still alive and serving?
		}
	})
}

func fixChecksums(f []byte) {
	if len(f) < 34 || binary.BigEndian.Uint16(f[12:]) != 0x0800 {
		return
	}
	ip := f[14:]
	hl, total := int(ip[0]&15)*4, int(binary.BigEndian.Uint16(ip[2:]))
	if hl < 20 || hl > len(ip) || total < hl || total > len(ip) {
		return
	}
	binary.BigEndian.PutUint16(ip[10:], 0)
	binary.BigEndian.PutUint16(ip[10:], sum(0, ip[:hl]))
	if seg := ip[hl:total]; ip[9] == 6 && len(seg) >= 20 {
		binary.BigEndian.PutUint16(seg[16:], 0)
		pseudo := uint32(6 + len(seg))
		for i := 12; i < 20; i += 2 {
			pseudo += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
		binary.BigEndian.PutUint16(seg[16:], sum(pseudo, seg))
	}
}

func sum(s uint32, b []byte) uint16 {
	for ; len(b) > 1; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
