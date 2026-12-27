package wire

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"userspace-tcp/server"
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

// start runs the real service on one end and returns a client for the other.
func start(t testing.TB, serverEnd, clientEnd io.ReadWriter) *http.Client {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	srv, err := New(serverEnd, serverMAC, serverIP, clientIP.Addr(), func(error) {})
	must(err)
	l, err := srv.Listen(443)
	must(err)
	cert, err := server.SelfSigned()
	must(err)
	go server.Serve(l, cert)
	cli, err := New(clientEnd, clientMAC, clientIP, serverIP.Addr(), func(error) {})
	must(err)
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return cli.Dial(ctx, netip.AddrPortFrom(serverIP.Addr(), 443))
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
