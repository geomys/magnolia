// Package wire is a userspace TCP/IP stack, for a server that shares an Ethernet
// segment with its clients.
//
// It runs gVisor's netstack over a packet socket. Tests replace the socket with
// an in-memory cable.
package wire

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const mtu = 1500

// Listen listens on a TCP port of addr, with a stack that runs on rw, and can
// only reach the subnet of addr. Each Read and Write must carry exactly one
// frame.
//
// If a Read fails, Listen logs the error and shuts down the listener.
func Listen(rw io.ReadWriter, mac net.HardwareAddr, addr netip.Prefix, port uint16) (net.Listener, error) {
	s, ch, err := newStack(mac, addr)
	if err != nil {
		return nil, err
	}
	l, err := gonet.ListenTCP(s, tcpip.FullAddress{NIC: 1, Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	go send(rw, ch)
	go func() {
		slog.Error("couldn't read frame", "err", receive(rw, ch))
		l.Shutdown()
	}()
	return l, nil
}

// newStack returns a stack with a single network card, and the queues of frames
// of that card.
func newStack(mac net.HardwareAddr, addr netip.Prefix) (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ch := channel.New(512, mtu, tcpip.LinkAddress(mac))
	if err := s.CreateNIC(1, ethernet.NewWithNetworkMTU(ch)); err != nil {
		return nil, nil, fmt.Errorf("couldn't create network card: %v", err)
	}
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr}
	if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
		return nil, nil, fmt.Errorf("couldn't add address: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: addr, NIC: 1}})
	return s, ch, nil
}

// receive passes frames from r to the stack, until a Read fails.
func receive(r io.Reader, ch *channel.Endpoint) error {
	buf := make([]byte, header.EthernetMinimumSize+mtu+1)
	for {
		n, err := r.Read(buf)
		if err != nil {
			return err
		}
		if n == len(buf) {
			continue // larger than the MTU, and truncated
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
		ch.InjectInbound(0, pkt)
		pkt.DecRef()
	}
}

// send passes frames from the stack to w. TCP recovers from failed writes, like
// from any other lost frame.
func send(w io.Writer, ch *channel.Endpoint) {
	for {
		pkt := ch.ReadContext(context.Background())
		v := pkt.ToView()
		w.Write(v.AsSlice())
		v.Release()
		pkt.DecRef()
	}
}
