// Package wire runs gVisor's netstack over anything that reads and writes
// whole Ethernet frames: a packet socket in production, a channel in tests.
package wire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"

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

type Stack struct{ s *stack.Stack }

// New starts a stack on rw. Each Read and Write must carry exactly one frame.
// onError is called once if reading fails; the stack is dead after that.
func New(rw io.ReadWriter, mac net.HardwareAddr, addr netip.Prefix, gw netip.Addr, onError func(error)) (*Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ch := channel.New(512, mtu, tcpip.LinkAddress(mac))
	if err := s.CreateNIC(1, ethernet.NewWithNetworkMTU(ch)); err != nil {
		return nil, fmt.Errorf("nic: %v", err)
	}
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr}
	if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("addr: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: addr, NIC: 1},
		{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: gw, NIC: 1},
	})

	go func() { // wire -> netstack
		buf := make([]byte, mtu+header.EthernetMinimumSize+1)
		for {
			n, err := rw.Read(buf)
			if errors.Is(err, syscall.ENETDOWN) {
				continue // interface was brought down; reported once
			} else if err != nil {
				onError(fmt.Errorf("frame read: %w", err))
				return
			}
			if n == len(buf) {
				continue // oversized: GRO left on, or not for us
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
			ch.InjectInbound(0, pkt)
			pkt.DecRef()
		}
	}()
	go func() { // netstack -> wire
		for {
			pkt := ch.ReadContext(context.Background())
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			rw.Write(v.AsSlice()) // a lost frame is TCP's problem to repair
			v.Release()
			pkt.DecRef()
		}
	}()
	return &Stack{s}, nil
}

func (s *Stack) Listen(port uint16) (net.Listener, error) {
	return gonet.ListenTCP(s.s, tcpip.FullAddress{NIC: 1, Port: port}, ipv4.ProtocolNumber)
}

func (s *Stack) Dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, s.s, tcpip.FullAddress{NIC: 1, Addr: to.Addr(), Port: to.Port()}, ipv4.ProtocolNumber)
}
