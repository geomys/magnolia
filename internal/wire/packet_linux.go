package wire

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// OpenPacket returns a packet socket that sends and receives the frames of the
// interface, which must be up, and its MAC address.
//
// Reads fail if the interface goes down.
func OpenPacket(ifname string) (*os.File, net.HardwareAddr, error) {
	// The socket receives nothing until Bind selects a protocol and interface.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, os.NewSyscallError("socket", err)
	}
	f := os.NewFile(uintptr(fd), "packet:"+ifname)
	mac, err := bind(fd, ifname)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, mac, nil
}

func bind(fd int, ifname string) (net.HardwareAddr, error) {
	ifr, err := unix.NewIfreq(ifname)
	if err != nil {
		return nil, err
	}
	// Using the packet socket for this avoids AF_INET and AF_NETLINK sockets.
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, ifr); err != nil {
		return nil, os.NewSyscallError("ioctl", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
		return nil, os.NewSyscallError("setsockopt", err)
	}
	// Sockets for ETH_P_ALL get the frames before the tc and nftables ingress
	// hooks, which drop them.
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL), Ifindex: int(ifr.Uint32())}); err != nil {
		return nil, os.NewSyscallError("bind", err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return nil, os.NewSyscallError("getsockname", err)
	}
	ll := sa.(*unix.SockaddrLinklayer)
	return ll.Addr[:ll.Halen], nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
