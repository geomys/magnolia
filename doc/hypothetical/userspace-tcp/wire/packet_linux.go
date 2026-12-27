package wire

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"
)

const (
	solPacket            = 263
	packetIgnoreOutgoing = 23
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// OpenPacket returns a raw socket bound to ifname. It is created with protocol
// 0, so it receives nothing until bind attaches it to that one interface.
// ETH_P_ALL matters: those taps run before the ingress drop hook.
func OpenPacket(ifname string) (*os.File, net.HardwareAddr, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("socket: %w", err)
	}
	// Plain ioctls, so this needs neither netlink nor an AF_INET socket.
	var ifr struct {
		name [16]byte
		data [24]byte
	}
	copy(ifr.name[:15], ifname)
	ioctl := func(req uintptr) error {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&ifr))); e != 0 {
			return e
		}
		return nil
	}
	if err := ioctl(syscall.SIOCGIFHWADDR); err != nil {
		return nil, nil, fmt.Errorf("hwaddr: %w", err)
	}
	mac := net.HardwareAddr(append([]byte(nil), ifr.data[2:8]...))
	if err := ioctl(syscall.SIOCGIFINDEX); err != nil {
		return nil, nil, fmt.Errorf("ifindex: %w", err)
	}
	index := *(*int32)(unsafe.Pointer(&ifr.data[0]))
	if err := syscall.SetsockoptInt(fd, solPacket, packetIgnoreOutgoing, 1); err != nil {
		return nil, nil, fmt.Errorf("ignore outgoing: %w", err)
	}
	if err := ioctl(syscall.SIOCGIFFLAGS); err != nil {
		return nil, nil, err
	}
	if flags := (*uint16)(unsafe.Pointer(&ifr.data[0])); *flags&syscall.IFF_UP == 0 {
		*flags |= syscall.IFF_UP
		if err := ioctl(syscall.SIOCSIFFLAGS); err != nil {
			return nil, nil, fmt.Errorf("up: %w", err)
		}
	}
	sa := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: int(index)}
	if err := syscall.Bind(fd, sa); err != nil {
		return nil, nil, fmt.Errorf("bind: %w", err)
	}
	return os.NewFile(uintptr(fd), "packet:"+ifname), mac, nil
}
