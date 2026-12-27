//go:build !linux

package wire

import (
	"errors"
	"net"
	"os"
)

// OpenPacket is only supported on Linux.
func OpenPacket(ifname string) (*os.File, net.HardwareAddr, error) {
	return nil, nil, errors.ErrUnsupported
}
