#!/bin/sh
# Keep the kernel's TCP/IP code away from a network interface.
#
#   lockdown.sh INTERFACE NAMESPACE
#
# This moves the interface to a new network namespace, and drops all the packets
# that it receives. Packet sockets still get them, because they come first.
#
# The interface must be down, and stays down.
set -eu
interface=$1
namespace=$2

in_namespace() {
	nsenter --net="/run/netns/$namespace" "$@"
}

ip netns add "$namespace"
ip link set "$interface" netns "$namespace"

# The tc filter drops the packets without parsing them. The nftables rule comes after
# it, and would drop any packet that the filter missed.
in_namespace tc qdisc add dev "$interface" ingress
in_namespace tc filter add dev "$interface" ingress protocol all matchall action drop
in_namespace nft -f - <<EOF
table netdev lockdown {
	chain ingress {
		type filter hook ingress device "$interface" priority -500
		policy drop
	}
}
EOF

# Receive offloads parse TCP/IP headers before the packets are dropped.
in_namespace ethtool -K "$interface" gro off lro off

in_namespace sysctl -q "net.ipv6.conf.$interface.disable_ipv6=1"
