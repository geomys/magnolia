#!/bin/sh
# Keep the kernel's IP code away from one interface. Run before it comes up:
#
#   lockdown.sh eth0 card
#   nsenter --net=/run/netns/card serverd -if eth0 ...
#
# The interface moves into its own network namespace, so InReceives in
# /proc/net/snmp there counts only its packets. It must stay at 0.
# Production, the veth test and the VM test all run this same file.
set -e
IF=$1 NS=$2
[ -e "/run/netns/$NS" ] || ip netns add "$NS"
ip -n "$NS" link show "$IF" >/dev/null 2>&1 || ip link set "$IF" netns "$NS"
nsenter --net="/run/netns/$NS" sh -e -s "$IF" <<'S'
nft -f - <<N
table netdev lockdown {
  chain ingress {
    type filter hook ingress device "$1" priority -500; policy drop;
  }
}
N
ethtool -K "$1" gro off
[ ! -e "/proc/sys/net/ipv6/conf/$1" ] || echo 1 > "/proc/sys/net/ipv6/conf/$1/disable_ipv6"
S
