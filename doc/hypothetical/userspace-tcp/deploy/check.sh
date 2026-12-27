#!/bin/sh
# Fail if this network namespace's kernel IP code has received any packet.
n=$(awk '/^Ip:/ { v = $4 } END { print v }' /proc/net/snmp)
echo "InReceives=$n"
[ "$n" = 0 ]
