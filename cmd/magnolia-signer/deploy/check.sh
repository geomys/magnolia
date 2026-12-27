#!/bin/sh
# Check that the kernel's IP code received no packets in this network namespace.
set -eu

received=$(nstat --ignore --noupdate --zeros IpInReceives | awk '$1 == "IpInReceives" { print $2 }')
echo "The kernel's IP code received $received packets."
[ "$received" = 0 ]
