#!/bin/bash
# Boot a real Debian kernel in QEMU with an igb card and run serverd behind
# deploy/lockdown.sh. By default it tests the kernel installed on this machine.
# Needs: qemu-system-x86 busybox-static cpio kmod iproute2 nftables ethtool curl
set -euo pipefail
cd "$(dirname "$0")/.."
KVER=${KVER:-$(uname -r)} ROOT=${ROOT:-/}   # ROOT: where the kernel package is unpacked
[ -e "$ROOT/lib" ] || ln -s usr/lib "$ROOT/lib"   # unpacked packages lack this link
W=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
R=$W/root; mkdir -p "$R"/{bin,lib,dev,proc,sys,mod,run}

CGO_ENABLED=0 go build -o "$R/bin/serverd" ./cmd/serverd
cp deploy/lockdown.sh "$R/bin/"; cp "$(command -v busybox)" "$R/bin/busybox"
ln -s busybox "$R/bin/cat"   # not sh: busybox sh would use its own ip and nsenter
for t in sh ip nsenter nft ethtool; do
  b=$(PATH=$PATH:/usr/sbin command -v $t); cp "$b" "$R/bin/"
  ldd "$b" | grep -o '/[^ ]*' | while read -r l; do mkdir -p "$R$(dirname "$l")"; cp -Lf "$l" "$R$l"; cp -Lf "$l" "$R/lib/"; done
done
i=10
for m in igb nf_tables; do
  /usr/sbin/modprobe -d "$ROOT" -S "$KVER" --show-depends $m
done | awk '$1=="insmod" && !s[$2]++ {print $2}' | while read -r f; do
  n=$(basename "$f"); case $f in
    *.xz) xz -dc "$f" > "$R/mod/$i-${n%.xz}";; *.zst) zstd -qdc "$f" > "$R/mod/$i-${n%.zst}";; *) cp "$f" "$R/mod/$i-$n";;
  esac; i=$((i+1))
done
cat > "$R/init" <<'I'
#!/bin/sh
b=/bin/busybox; export PATH=/bin
$b mount -t proc p /proc; $b mount -t sysfs s /sys; $b mount -t devtmpfs d /dev; $b ln -s /proc/self/fd/0 /dev/stdin
for m in /mod/*; do $b insmod $m 2>/dev/null; done
lockdown.sh eth0 card && nsenter --net=/run/netns/card serverd -if eth0 &
while :; do $b sleep 1; nsenter --net=/run/netns/card $b awk '/^Ip:/{l=$4} END{print "InReceives=" l}' /proc/net/snmp; done
I
chmod +x "$R/init"; (cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -1) > "$W/initrd"

[ -w /dev/kvm ] && KVM="-enable-kvm -cpu host" || KVM="-cpu max"
qemu-system-x86_64 -M q35 $KVM -smp 2 -m 1024 -display none -no-reboot -serial "file:$W/log" \
  -kernel "$ROOT/boot/vmlinuz-$KVER" -initrd "$W/initrd" -append "console=ttyS0 loglevel=4 panic=1" \
  -netdev user,id=n,hostfwd=tcp:127.0.0.1:18443-10.0.2.15:443 -device igb,netdev=n &
fail() { echo "FAIL: $1"; tail -n 30 "$W/log"; exit 1; }
for _ in $(seq 120); do grep -q "serving on" "$W/log" 2>/dev/null && break; sleep 1; done
grep -q "serving on" "$W/log" || fail "server did not start"
curl -skf --noproxy '*' -m 20 https://127.0.0.1:18443/ || fail "request failed"
curl -skf --noproxy '*' -m 60 -o /dev/null https://127.0.0.1:18443/blob || fail "transfer failed"
sleep 2
grep -a "InReceives=" "$W/log" | tail -1 | tr -d '\r' | grep -qx "InReceives=0" || fail "kernel IP code saw packets"
echo "PASS: $KVER, igb"
