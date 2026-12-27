#!/bin/bash
# Boot a full Debian stable in QEMU with deploy/debian installed, next to an
# ifupdown, systemd-networkd and NetworkManager that all want every interface.
# Takes KVER and ROOT like run.sh. Also needs: mmdebstrap openssl
set -euo pipefail
cd "$(dirname "$0")/.."
KVER=${KVER:-$(uname -r)} ROOT=${ROOT:-/}
W=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
CGO_ENABLED=0 go build -o "$W/serverd" ./cmd/serverd
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=vmtest \
  -keyout "$W/key.pem" -out "$W/cert.pem" 2>/dev/null

cat > "$W/report" <<'R'
#!/bin/sh
sleep 8
echo "T lockdown: $(systemctl is-active userspace-tcp-lockdown) serverd: $(systemctl is-active userspace-tcp)"
echo "T managers: $(systemctl is-active networking systemd-networkd NetworkManager | tr '\n' ' ')"
echo "T host still has card0: $(ip link show card0 >/dev/null 2>&1 && echo yes || echo no)"
echo "T card addresses: $(ip -n card -o addr show card0 | wc -l)"
echo "T IOMMU: $(dmesg | grep -o 'policy: strict mode')"
nft -f /etc/nftables.conf   # flushes the host's rules, and must not touch the card's
echo "T rule after nftables reload: $(ip netns exec card nft list ruleset | grep -c 'policy drop')"
echo "T READY"
sleep 12
systemctl start userspace-tcp-check && echo "T check: ok" || echo "T check: failed"
systemctl restart userspace-tcp-lockdown userspace-tcp; sleep 3
echo "T after restart: $(systemctl is-active userspace-tcp-lockdown userspace-tcp | tr '\n' ' ')rule: $(ip netns exec card nft list ruleset | grep -c 'policy drop')"
ip netns exec card nft flush ruleset
echo "T FLUSHED"
sleep 8
systemctl start userspace-tcp-check && echo "T check without rule: ok" || echo "T check without rule: failed"
systemctl stop userspace-tcp-lockdown; sleep 10   # as if it had failed: the card is back on the host
echo "T without lockdown: serverd $(systemctl is-active userspace-tcp), card0 link $(ip -o link show card0 | grep -q '[<,]UP' && echo up || echo down)"
echo "T DONE"
R
cat > "$W/setup" <<'S'
set -e
R=$1 W=$2 KVER=$3 ROOT=$4
cp -r deploy/debian/etc "$R/"
install -D deploy/lockdown.sh deploy/check.sh -t "$R/usr/local/sbin/"; install -D "$W/serverd" -t "$R/usr/local/bin/"
install -D -m 600 "$W/cert.pem" "$W/key.pem" -t "$R/etc/userspace-tcp/"; install "$W/report" "$R/report"
sed -i 's|192.0.2.10/24 -gw 192.0.2.1 |10.0.2.15/24 -gw 10.0.2.2 |' "$R/etc/systemd/system/userspace-tcp.service"
printf '[Match]\nName=*\n[Network]\nDHCP=yes\n' > "$R/etc/systemd/network/80-all.network"
printf 'auto lo\niface lo inet loopback\nallow-hotplug enp0s2\niface enp0s2 inet dhcp\n' > "$R/etc/network/interfaces"
printf '[Service]\nType=oneshot\nExecStart=/bin/sh /report\nStandardOutput=tty\nTTYPath=/dev/ttyS0\n[Install]\nWantedBy=multi-user.target\n' > "$R/etc/systemd/system/report.service"
systemctl --root="$R" mask serial-getty@ttyS0.service   # the report uses that console
systemctl --root="$R" enable userspace-tcp.service userspace-tcp-check.timer systemd-networkd.service nftables.service report.service
for m in igb nf_tables virtio_net virtio_pci; do modprobe -d "$ROOT" -S "$KVER" --show-depends $m; done | awk '$1=="insmod"{print $2}' | sort -u |
  while read -r f; do install -D "$f" "$R/usr/lib/modules/$KVER/${f#*/$KVER/}"; done
cp "$ROOT/lib/modules/$KVER"/modules.{builtin,builtin.modinfo,order} "$R/usr/lib/modules/$KVER/"; depmod -b "$R" "$KVER"
ln -s /sbin/init "$R/init"
S
PATH=$PATH:/usr/sbin mmdebstrap --quiet --variant=minbase --format=directory \
  --include=systemd-sysv,udev,dbus,ifupdown,network-manager,nftables,ethtool,iproute2,kmod \
  --customize-hook="bash $W/setup \"\$1\" $W $KVER $ROOT" \
  --customize-hook="cd \"\$1\" && find . -xdev | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd" \
  stable "$W/rootfs"

[ -w /dev/kvm ] && KVM="-enable-kvm -cpu host" || KVM="-cpu max"
qemu-system-x86_64 -M q35 $KVM -smp 2 -m 3072 -display none -no-reboot -serial "file:$W/log" \
  -kernel "$ROOT/boot/vmlinuz-$KVER" -initrd "$W/initrd" -append "console=ttyS0 iommu.strict=1 rdinit=/init" \
  -device intel-iommu -netdev user,id=n,hostfwd=tcp:127.0.0.1:18443-10.0.2.15:443 \
  -device igb,netdev=n,mac=02:00:00:00:00:01,addr=2 -netdev user,id=m -device virtio-net-pci,netdev=m,addr=3 &
wait_for() { for _ in $(seq 180); do grep -aq "T $1" "$W/log" 2>/dev/null && return; sleep 1; done; tail -n 40 "$W/log"; echo "FAIL: no $1"; exit 1; }
fetch() { curl -skf --noproxy '*' -m 60 -o /dev/null https://127.0.0.1:18443/blob || echo "FAIL: transfer"; }
wait_for READY; fetch; wait_for FLUSHED; fetch; wait_for DONE
grep -a "^T " "$W/log" | tr -d '\r' | cut -c3- | grep -v "READY\|FLUSHED\|DONE" | tee "$W/got"
diff "$W/got" - <<'X' && echo "PASS: $KVER, full Debian"
lockdown: active serverd: active
managers: active active active 
host still has card0: no
card addresses: 0
IOMMU: policy: strict mode
rule after nftables reload: 1
check: ok
after restart: active active rule: 1
check without rule: failed
without lockdown: serverd inactive, card0 link down
X
