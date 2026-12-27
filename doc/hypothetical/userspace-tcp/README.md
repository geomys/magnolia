# userspace-tcp

Go TLS service on gVisor netstack, over one packet socket. See [the design](../userspace-tcp.md).

## Install on stock Debian

First edit two files under `deploy/debian/etc/systemd`: the card's MAC address in
`network/10-userspace-tcp.link`, and the addresses in `system/userspace-tcp.service`. Then, as root:

```sh
go build -o /usr/local/bin/serverd ./cmd/serverd
install deploy/lockdown.sh deploy/check.sh /usr/local/sbin/
apt install nftables ethtool
install -d -m 700 /etc/userspace-tcp          # put cert.pem and key.pem here
cp -r deploy/debian/etc /
update-grub && update-initramfs -u
systemctl enable userspace-tcp.service userspace-tcp-check.timer
reboot
```

| Requirement | File under `deploy/debian/etc` |
|---|---|
| Lockdown runs first, and the server does not start if it fails | `systemd/system/userspace-tcp-lockdown.service`, `userspace-tcp.service` |
| Alert when `InReceives` rises above 0 | `systemd/system/userspace-tcp-check.service` and `.timer`; set `OnFailure=` to your alerting |
| systemd-networkd leaves the card alone | `systemd/network/10-userspace-tcp.network` |
| NetworkManager leaves the card alone | `NetworkManager/conf.d/10-userspace-tcp.conf` |
| ifupdown leaves the card alone | `systemd/network/10-userspace-tcp.link` renames it to `card0`. ifupdown only touches names listed in `/etc/network/interfaces`, so never list `card0` there |
| `iommu.strict=1` | `default/grub.d/userspace-tcp.cfg`; the lockdown refuses to run without it |
| `/etc/nftables.conf` | None. Its `flush ruleset` only affects the host, not the card's network namespace, so use it as usual for other interfaces |

## Test

| When | Command | Covers | Needs |
|---|---|---|---|
| Writing features | `go run ./cmd/dev` | the service, on kernel TCP | nothing; Linux or macOS |
| Every save or commit | `go test -race ./...` | the above, plus netstack and frame loss in memory; on Linux also the packet socket and `deploy/lockdown.sh` on a virtual cable | `iproute2 util-linux nftables ethtool` for the virtual cable test, which skips without them |
| Nightly, and on gVisor updates | `go test ./wire -run '^$' -fuzz FuzzFrames -fuzztime 10m -fuzzminimizetime 1x` | mutated frames against a live server | nothing |
| Pull requests, and on kernel updates | `./vmtest/run.sh` | Debian's kernel and igb driver, emulated 82576 | `qemu-system-x86 busybox-static cpio kmod iproute2 nftables ethtool curl` |
| Pull requests, and on Debian updates | `./vmtest/debian.sh` | a full Debian stable with `deploy/debian` installed, while ifupdown, networkd and NetworkManager are all running | the above, plus `mmdebstrap openssl` |

Both VM tests use the running kernel. For another one, unpack its package and
set `KVER` and `ROOT`:

```sh
apt-get download linux-image-6.12.122+deb13-amd64
dpkg-deb -x linux-image-*.deb /tmp/k
KVER=6.12.122+deb13-amd64 ROOT=/tmp/k ./vmtest/run.sh
```
