# TLS service on a userspace TCP/IP stack

## Goals

This service accepts TLS connections from the network without exposing Linux’s TCP/IP stack to it. IP, TCP and TLS are all handled in Go. The motivation is avoiding remotely exploitable bugs in the kernel like [CVE-2026-98432](https://groups.google.com/g/golang-announce/c/PCoQcdxoScw), a use-after-free in the IPv4 TCP code.

- **Little C on the network path.** No complex C code should parse input from the cable.
- **No shared network bugs with the CA.** This box uses a different network driver and a different TCP stack.
- **A normal Linux box.** It boots Debian stable and gets Debian’s kernel updates.
- **Simplicity over speed.** Traffic is megabits per second, so performance features are left out.

## Design

The Go process reads whole Ethernet frames from a packet socket and runs its own TCP/IP stack on them. The kernel gives that socket its copy first, then a firewall rule drops the original.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="userspace-tcp/frame-path-dark.svg">
  <img src="userspace-tcp/frame-path.svg" alt="Path of an incoming frame. The kernel copies each frame to a packet socket read by the Go application, then drops the original before its own IP code runs.">
</picture>

Replies leave through the same socket. Three layers keep kernel IP code out of the path:

1. **Drop rule.** An nftables ingress rule discards every frame on the interface before the kernel’s IP code runs.
2. **No kernel address.** The interface has no kernel IP address and IPv6 is disabled on it. If the drop rule is lost, the kernel parses IP headers but discards the packets before TCP.
3. **Link stays down by default.** The Go application brings the link up itself, and must only start after `deploy/lockdown.sh` succeeds.

The service is IPv4 only, with a static address.

## Choices

| Choice | Why | Alternatives rejected |
| --- | --- | --- |
| gVisor netstack for TCP/IP | Written in Go, so parsing bugs are far less likely to corrupt memory | Kernel TCP: large C surface. TamaGo: little testing on large x86 machines, initially we’re more familiar with Debian |
| Plain packet socket, using only `read` and `write` | Smallest kernel interface that delivers whole frames | `AF_XDP`: needs BPF and shared-memory rings. gVisor’s own packet-socket code: turns on fanout, which parses headers in C |
| Separate network namespace for the interface | Dedicated packet counter for alerting and nftables rules | Host namespace: the counter includes other ports and loopback, and reloading `nftables.conf` removes the drop rule |
| Debian stable’s stock kernel | Signed security updates with no kernel builds to maintain | Kernel built with `CONFIG_INET=n`: removes TCP/IP entirely, but we would own the builds. The same code runs on it |
| Common gigabit server card | Small, widely used driver, and not the one the CA uses; no BMC on the same port | Same card as the CA: one driver bug could compromise both. Faster cards: much larger drivers, for speed we don’t need |

## Proof of concept code

Production code is about 210 lines of Go, plus two short shell scripts and Debian configuration files. The service only sees a `net.Listener`, so it runs unchanged on kernel TCP in development.

| Path | Role |
| --- | --- |
| `server/` | TLS and HTTP handlers |
| `wire/` | Packet socket, and netstack over anything that reads and writes whole frames |
| `cmd/serverd` | Production binary; contains no code that listens on kernel TCP |
| `cmd/dev` | Development binary on kernel TCP |
| `deploy/lockdown.sh` | Moves the interface into its own network namespace, then loads the drop rule, turns GRO off and disables IPv6 there |
| `deploy/check.sh` | Fails if the kernel’s IP code has received any packet from the card |
| `deploy/debian/` | Systemd units and configuration files that meet the deployment requirements on a stock Debian |
| `vmtest/run.sh` | Boots a Debian kernel in QEMU and tests `serverd` on it |
| `vmtest/debian.sh` | Boots a full Debian in QEMU with `deploy/debian/` installed |

This is example code and handlers are placeholders. gVisor’s Go API is not stable, so it is pinned to commit `07529b78c8cb`.

## Tests

| Test | Covers |
| --- | --- |
| `go test -race ./...` | TLS over netstack in memory, with lost frames. On Linux, also the packet socket and `lockdown.sh` on a virtual cable, without root |
| `vmtest/run.sh` | Debian’s kernel and its own `igb` module, on a card emulated by QEMU. Close to production, but not identical |
| `vmtest/debian.sh` | Start order, alert check, restarts and failed lockdown on a full Debian, while ifupdown, networkd and NetworkManager are running |

The virtual cable and VM tests check that the kernel’s IP code received 0 packets.

## Remaining attack surface

The C code still reachable from the cable is the NIC driver, generic receive code and the packet socket’s queue.

| Surface | Reachable from | Notes |
| --- | --- | --- |
| NIC hardware and firmware | Cable | IOMMU in strict mode limits which memory the card can reach |
| NIC driver, generic receive, VLAN untagging, packet socket | Cable | No IP or TCP parsing while GRO and the driver’s optional receive modes are off |
| netstack, `crypto/tls`, HTTP | Cable | Go. Data races and a little `unsafe` code in netstack can still break memory safety; most bugs should only cost availability |
| ARP | Same network segment | A neighbour can forge addresses and cut traffic off. Tests recovered in about 8 seconds. TLS is unaffected |

## Deployment requirements

- `lockdown.sh` runs before `serverd`, and `serverd` does not start if it fails.
- ifupdown, networkd and NetworkManager leave the interface alone.
- An alert fires if `InReceives` in `/proc/net/snmp` rises above 0. The interface has its own network namespace, so the counter read there leaves out loopback and other ports.
- The kernel command line includes `iommu.strict=1`.

## Open items

Decide how SSH, time, updates, and DNS reach the box, since none can use this interface through the kernel.
