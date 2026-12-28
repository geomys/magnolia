# Deploying magnolia-signer

This sets up a new machine with Debian stable. Run the commands as root, from a copy
of this directory.

## 1. Hardware

Enable the IOMMU in the firmware settings. It might be called VT-d or AMD-Vi. It
limits the memory that the network card can access.

Use a separate network card for the CA. The CA can reach the card's firmware and
driver, so pick a common gigabit card, which has a small driver, and one with a
different driver from the card in the CA. Find its MAC address:

```sh
ip link
```

Devices in the same IOMMU group can access each other's memory. The card must not
share its group with anything but PCI bridges, which have a class that starts with
`0x0604`:

```sh
grep . /sys/class/net/CARD/device/iommu_group/devices/*/class
```

## 2. Packages

Add `contrib` to the components and `trixie-backports` to the suites in
`/etc/apt/sources.list` or `/etc/apt/sources.list.d`. ZFS is in contrib, and builds its
kernel module when it's installed.

ZFS must be at least version 2.4.5, which is in backports. Older versions can lose a
write that they reported as durable, if the power is cut after the pool runs out of
space for the ZFS intent log ([#19481](https://github.com/openzfs/zfs/pull/19481)).

```sh
apt update
apt full-upgrade
apt install linux-headers-$(dpkg --print-architecture)
apt install -t trixie-backports zfs-dkms zfsutils-linux
apt install nftables ethtool iproute2 procps openssl
```

## 3. Files

Set the MAC address of the card in `etc/systemd/network/10-magnolia-signer.link`.

On the machine you build on, from the root of the repository:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o magnolia-signer ./cmd/magnolia-signer
```

Copy the binary to this directory, then:

```sh
install magnolia-signer /usr/local/bin/
install lockdown.sh check.sh /usr/local/sbin/
cp -r etc/. /etc/
systemd-sysusers
install -d /etc/magnolia-signer
install -d -m 750 -g magnolia-signer /etc/magnolia-signer/keys
update-grub
update-initramfs -u
```

## 4. State

The state must never go back in time, or the signer could sign a split view. If the
database is lost, destroy the keys. Never do any of these:

- restore the database from a backup, or run `zfs rollback`;
- run `zpool import -F`, which discards the last transactions;
- set `sync=disabled` on the dataset, or use disks that lie about flushes;
- delete `signer.db-journal`;
- use the same keys on a second machine, or with a second database;
- repair the pool from a disk that was not in it the last time the signer ran.

If a write fails on all the disks, ZFS suspends the pool, so it never reports a failed
write as durable. If it fails on one disk of a mirror, ZFS continues without that disk,
which then has an old database. If the machine boots with only the old disk, ZFS uses it
without complaint. So the signer doesn't start while the pool is degraded.

To replace a broken disk, first check in the system log that the other one never dropped
out. If you can't tell, destroy the keys.

```sh
zpool create -o ashift=12 -O mountpoint=none tank mirror DISK1 DISK2
zfs create -o mountpoint=/var/lib/magnolia-signer tank/signer
chown magnolia-signer: /var/lib/magnolia-signer
runuser -u magnolia-signer -- magnolia-signer create -db /var/lib/magnolia-signer/signer.db
```

## 5. Keys and configuration

Create each signing key, for the log with the given origin. This prints its public
key. Add `-crl` for the key of the CA, which also signs CRLs.

```sh
cd /etc/magnolia-signer
magnolia-signer create-key -name NAME -origin ORIGIN -out keys/FILE.pem
chown magnolia-signer keys/*.pem
```

Create the TLS key of the signer, and copy `cert.pem` to the CA:

```sh
openssl req -x509 -newkey ml-dsa-44 -provparam ml-dsa.output_formats=seed-only \
	-nodes -days 36500 -subj /CN=signer -keyout key.pem -out cert.pem
```

Copy the TLS certificate of the CA to `client.pem`. Its key should also be ML-DSA-44.

Set the address and prefix length of the signer. The CA must be on the same subnet.

```sh
echo SIGNER_ADDR=192.0.2.10/24 > env
```

## 6. Start

```sh
systemctl enable magnolia-signer.service magnolia-signer-check.timer
reboot
```

After the reboot, check that the signer is running, and that the kernel's IP code
received no packets:

```sh
systemctl status magnolia-signer magnolia-signer-lockdown
systemctl start magnolia-signer-check && journalctl -n 3 -u magnolia-signer-check
```

If the lockdown failed, check that the kernel found the IOMMU, and that it's in strict
mode. This must print `DMA`:

```sh
cat /sys/class/net/card0/device/iommu_group/type
```
