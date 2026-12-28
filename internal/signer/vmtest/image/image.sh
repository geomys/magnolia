#!/bin/sh
# Set up the signer on a Debian cloud image. build.sh runs this inside the virtual
# machine, as root.
set -eux
cd "$(dirname "$0")"
export DEBIAN_FRONTEND=noninteractive

# These are the steps of the runbook, up to the ones in firstboot.sh.
sed -i 's/^Components: main$/Components: main contrib/' /etc/apt/sources.list.d/*.sources
apt-get update
apt-get dist-upgrade -y
apt-get install -y "linux-headers-$(dpkg --print-architecture)"
apt-get install -y -t trixie-backports zfs-dkms zfsutils-linux
apt-get install -y nftables ethtool iproute2 procps openssl
install magnolia-signer /usr/local/bin/
install lockdown.sh check.sh /usr/local/sbin/
cp -r etc/. /etc/
systemd-sysusers
install -d /etc/magnolia-signer
install -d -m 750 -g magnolia-signer /etc/magnolia-signer/keys
update-grub
update-initramfs -u
systemctl enable magnolia-signer.service magnolia-signer-check.timer

install -m 644 client.pem /etc/magnolia-signer/client.pem
echo 'SIGNER_ADDR=10.0.2.15/24' > /etc/magnolia-signer/env
install firstboot.sh /usr/local/sbin/
cat > /etc/systemd/system/firstboot.service <<'U'
[Unit]
Description=Create the state and the keys of the signer
ConditionPathExists=!/etc/magnolia-signer/created
After=zfs.target
Before=magnolia-signer.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/firstboot.sh
StandardOutput=journal+console

[Install]
RequiredBy=magnolia-signer.service
U
systemctl enable firstboot.service

# The only network card is the one that belongs to the signer.
systemctl mask systemd-networkd-wait-online.service
touch /etc/cloud/cloud-init.disabled

# Let root in on the console. Don't send the log of the signer there: the console
# is slow, and the signer would block on it.
mkdir -p /etc/systemd/system/serial-getty@.service.d
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200 - $TERM\n' \
	> /etc/systemd/system/serial-getty@.service.d/autologin.conf
apt-get clean
