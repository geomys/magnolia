#!/bin/sh
# Create the ZFS dataset, the database, the keys, and the TLS certificate of the
# signer, and print what the client needs.
set -eu
cd /etc/magnolia-signer
zpool create -o ashift=12 -O mountpoint=none tank /dev/disk/by-id/virtio-state
zfs create -o mountpoint=/var/lib/magnolia-signer tank/signer
chown magnolia-signer: /var/lib/magnolia-signer

runuser -u magnolia-signer -- magnolia-signer create -db /var/lib/magnolia-signer/signer.db
create_key() {
	name=$1; shift
	vkey=$(magnolia-signer create-key -name "signer.test/$name" -out "keys/$name.pem" "$@")
	echo "SIGNER vkey $vkey"
}
create_key issuance -origin example.com/issuance -crl
create_key evidence -origin example.com/evidence
create_key mirror -any-origin
chown magnolia-signer keys/*.pem
openssl req -x509 -newkey ml-dsa-44 -provparam ml-dsa.output_formats=seed-only -nodes -days 36500 -subj /CN=signer \
	-keyout key.pem -out cert.pem 2>/dev/null
echo "SIGNER cert $(openssl x509 -in cert.pem -outform DER | base64 -w 0)"
touch created
sync
