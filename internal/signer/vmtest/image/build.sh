#!/bin/bash
# Build an image of a virtual machine that runs the signer: a stock Debian stable,
# set up by image.sh, that makes new keys at the first boot.
#
#   build.sh arm64|amd64 OUTPUT-DIR
#
# Runs on Linux and macOS. Needs Go, QEMU, OpenSSL 3.5, curl, and network access.
# With hardware virtualization it takes about ten minutes, mostly for DKMS.
#
# The output directory will have run.sh, the disks, and the TLS certificate and key
# of the client.
set -euo pipefail
cd "$(dirname "$0")"
SIGNER=../../../../cmd/magnolia-signer
ARCH=$1 OUT=$2
case $ARCH in arm64|amd64) ;; *) echo "unknown architecture $ARCH"; exit 1;; esac
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
[ ! -e "$OUT/root.qcow2" ] || { echo "$OUT/root.qcow2 exists"; exit 1; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT

URL=https://cloud.debian.org/images/cloud/trixie/latest IMAGE=debian-13-generic-$ARCH.qcow2
CACHE=${CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/magnolia-signer-image}; mkdir -p "$CACHE"
curl -fsSL -o "$W/SHA512SUMS" "$URL/SHA512SUMS"
check() { (cd "$CACHE" && grep " $IMAGE\$" "$W/SHA512SUMS" | shasum -a 512 -c -); }
check || { curl -fL -C - --retry 10 -o "$CACHE/$IMAGE" "$URL/$IMAGE"; check; }

# The virtual machine gets the files on a FAT disk, along with the cloud-init
# configuration that runs image.sh.
mkdir "$W/signer" "$W/seed"
cp -R $SIGNER/deploy/{lockdown.sh,check.sh,etc} image.sh firstboot.sh "$W/signer/"
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -o "$W/signer/magnolia-signer" $SIGNER
# Go 1.27 servers don't list ML-DSA in signature_algorithms_cert, so curl wouldn't
# send them a certificate with an ML-DSA signature. See https://go.dev/issue/82536.
# Sign it with a temporary ECDSA key instead. The signer pins the certificate, so
# its signature doesn't matter.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=ca \
	-keyout "$W/ca-key.pem" -out "$W/ca.pem" 2>/dev/null
openssl req -x509 -newkey ml-dsa-44 -provparam ml-dsa.output_formats=seed-only -nodes -days 36500 -subj /CN=client \
	-CA "$W/ca.pem" -CAkey "$W/ca-key.pem" -keyout "$OUT/client-key.pem" -out "$OUT/client.pem" 2>/dev/null
cp "$OUT/client.pem" "$W/signer/"
COPYFILE_DISABLE=1 tar -C "$W/signer" -cf "$W/seed/signer.tar" .
echo 'instance-id: build' > "$W/seed/meta-data"
cat > "$W/seed/user-data" <<'C'
#cloud-config
runcmd:
  - [sh, -c, "exec >/dev/console 2>&1; mount -o ro /dev/disk/by-label/CIDATA /mnt && mkdir /root/signer && tar -xf /mnt/signer.tar -C /root/signer && /root/signer/image.sh && rm -r /root/signer && umount /mnt && echo BUILD SUCCEEDED; sync; poweroff"]
C

cp "$CACHE/$IMAGE" "$W/root.qcow2"
qemu-img resize -q "$W/root.qcow2" 8G
qemu-img create -q -f qcow2 "$OUT/state.qcow2" 1G
cp run.sh "$OUT/"; echo "$ARCH" > "$OUT/arch"
ROOT="driver=qcow2,discard=unmap,file.driver=file,file.filename=$W/root.qcow2" MEMORY=4G NETWORK=virtio-net-pci NETDEV=user \
	"$OUT/run.sh" -blockdev "driver=vvfat,node-name=seed,dir=$W/seed,label=CIDATA,read-only=on" \
	-device virtio-blk-pci,drive=seed < /dev/null 2>&1 | tee "$OUT/build.log"
grep -q "^BUILD SUCCEEDED" "$OUT/build.log" || { echo "build failed, see $OUT/build.log"; exit 1; }
qemu-img convert -c -O qcow2 "$W/root.qcow2" "$OUT/root.qcow2"
echo "built $OUT"
