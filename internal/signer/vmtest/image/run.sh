#!/bin/bash
# Run the image in this directory. The arguments are passed to QEMU.
#
# The signer listens on https://127.0.0.1:8443, and only accepts client.pem. The
# first boot prints its public keys, on the lines with "SIGNER vkey".
#
# By default, the virtual machine can't connect to anything, and QEMU only forwards
# TCP connections to the signer. Set NETDEV to a different QEMU -netdev backend, such
# as tap or dgram, to exchange Ethernet frames with the card.
#
# The console is on the terminal, logged in as root. Press Ctrl-A X to exit.
set -euo pipefail
cd "$(dirname "$0")"
PORT=${PORT:-8443} MEMORY=${MEMORY:-1G} NETWORK=${NETWORK:-igb,mac=02:00:00:00:00:01}
ROOT=${ROOT:-driver=qcow2,file.driver=file,file.filename=root.qcow2}
STATE=${STATE:-driver=qcow2,file.driver=file,file.filename=state.qcow2}
ACCEL=(-accel tcg) CPU=max HOST=$(uname -m)
case $(cat arch) in
arm64)
	QEMU=(qemu-system-aarch64 -M virt,iommu=smmuv3)
	for f in "${FIRMWARE:-}" /usr/share/qemu-efi-aarch64/QEMU_EFI.fd edk2-aarch64-code.fd; do
		case $f in /*) [ -e "$f" ] || continue;; "") continue;; esac
		QEMU+=(-bios "$f"); break
	done
	HOST=${HOST/aarch64/arm64} NATIVE=arm64;;
amd64)
	QEMU=(qemu-system-x86_64 -M q35 -device intel-iommu)
	NATIVE=x86_64;;
esac
if [ "$HOST" = $NATIVE ]; then
	if [ "$(uname)" = Darwin ]; then ACCEL=(-accel hvf) CPU=host
	elif [ -w /dev/kvm ]; then ACCEL=(-accel kvm) CPU=host; fi
fi
NETDEV=${NETDEV:-user,restrict=on,hostfwd=tcp:127.0.0.1:$PORT-10.0.2.15:443}
exec "${QEMU[@]}" "${ACCEL[@]}" -cpu $CPU -smp 4 -m "$MEMORY" -nographic -no-reboot \
	-blockdev "node-name=root,$ROOT" -device virtio-blk-pci,drive=root,bootindex=0 \
	-blockdev "node-name=state,$STATE" -device virtio-blk-pci,drive=state,serial=state \
	-netdev "$NETDEV,id=net" -device "$NETWORK,netdev=net" "$@"
