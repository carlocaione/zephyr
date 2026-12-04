#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if (( $# != 3 )); then
	echo "Usage: $0 OPENSBI_FW_DYNAMIC_BIN XEN_BINARY ZEPHYR_BIN" >&2
	exit 2
fi
firmware=$1
xen=$2
guest=$3
config=$(dirname -- "$guest")/.config
for file in "$firmware" "$xen" "$guest" "$config"; do
	if [[ ! -s $file ]]; then
		echo "Missing or empty file: $file" >&2
		exit 1
	fi
done

ram_kib=$(sed -n 's/^CONFIG_SRAM_SIZE=//p' "$config")
if [[ ! $ram_kib =~ ^[1-9][0-9]*$ ]]; then
	echo "Cannot read CONFIG_SRAM_SIZE from $config" >&2
	exit 1
fi

# Load the boot module in host RAM. Xen relocates it to the guest's RAM base.
module_addr=90000000
module_size=$(stat -c %s -- "$guest")
dtb=$(mktemp)
trap 'rm -f -- "$dtb"' EXIT
machine=virt,aia=aplic-imsic,aia-guests=1
hardware=(-cpu rv64,svpbmt=on -m 2G -smp 1)
qemu-system-riscv64 -machine "$machine,dumpdtb=$dtb" "${hardware[@]}" -display none

domain=/chosen/zephyr
module=$domain/module@$module_addr
fdtput -ts "$dtb" /chosen xen,xen-bootargs "console=dtuart guest_loglvl=all"
fdtput -c "$dtb" "$domain"
fdtput -ts "$dtb" "$domain" compatible xen,domain
fdtput -ti "$dtb" "$domain" cpus 1
fdtput -ti "$dtb" "$domain" memory 0 "$ram_kib"
fdtput -ts "$dtb" "$domain" mmu-type riscv,sv39
fdtput -ti "$dtb" "$domain" '#address-cells' 2
fdtput -ti "$dtb" "$domain" '#size-cells' 2
fdtput -c "$dtb" "$module"
fdtput -ts "$dtb" "$module" compatible multiboot,kernel multiboot,module
fdtput -tx "$dtb" "$module" reg 0 "$module_addr" 0 "$(printf '%x' "$module_size")"

qemu-system-riscv64 -machine "$machine" "${hardware[@]}" -nographic -no-reboot \
	-bios "$firmware" -kernel "$xen" -dtb "$dtb" \
	-device "loader,file=${guest//,/,,},addr=0x$module_addr,force-raw=on"
