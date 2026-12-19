#!/usr/bin/env bash
# Build bootable UEFI disk images (raw GPT FAT32 ESP + VMware Workstation VMDK)
# containing blog_hv's transparent Type-1 AMD-V UEFI hypervisor (\EFI\BOOT\BOOTX64.EFI).

set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"
exec cargo run --bin mk-uefi-disk -- "$@"
