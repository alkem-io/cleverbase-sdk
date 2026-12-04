#!/usr/bin/env bash
set -euo pipefail

sections="$(mktemp)"
trap 'rm -f "$sections"' EXIT

for library in "$@"; do
  llvm-readobj-18 --sections "$library" > "$sections"
  if grep -m 1 -E \
      -e '^[[:space:]]*Name: (\.llvmbc[[:space:]]|\.llvmcmd[[:space:]]|\.gnu\.(debug)?lto_|\.llvm\.lto)' \
      -e '^[[:space:]]*(Name|Segment): (__LLVM|__GNU_LTO)[[:space:]]' "$sections"; then
    printf 'Release archive contains an LTO section: %s\n' "$library" >&2
    exit 1
  fi
done
