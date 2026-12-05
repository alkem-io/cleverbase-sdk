#!/usr/bin/env bash
set -euo pipefail

source_dir="$1"
output_dir="$2"
version="$3"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT
library="$work_dir/libcleverbase_ffi.a"
prefix="$source_dir/cleverbase-ffi-v$version-"

for archive in "$prefix"*.tar.gz; do
  platform="${archive#"$prefix"}"
  platform="${platform%.tar.gz}"
  tar -xOzf "$archive" lib/libcleverbase_ffi.a > "$library"
  # Rust's prebuilt std includes bitcode beside the linked machine code.
  case "$platform" in
    darwin-*) llvm-objcopy-18 -R __LLVM,__bitcode -R __LLVM,__cmdline "$library" ;;
    linux-*) llvm-objcopy-18 -R .llvmbc -R .llvmcmd "$library" ;;
    *) printf 'Unknown native release platform: %s\n' "$platform" >&2; exit 1 ;;
  esac
  "$(dirname "$0")/package-ffi-release.sh" "$version" "${platform%-*}" "${platform##*-}" "$library" "$output_dir"
done
