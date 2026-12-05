#!/usr/bin/env bash
set -euo pipefail

source_archive="$1"
bundle="$(cd "$2" && pwd)"
platform="$3"
module=github.com/alkem-io/cleverbase-sdk/bindings/go
# Resolve the selected compiler before isolating the consumer's module cache.
go_root="$(go env GOROOT)"
export PATH="$go_root/bin:$PATH" GOTOOLCHAIN=local
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/remote" "$work/consumer"
tar -xf "$source_archive" -C "$work/remote"
version="v$(tr -d '[:space:]' < "$work/remote/SDK_VERSION")"
mkdir -p "$work/remote/bindings/go/lib"
cp -R "$bundle/." "$work/remote/bindings/go/lib/"
git -C "$work/remote" init -q
git -C "$work/remote" add .
git -C "$work/remote" -c user.email=ci@example.invalid -c user.name=CI commit -qm 'Go module fixture'
git -C "$work/remote" tag "bindings/go/$version"

cd "$work/consumer"
export GOMODCACHE="$work/modcache" GOPRIVATE="$module" GONOPROXY="$module" GOWORK=off GOFLAGS=-modcacherw CGO_ENABLED=1
export GIT_CONFIG_COUNT=1 GIT_ALLOW_PROTOCOL=file:https
export GIT_CONFIG_KEY_0="url.file://$work/remote.insteadOf"
export GIT_CONFIG_VALUE_0="https://github.com/alkem-io/cleverbase-sdk"
unset CGO_LDFLAGS CGO_LDFLAGS_ALLOW
go version
go mod init example.invalid/consumer
go get "$module@$version"
cat > main.go <<'EOF'
package main

import cleverbase "github.com/alkem-io/cleverbase-sdk/bindings/go"

func main() {
	if result, err := cleverbase.VerifyPDF([]byte("not a PDF")); err != nil ||
		result == nil || result.Integrity || len(result.Reasons) != 1 || result.Reasons[0] != "not_pdf" {
		panic("unexpected verdict from bundled Cleverbase library")
	}
}
EOF
cat > main_test.go <<'EOF'
package main

import "testing"

func TestBundledLibrary(t *testing.T) { main() }
EOF
tags=()
if [[ "$platform" == linux-musl-* ]]; then
  tags+=(-tags=musl)
fi
go build "${tags[@]}" .
go test "${tags[@]}" -v .
