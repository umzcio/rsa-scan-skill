#!/usr/bin/env bash
# Cross-compiles rsa-scan for every supported OS/arch into skill/rsa-scan/bin/
# (gitignored; RSA_SCAN_OUT_DIR overrides, and old rsa-scan-* files there are removed). Unsigned: for local development. Release signing is separate.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
out="${RSA_SCAN_OUT_DIR:-$repo/skill/rsa-scan/bin}"
version="$(git -C "$repo" describe --tags --always --dirty 2>/dev/null || echo dev)"

mkdir -p "$out"
rm -f "$out"/rsa-scan-*
cd "$repo"
for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  os="${target%/*}"
  arch="${target#*/}"
  ext=""
  [ "$os" = windows ] && ext=".exe"
  dest="$out/rsa-scan-$os-$arch$ext"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -trimpath -ldflags "-s -w -X main.Version=$version" -o "$dest" ./cmd/rsa-scan
  echo "built $dest"
done
