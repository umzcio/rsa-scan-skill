#!/usr/bin/env bash
# Runs the rsa-scan binary built for this OS/arch, passing all arguments on.
# On Windows, run it from Git Bash (MINGW/MSYS) or Cygwin.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"

case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  MINGW*|MSYS*|CYGWIN*) os=windows ;;
  *) os="$(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) arch="$(uname -m)" ;;
esac
ext=""
[ "$os" = windows ] && ext=".exe"

bin="$here/../bin/rsa-scan-$os-$arch$ext"
if [ ! -f "$bin" ]; then
  echo "rsa-scan binary not found for $os/$arch; run scripts/build.sh in the rsa-scan-skill repo" >&2
  exit 3
fi
if [ ! -x "$bin" ] && ! chmod +x "$bin" 2>/dev/null; then
  echo "rsa-scan binary $bin is not executable and chmod +x failed; fix its permissions or run scripts/build.sh in the rsa-scan-skill repo" >&2
  exit 3
fi
exec "$bin" "$@"
