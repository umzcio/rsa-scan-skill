#!/usr/bin/env bash
# Builds the skill binaries, then checks the launcher runs the right one and
# fails clearly (exit 3) when the binary for this OS/arch is missing.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
launcher="$repo/skill/rsa-scan/scripts/run.sh"
bin="$repo/skill/rsa-scan/bin"
fail() { echo "FAIL: $*" >&2; exit 1; }

bash "$repo/scripts/build.sh"

out="$(bash "$launcher" version)" || fail "run.sh version exited $?"
case "$out" in
  "rsa-scan "*) echo "ok: run.sh version -> $out" ;;
  *) fail "run.sh version printed '$out', want 'rsa-scan <version>'" ;;
esac

stash="$(mktemp -d)"
mv "$bin" "$stash/bin"
trap 'mv "$stash/bin" "$bin"; rmdir "$stash"' EXIT

set +e
msg="$(bash "$launcher" version 2>&1)"
code=$?
set -e
[ "$code" -eq 3 ] || fail "missing binary: exit $code, want 3"
case "$msg" in
  "rsa-scan binary not found for "*"; run scripts/build.sh in the rsa-scan-skill repo") echo "ok: missing binary -> exit 3: $msg" ;;
  *) fail "missing binary message was '$msg'" ;;
esac

echo "PASS"
