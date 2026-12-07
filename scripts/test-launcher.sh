#!/usr/bin/env bash
# Builds the skill binaries, then checks the launcher runs the right one,
# maps every supported uname to the right binary, and fails clearly (exit 3)
# when the binary for this OS/arch is missing or can't be made executable.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
launcher="$repo/skill/rsa-scan/scripts/run.sh"
bin="$repo/skill/rsa-scan/bin"
fail() { echo "FAIL: $*" >&2; exit 1; }

bash "$repo/scripts/build.sh"

out="$(bash "$launcher" version)" || fail "run.sh version failed"
case "$out" in
  "rsa-scan "*) echo "ok: run.sh version -> $out" ;;
  *) fail "run.sh version printed '$out', want 'rsa-scan <version>'" ;;
esac

# uname mapping, with uname stubbed and stand-in binaries that print their name.
fake="$(mktemp -d)"
cleanup_fake() { rm -rf "$fake"; }
mkdir -p "$fake/skill/scripts" "$fake/skill/bin" "$fake/stub"
cp "$launcher" "$fake/skill/scripts/run.sh"
cat > "$fake/stub/uname" <<'STUB'
#!/bin/sh
case "$1" in -s) echo "$FAKE_UNAME_S" ;; -m) echo "$FAKE_UNAME_M" ;; esac
STUB
chmod +x "$fake/stub/uname"
for name in darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64.exe windows-arm64.exe; do
  printf '#!/bin/sh\necho %s\n' "$name" > "$fake/skill/bin/rsa-scan-$name"
  chmod +x "$fake/skill/bin/rsa-scan-$name"
done
for case_ in \
  "Darwin x86_64 darwin-amd64" "Darwin arm64 darwin-arm64" \
  "Linux x86_64 linux-amd64" "Linux aarch64 linux-arm64" "Linux arm64 linux-arm64" \
  "MINGW64_NT-10.0-19045 x86_64 windows-amd64.exe" "MINGW64_NT-10.0-22631 aarch64 windows-arm64.exe" \
  "MSYS_NT-10.0-19045 amd64 windows-amd64.exe" "MSYS_NT-10.0-22631 arm64 windows-arm64.exe" \
  "CYGWIN_NT-10.0-19045 x86_64 windows-amd64.exe" "CYGWIN_NT-10.0-22631 aarch64 windows-arm64.exe"; do
  set -- $case_
  got="$(PATH="$fake/stub:$PATH" FAKE_UNAME_S="$1" FAKE_UNAME_M="$2" bash "$fake/skill/scripts/run.sh")" \
    || { rc=$?; cleanup_fake; fail "uname $1/$2: run.sh exited $rc"; }
  [ "$got" = "$3" ] || { cleanup_fake; fail "uname $1/$2 ran '$got', want '$3'"; }
  echo "ok: uname $1 $2 -> rsa-scan-$3"
done

# A binary that lost its executable bit is fixed with chmod +x ...
chmod -x "$fake/skill/bin/rsa-scan-linux-amd64"
got="$(PATH="$fake/stub:$PATH" FAKE_UNAME_S=Linux FAKE_UNAME_M=x86_64 bash "$fake/skill/scripts/run.sh")" \
  || { rc=$?; cleanup_fake; fail "non-executable binary: run.sh exited $rc"; }
[ "$got" = linux-amd64 ] || { cleanup_fake; fail "non-executable binary ran '$got'"; }
echo "ok: non-executable binary -> chmod +x and run"
# ... and when chmod fails, the launcher exits 3 with a clear message.
chmod -x "$fake/skill/bin/rsa-scan-linux-amd64"
printf '#!/bin/sh\nexit 1\n' > "$fake/stub/chmod"
/bin/chmod +x "$fake/stub/chmod"
set +e
msg="$(PATH="$fake/stub:$PATH" FAKE_UNAME_S=Linux FAKE_UNAME_M=x86_64 bash "$fake/skill/scripts/run.sh" 2>&1)"
code=$?
set -e
cleanup_fake
[ "$code" -eq 3 ] || fail "chmod failure: exit $code, want 3 ($msg)"
case "$msg" in
  *"is not executable and chmod +x failed"*) echo "ok: chmod failure -> exit 3: $msg" ;;
  *) fail "chmod failure message was '$msg'" ;;
esac

# Missing binary for this host.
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
