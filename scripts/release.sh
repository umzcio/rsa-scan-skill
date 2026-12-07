#!/usr/bin/env bash
# Builds the six rsa-scan binaries, signs and notarizes the macOS ones, and writes
# dist/rsa-scan-<version>/ with SHA256SUMS. The binaries are also left in
# skill/rsa-scan/bin/.
#
# Signing identity: RELEASE_IDENTITY from the gitignored .release.local, or else the
# one Developer ID Application certificate of team V2P99VF75Q found in the keychain.
# Certificates from any other team are refused. Notarization uses the "notary"
# notarytool keychain profile. Bare binaries cannot be stapled; Gatekeeper checks
# the notarization ticket online on first run.
#
# --dry-run prints the plan and builds unsigned binaries; it never calls codesign,
# notarytool or security.
set -euo pipefail

TEAM_ID="V2P99VF75Q"
NOTARY_PROFILE="notary"
TARGETS=(darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64)

die() {
  echo "release: $*" >&2
  exit 1
}
step() { echo "==> $*"; }

usage() {
  cat <<'USAGE'
Usage: scripts/release.sh [--dry-run]

  --dry-run   Show the targets, version, team, notary profile, output directory and
              the commands a real release would run. Builds unsigned binaries only.
  -h, --help  Show this help.
USAGE
}

dry_run=0
while (($#)); do
  case "$1" in
    --dry-run) dry_run=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

version="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
dist="dist/rsa-scan-$version"
bindir="skill/rsa-scan/bin"
dirty=0
[[ -z "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]] || dirty=1

if ((dirty)); then
  if ((dry_run)); then
    echo "warning: the working tree has uncommitted changes (a real release refuses this)" >&2
  else
    die "commit or stash your changes first (the tree has modified tracked files)"
  fi
fi

darwin_bins=("$bindir/rsa-scan-darwin-arm64" "$bindir/rsa-scan-darwin-amd64")
zip="$dist/rsa-scan-darwin-notarize.zip"

if ((dry_run)); then
  echo "rsa-scan release (dry run)"
  echo "version:        $version"
  echo "team:           $TEAM_ID"
  echo "notary profile: $NOTARY_PROFILE"
  echo "output dir:     $dist"
  echo "targets:"
  printf '  %s\n' "${TARGETS[@]}"
  echo "commands a real release would run:"
  echo "  bash scripts/build.sh"
  for b in "${darwin_bins[@]}"; do
    echo "  codesign --sign '<identity for team $TEAM_ID>' --options runtime --timestamp --force $b"
    echo "  codesign -dvv $b 2>&1 | grep -q 'TeamIdentifier=$TEAM_ID'"
  done
  echo "  ditto -c -k ${darwin_bins[*]} $zip"
  echo "  xcrun notarytool submit $zip --keychain-profile $NOTARY_PROFILE --wait"
  echo "  cp $bindir/rsa-scan-* $dist/"
  echo "  (cd $dist && shasum -a 256 rsa-scan-* > SHA256SUMS)"
  step "Building unsigned binaries (no signing in a dry run)"
  bash scripts/build.sh
  echo "dry run complete: nothing was signed or notarized"
  exit 0
fi

# ---- Real release ------------------------------------------------------------

for tool in git go codesign xcrun ditto security shasum; do
  command -v "$tool" >/dev/null || die "$tool is missing"
done

identity="${RELEASE_IDENTITY:-}"
if [[ -z $identity && -f .release.local ]]; then
  # shellcheck disable=SC1091
  source .release.local
  identity="${RELEASE_IDENTITY:-}"
fi

all="$(security find-identity -v -p codesigning)"
if [[ -n $identity ]]; then
  match="$(grep -F "$identity" <<<"$all" || true)"
else
  match="$(grep -F "Developer ID Application" <<<"$all" | grep -F "($TEAM_ID)" || true)"
fi
[[ -n $match ]] || die "no valid signing identity found for team $TEAM_ID"
(($(grep -c . <<<"$match") == 1)) || die "more than one signing identity matches; set RELEASE_IDENTITY in .release.local"
[[ $match == *"($TEAM_ID)"* ]] || die "refusing to sign with a certificate from outside team $TEAM_ID"
# The hash is the first field of a find-identity line; signing by hash keeps names out of logs.
sign_id="$(awk '{print $2}' <<<"$match")"
echo "Signing with the team $TEAM_ID Developer ID certificate ($sign_id)"

step "Building"
bash scripts/build.sh
rm -rf "$dist"
mkdir -p "$dist"

step "Signing the macOS binaries"
for b in "${darwin_bins[@]}"; do
  codesign --sign "$sign_id" --options runtime --timestamp --force "$b"
  codesign -dvv "$b" 2>&1 | grep -q "TeamIdentifier=$TEAM_ID" || die "$b is not signed by team $TEAM_ID"
  codesign --verify --strict "$b" || die "$b's signature does not verify"
done

step "Notarizing with the \"$NOTARY_PROFILE\" profile (this waits for Apple)"
ditto -c -k "${darwin_bins[@]}" "$zip"
result="$(xcrun notarytool submit "$zip" --keychain-profile "$NOTARY_PROFILE" --wait)" ||
  die "notarytool could not submit the archive (is \"$NOTARY_PROFILE\" a notarytool keychain profile?)"
echo "$result"
grep -Eq '^[[:space:]]*status:[[:space:]]*Accepted[[:space:]]*$' <<<"$result" || die "notarization was not accepted"
rm -f "$zip"

step "Writing $dist"
cp "$bindir"/rsa-scan-* "$dist/"
(cd "$dist" && shasum -a 256 rsa-scan-* >SHA256SUMS)
ls -l "$dist"
step "Done"
