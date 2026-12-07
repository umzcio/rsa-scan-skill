#!/usr/bin/env bash
# Builds the six rsa-scan binaries, signs and notarizes the macOS ones, and writes
# dist/rsa-scan-<version>/ with SHA256SUMS. The binaries are also left in
# skill/rsa-scan/bin/.
#
# Signing identity: RELEASE_IDENTITY (a 40-hex certificate hash) from the gitignored
# .release.local, or else the one Developer ID Application certificate of team
# V2P99VF75Q found in the keychain. Certificates from any other team are refused.
# Notarization uses the "notary" notarytool keychain profile. Bare binaries cannot be
# stapled; Gatekeeper checks the notarization ticket online on first run.
#
# --dry-run prints the plan, builds unsigned binaries into a temp directory and proves
# the notarization zip can be made; it never calls codesign, notarytool or security.
set -euo pipefail

readonly TEAM_ID="V2P99VF75Q"
readonly NOTARY_PROFILE="notary"
readonly CERT_KIND="Developer ID Application"
readonly SIGN_IDENTIFIER="com.zapps.rsa-scan"
readonly TARGETS=(darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64)
readonly EXPECTED=(rsa-scan-darwin-arm64 rsa-scan-darwin-amd64 rsa-scan-linux-amd64
  rsa-scan-linux-arm64 rsa-scan-windows-amd64.exe rsa-scan-windows-arm64.exe)

die() {
  echo "release: $*" >&2
  exit 1
}
step() { echo "==> $*"; }

usage() {
  cat <<'USAGE'
Usage: scripts/release.sh [--dry-run]

  --dry-run   Show the targets, version, team, notary profile, output directory and
              the commands a real release would run. Builds unsigned binaries into a
              temp directory (skill/rsa-scan/bin is untouched).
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

skill_bin="skill/rsa-scan/bin"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# ---- Version and tree checks ---------------------------------------------------

if ((dry_run)); then
  version="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
  if [[ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]]; then
    echo "warning: the working tree has uncommitted changes (a real release refuses this)" >&2
  fi
else
  git rev-parse --git-dir >/dev/null 2>&1 || die "not a git repository"
  status="$(git status --porcelain --untracked-files=no)" || die "git status failed"
  [[ -z $status ]] || die "commit or stash your changes first (the tree has modified tracked files)"
  version="$(git describe --tags --exact-match HEAD 2>/dev/null)" || die "HEAD must have an exact tag (git tag vX.Y.Z)"
fi
dist="dist/rsa-scan-$version"

bindir="$skill_bin"
((dry_run)) && bindir="$work/bin"
darwin_bins=("$bindir/rsa-scan-darwin-arm64" "$bindir/rsa-scan-darwin-amd64")

# make_zip stages both darwin binaries together and archives them (ditto takes one source).
make_zip() {
  local stage="$work/stage" b
  rm -rf "$stage"
  mkdir -p "$stage"
  for b in "${darwin_bins[@]}"; do cp "$b" "$stage/"; done
  rm -f "$1"
  ditto -c -k --norsrc --noextattr --noqtn "$stage" "$1"
}

# ---- Dry run -------------------------------------------------------------------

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
  for e in rsa-scan-darwin-arm64 rsa-scan-darwin-amd64; do
    echo "  codesign --sign '<identity for team $TEAM_ID>' --identifier $SIGN_IDENTIFIER --options runtime --timestamp --force $skill_bin/$e"
    echo "  codesign -dvv $skill_bin/$e   (must contain TeamIdentifier=$TEAM_ID)"
  done
  echo "  stage both darwin binaries in a temp dir; ditto -c -k --norsrc <stage> <zip>"
  echo "  xcrun notarytool submit <zip> --keychain-profile $NOTARY_PROFILE --wait --output-format json   (must be Accepted)"
  echo "  cp the six binaries to $dist/ ; (cd $dist && shasum -a 256 rsa-scan-* > SHA256SUMS)"
  step "Building unsigned binaries into a temp dir (no signing in a dry run)"
  RSA_SCAN_OUT_DIR="$bindir" bash scripts/build.sh
  step "Proving the notarization zip can be made"
  make_zip "$work/proof.zip"
  unzip -l "$work/proof.zip"
  echo "dry run complete: nothing was signed or notarized"
  exit 0
fi

# ---- Real release ----------------------------------------------------------------

for tool in git go codesign xcrun ditto security shasum plutil; do
  command -v "$tool" >/dev/null || die "$tool is missing"
done

# Only RELEASE_IDENTITY is read from .release.local (a 40-hex hash); the file is never sourced.
identity="${RELEASE_IDENTITY:-}"
if [[ -z $identity && -f .release.local ]]; then
  identity="$(sed -n 's/^RELEASE_IDENTITY="\{0,1\}\([0-9A-Fa-f]\{40\}\)"\{0,1\}[[:space:]]*$/\1/p' .release.local | head -n 1)"
  if [[ -z $identity ]] && grep -q 'RELEASE_IDENTITY' .release.local; then
    die "RELEASE_IDENTITY in .release.local must be a 40-character certificate hash"
  fi
fi
if [[ -n $identity ]]; then
  [[ $identity =~ ^[0-9A-Fa-f]{40}$ ]] || die "RELEASE_IDENTITY must be a 40-character certificate hash"
fi

all="$(security find-identity -v -p codesigning)"
if [[ -n $identity ]]; then
  match="$(grep -F "$identity" <<<"$all" || true)"
else
  match="$(grep -F "$CERT_KIND:" <<<"$all" | grep -F "($TEAM_ID)\"" || true)"
fi
[[ -n $match ]] || die "no valid signing identity found for team $TEAM_ID"
(($(grep -c . <<<"$match") == 1)) || die "more than one signing identity matches; set RELEASE_IDENTITY in .release.local"
[[ $match == *"$CERT_KIND:"* ]] || die "the identity is not a Developer ID Application certificate"
[[ $match == *"($TEAM_ID)\""* ]] || die "refusing to sign with a certificate from outside team $TEAM_ID"
# Signing by hash (the second field of the line) keeps names out of logs.
sign_id="$(awk '{print $2}' <<<"$match")"
echo "Signing with the team $TEAM_ID Developer ID certificate ($sign_id)"

step "Building $version"
bash scripts/build.sh
for e in "${EXPECTED[@]}"; do [[ -f $bindir/$e ]] || die "the build made no $bindir/$e"; done

step "Signing the macOS binaries"
for b in "${darwin_bins[@]}"; do
  codesign --sign "$sign_id" --identifier "$SIGN_IDENTIFIER" --options runtime --timestamp --force "$b"
  out="$(codesign -dvv "$b" 2>&1)" || die "codesign could not read $b"
  grep -qx "TeamIdentifier=$TEAM_ID" <<<"$out" || die "$b is not signed by team $TEAM_ID"
  codesign --verify --strict "$b" || die "$b's signature does not verify"
done

step "Notarizing with the \"$NOTARY_PROFILE\" profile"
zip="$work/rsa-scan-darwin.zip"
make_zip "$zip"
echo "waiting for Apple notarization..." >&2
rc=0
result="$(xcrun notarytool submit "$zip" --keychain-profile "$NOTARY_PROFILE" --wait --output-format json)" || rc=$?
nstatus="$(plutil -extract status raw -o - - <<<"$result" 2>/dev/null || true)"
nid="$(plutil -extract id raw -o - - <<<"$result" 2>/dev/null || true)"
if [[ $nstatus != "Accepted" ]]; then
  if [[ -n $nid ]]; then
    xcrun notarytool log "$nid" --keychain-profile "$NOTARY_PROFILE" || true
  fi
  die "notarization ended as \"${nstatus:-unknown}\" (exit $rc), submission id: ${nid:-none}"
fi

step "Writing $dist"
rm -rf "$dist"
mkdir -p "$dist"
for e in "${EXPECTED[@]}"; do cp "$bindir/$e" "$dist/"; done
(cd "$dist" && shasum -a 256 "${EXPECTED[@]}" >SHA256SUMS)
ls -l "$dist"
step "Done"
