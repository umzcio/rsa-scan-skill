# rsa-scan

A command-line tool that inventories quantum-vulnerable cryptography (RSA, ECC and
related algorithms) on a machine and in live TLS/SSH endpoints you name explicitly.
It is read-only and never emits private-key material.

## Build

```
CGO_ENABLED=0 go build -ldflags "-X main.Version=dev" -o rsa-scan ./cmd/rsa-scan
```

Requires Go 1.27 or newer. To cross-compile all six targets into `skill/rsa-scan/bin/`
(unsigned, for development):

```
bash scripts/build.sh
```

## Release

```
bash scripts/release.sh --dry-run   # print the plan and build unsigned; signs nothing
bash scripts/release.sh             # sign, notarize, write dist/rsa-scan-<version>/
```

A real release needs a clean tree, the Developer ID Application certificate of team
V2P99VF75Q in the keychain, and a `notary` notarytool keychain profile. To pin the
certificate, copy `.release.local.example` to `.release.local` (gitignored). The macOS
binaries are signed and notarized; bare binaries cannot be stapled, so Gatekeeper checks
the notarization ticket online on first run. `dist/` also gets a `SHA256SUMS` file.

## Install

Symlink the binary for your platform onto your PATH:

```
ln -s "$PWD/skill/rsa-scan/bin/rsa-scan-darwin-arm64" ~/.local/bin/rsa-scan
```

## Windows note

Windows binaries are not code-signed. Microsoft SmartScreen may warn when you first
run one: choose "More info", then "Run anyway".
