# rsa-scan

A command-line tool that inventories quantum-vulnerable cryptography (RSA, ECC and
related algorithms) on a machine and in live TLS/SSH endpoints you name explicitly.
It is read-only and never emits private-key material.

## Build

```
CGO_ENABLED=0 go build -ldflags "-X main.Version=dev" -o rsa-scan ./cmd/rsa-scan
```

Requires Go 1.27 or newer.

## Windows note

Windows binaries are not code-signed. Microsoft SmartScreen may warn when you first
run one: choose "More info", then "Run anyway".
