# rsa-scan

A read-only scanner and agent skill that inventories quantum-vulnerable
cryptography (RSA, elliptic-curve and Diffie-Hellman) in source code, on the
local machine and on TLS/SSH hosts you name, and reports it against NIST and
CNSA 2.0 deadlines.

[![Go 1.27](https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

## Why

On December 2, 2026, the NSA published *Immediate Actions to Push Toward
Post-Quantum* (PP-26-4956), which calls for an inventory of the algorithms
each system uses for key establishment, signatures and certificates. Under CNSA 2.0, new acquisitions for national security systems
must support the CNSA 2.0 algorithms from January 1, 2027, and the final NIST
IR 8547 (October 2026) deprecates all quantum-vulnerable public-key
cryptography after 2030 and disallows it after 2035. Key exchange matters
first: traffic recorded today can be decrypted once a large quantum computer
exists ("harvest now, decrypt later"). The rules, their sources and every
place they differ from earlier summaries are documented in
[docs/rules-sources.md](docs/rules-sources.md); the NSA documents' details
were taken from secondary sources that quote them, because the primary PDFs
blocked automated download.

## What it scans

| Surface | Flag | What is detected |
|---|---|---|
| **Code** | `--code <path>` | Source in Python, JavaScript/TypeScript, Go, Java/Kotlin, C#, Rust, C/C++, PHP, Ruby and Swift: RSA, ECDSA, ECDH, EdDSA, X25519, DH and DSA key generation, key agreement, signatures and RSA encryption, plus ML-KEM, ML-DSA and hybrid group names (so migrated code shows up as passing). Configuration: nginx, Apache and HAProxy curve and protocol lists, `sshd_config`/`ssh_config` (`KexAlgorithms`, `HostKey`, `HostKeyAlgorithms`), JWT algorithm settings, Terraform `tls_private_key` and AWS KMS key specs. Dependency manifests: crypto libraries in `go.mod`, `package.json`, Python requirements/`pyproject.toml`, Maven, Gradle, NuGet, Cargo, Gemfile and Composer. Certificates and keys: key-material files and PEM blocks embedded in any file. |
| **Local** | `--local`, `--local-path <path>` | SSH keys, `authorized_keys`, `known_hosts` and SSH config under `~/.ssh`; certificates, keys and web/SSH server configs in the usual system directories (Linux: `/etc/ssh`, `/etc/ssl`, `/etc/pki/tls`, `/etc/letsencrypt/archive`, `/etc/nginx`, `/etc/httpd`, `/etc/apache2`, `/etc/haproxy`; macOS: `/etc/ssh`, `/etc/ssl` and Homebrew nginx; Windows: `%ProgramData%\ssh`); OS certificate stores (macOS user and System keychains, system roots and code-signing identities through `/usr/bin/security`; Windows `CurrentUser\My`, `LocalMachine\My` and `CurrentUser\Root`; Linux system CA bundles); the key exchange this machine uses where no config sets it: OpenSSH's built-in client list and, when `sshd` is installed and its config sets no full `KexAlgorithms` list, the server's, plus OpenSSL's default TLS groups (on RHEL-family systems the crypto policy's lists instead); installed crypto library versions (`ssh -V`, `openssl version`, and dpkg or rpm on Linux), marked post-quantum capable where that is known; plus any paths you add. |
| **Live** | `--live <target>`, `--targets <file>` | **TLS:** whether the server accepts the hybrid X25519MLKEM768 and SecP384r1MLKEM1024 key exchanges (both are probed under every profile, so one CBOM renders under either), the classical key exchange it negotiates (ECDHE group or RSA key transport), whether it still accepts TLS 1.0/1.1, and every certificate in the chain (key algorithm and size, signature algorithm, subject, issuer, expiry). **SSH:** the server's offered key exchanges (`mlkem768x25519-sha256`, `sntrup761x25519-sha512` or the classical ones) and host-key algorithms, read from its KEXINIT; no login is attempted. |

Vendored and generated directories (`node_modules`, `vendor`, `dist`,
`build`, `target`, `.venv`, `venv`, `__pycache__`, `.terraform`, `Pods`) are
skipped unless you pass `--include-vendored`; `.git` and `rsa-scan-output`
are always skipped. Every skipped path is recorded in the coverage section
with a reason.

## Screenshots

The report for a synthetic demo inventory (no real hosts or paths; inputs in
[docs/demo](docs/demo)):

![Report overview: headline counts, deadline bars, baseline comparison and the findings table](docs/images/report-overview.png)

![A finding's detail panel: why it matters, classification, evidence, review note and location](docs/images/report-detail.png)

## Install

### As an agent skill (Claude Code)

The skill is the folder `skill/rsa-scan`: a `SKILL.md`, reference documents
and a launcher (`scripts/run.sh`) that picks the binary for the current OS
and architecture from `skill/rsa-scan/bin/`.

```sh
git clone https://github.com/umzcio/rsa-scan-skill.git
cd rsa-scan-skill
bash scripts/build.sh                  # builds all six binaries into skill/rsa-scan/bin/ (needs Go)
mkdir -p ~/.claude/skills
ln -s "$PWD/skill/rsa-scan" ~/.claude/skills/rsa-scan
```

Instead of building, you can place the release binaries (below) in
`skill/rsa-scan/bin/` under their release names. Other agents that load
skills in the same `SKILL.md` format can use the folder too; link it wherever
that agent looks for skills.

### Prebuilt binaries

Releases (once published) attach six binaries and a `SHA256SUMS` file to
the repository's Releases page: `rsa-scan-darwin-arm64`,
`rsa-scan-darwin-amd64`, `rsa-scan-linux-amd64`, `rsa-scan-linux-arm64`,
`rsa-scan-windows-amd64.exe` and `rsa-scan-windows-arm64.exe`. Each is a
self-contained binary with no runtime dependencies. Check the download
before running it:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing   # macOS
sha256sum -c SHA256SUMS --ignore-missing       # Linux
```

On Windows, compare the hash PowerShell prints with the binary's line in
`SHA256SUMS`:

```powershell
Get-FileHash .\rsa-scan-windows-amd64.exe -Algorithm SHA256
```

- **macOS:** signed with a Developer ID certificate and notarized by Apple.
  Bare binaries cannot carry a stapled ticket, so Gatekeeper checks the
  notarization online the first time the binary runs.
- **Windows:** not code-signed. Microsoft SmartScreen may warn on first run;
  choose "More info", then "Run anyway".
- **Linux:** not signed; rely on the checksums.

### From source

Requires Go 1.27 or newer (see `go.mod`).

```sh
CGO_ENABLED=0 go build -o rsa-scan ./cmd/rsa-scan
```

## Quick start

Try the report without scanning anything, using the synthetic demo inputs:

```sh
rsa-scan report docs/demo/demo.cbom.json \
  --review docs/demo/review.json \
  --baseline docs/demo/demo-baseline.cbom.json \
  -o demo-report.html
```

Scan a source tree. Without `-o`, the inventory goes to
`./rsa-scan-output/<date>/inventory.cbom.json`:

```sh
rsa-scan scan --code ./my-app -o out/inventory.cbom.json
```

Scan this machine (add `--local-path` for other key or certificate
locations; it implies `--local`):

```sh
rsa-scan scan --local -o out/local.cbom.json
rsa-scan scan --local-path /srv/certs -o out/local.cbom.json
```

Probe named hosts. A bare host means TLS on port 443; `host:22` or
`ssh://host` means SSH; `tls://host:port` forces TLS on another port:

```sh
rsa-scan scan --live www.example.com --live ssh://git.example.com -o out/live.cbom.json
rsa-scan scan --targets targets.txt -o out/live.cbom.json
```

A targets file holds one target per line; blank lines and `#` comments are
ignored:

```text
# web front ends
www.example.com
api.example.com:8443
ssh://git.example.com
```

Combine surfaces into one inventory (one machine per report), and judge it
against CNSA 2.0 instead of the default NIST profile:

```sh
rsa-scan scan --code ./my-app --local --live www.example.com \
  --profile cnsa2 -o out/inventory.cbom.json
```

Render the report. It defaults to `report.html` next to the CBOM; add a
review, a baseline from an earlier scan, or a different profile:

```sh
rsa-scan report out/inventory.cbom.json
rsa-scan report out/inventory.cbom.json --review out/review.json \
  --baseline old/inventory.cbom.json -o out/report.html
rsa-scan report out/inventory.cbom.json --profile general -o out/report-general.html
```

Print the active rules, deadlines and cited sources:

```sh
rsa-scan rules
rsa-scan rules --profile cnsa2
rsa-scan rules --json
```

`rsa-scan version` prints the version. Exit status is 0 on success, 1 on a
failure and 2 on a usage error.

**With an agent:** once the skill is installed, ask in plain words, for
example "scan ~/src/billing-service for quantum-vulnerable crypto" or "check
whether vpn.example.com and git.example.com support post-quantum key
exchange". The skill asks which surfaces and profile to use, confirms the
exact live target list and that you are authorized to scan it, runs the
scan, reviews the findings, renders the report and summarizes the top items
and coverage gaps. On request it drafts a migration plan; after you approve
it, it changes code on a new branch and writes runbooks (never executed) for
everything else.

## How it works

```text
scan  ->  CBOM  ->  review  ->  report  ->  plan
```

1. **Scan.** `rsa-scan scan` records raw findings (algorithm, key size or
   curve, use, location, who controls it, redacted evidence) and coverage in
   a CycloneDX CBOM. Finding IDs are derived from the finding's content, not
   scan order, so they are stable across runs.
2. **Review.** Pattern matching cannot see intent. The reviewer (the agent,
   or you) writes a `review.json` that marks false positives, adds findings
   the scanner cannot see (library defaults, a load balancer, a KMS), adjusts
   severity with a reason and records how long data must stay secret. The
   CBOM is never edited.
3. **Report.** `rsa-scan report` classifies every finding at render time
   from the CBOM, the embedded rules and the chosen profile, so the same CBOM
   can be re-rendered under the other profile or against a baseline. With
   `--baseline`, the report shows what was fixed, what is new and what is
   unchanged. A baseline finding counts as fixed only if this scan looked
   again where it was found; findings from a root, surface or target outside
   this scan (or skipped by it) are listed as "not rescanned", and the report
   shows the baseline's date and warns when the scopes differ.
4. **Plan.** The skill turns the reviewed report into a phased migration
   plan from its templates.

### Profiles

| | `general` (default) | `cnsa2` |
|---|---|---|
| Basis | NIST IR 8547 (final) | NSA CNSA 2.0 |
| Passes | Hybrids X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and sntrup761x25519; ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS; AES | ML-KEM-1024, ML-DSA-87, SecP384r1MLKEM1024, LMS, XMSS, AES-256 |
| Quantum-vulnerable algorithms (RSA, ECDSA, ECDH, EdDSA, X25519, DH, DSA) | Fail by 2030 (deprecated) and 2035 (disallowed), at any size | Fail by their CNSA 2.0 category's "exclusively use" year: signing and networking 2030; web, operating systems and other 2033. P-384/P-521 and RSA of 3072 bits or more carry a "CNSA 1.0 interim" note. |
| Weak today (MD5, SHA-1, RC4, 3DES, TLS below 1.2, MD5/SHA-1 certificate signatures, RSA under 2048 bits) | Fail by 2030; also by 2035 when the key is quantum-vulnerable too (RSA under 2048 bits, or an RSA or ECDSA certificate with an MD5/SHA-1 signature) | Fail by their category's year |

The CNSA 2.0 milestone of January 1, 2027 covers purchases, which a scan
cannot see, so the `cnsa2` report shows it as a procurement note rather than
counting findings against it.

### Severity

Severity comes from the rules file, highest first:

- **Critical:** quantum-vulnerable key exchange or encryption that you
  control (harvest-now-decrypt-later risk).
- **High:** weak today; long-lived quantum-vulnerable signatures that you
  control (certificate authorities, code signing, firmware).
- **Medium:** other quantum-vulnerable signatures, certificates and keys
  that you control; algorithms not acceptable under the active profile.
- **Low:** items a vendor or CA controls (capped at low), `known_hosts`
  entries, dependency and configuration mentions.
- **Info:** OS trust-store roots (grouped as vendor-controlled) and
  algorithms that pass.

A review can override a severity. A data lifetime of 10 years or more raises
a key-exchange finding one level.

### Coverage

A low finding count means nothing without knowing what was not examined, so
the report always shows coverage next to the totals. Each skipped file or
target carries one reason from a closed set: `excluded-dir`,
`type-not-claimed`, `unreadable`, `needs-elevation`, `encrypted`,
`too-large`, `binary`, `symlink`, `malformed`, `unreachable`, `refused`,
`timeout`, `match-limit`, `not-detectable-v1` and `not-testable-this-build`.

### One machine per report

A report covers the code, local files and live targets as seen from the one
machine the scan ran on. The CBOM records that machine's name, OS and
architecture; there is no merging of inventories across hosts in v1.

## Safety guarantees

- **Read-only.** The scanner writes only its output file. It never modifies
  keys, certificates, stores or configuration, and it never follows
  symlinks, neither while walking directories nor when writing its output:
  a symlink at the output path, or a symlinked folder on the way to it from
  the working directory, is refused.
- **Runs only system tools, and only to read versions and defaults.** The
  local scan runs `ssh -V`, `ssh -G -F none` (prints OpenSSH's compiled-in
  settings; it reads no config file and never connects), `sshd -V`,
  `sshd -T` (prints the server's settings; it starts no server and works
  only as root or administrator), `openssl version`,
  `dpkg-query` or `rpm -q`, and on macOS `/usr/bin/security`. Each comes
  from a fixed system path, never from `PATH`, and runs without a shell,
  with empty input and a 10-second timeout.
- **No private-key material in any output.** Only the public half of an
  unencrypted private key is read, to learn its algorithm and size; the CBOM, report and
  terminal output carry only the path, algorithm, size and public-key
  fingerprint. Evidence excerpts are redacted (PEM private-key blocks,
  password, passphrase, secret, API key and token values in the common
  assignment syntaxes, string literals on a crypto call's line other than
  the algorithm name the detector matched, long base64 strings, runs of
  numeric byte values), have control and invisible characters escaped, and
  are capped at 200 characters. A line whose string boundaries are unclear
  (raw or triple-quoted strings, a stray quote) is not shown: its evidence is
  the matched call and algorithm alone.
- **Bounded on hostile input.** The detectors get 30 seconds per file, list
  at most 100 findings of one kind per file and 200,000 per scanned root,
  and a failure in one file costs that file only. Each case is recorded in
  coverage (`timeout`, `match-limit`, `unreadable`).
- **Only named targets.** Live scans contact exactly the hosts given with
  `--live` or `--targets`, one at a time, with a 5-second timeout per
  handshake and at most eight TLS handshakes per target. There is no
  discovery, port sweeping or CIDR expansion.
- **Never elevates itself.** Paths that need root or administrator rights
  are listed in coverage as `needs-elevation`. The skill gives you the exact
  command to rerun elevated yourself; it never runs `sudo` or UAC.
- **Keeps earlier inventories.** `scan` refuses to overwrite an existing
  output file unless you pass `--force`, because an earlier CBOM is often
  the baseline for the next one.
- **Offline report.** The report is one self-contained HTML file with no
  network requests (no CDN, remote fonts or `fetch`). Its
  Content-Security-Policy allows only the page's own script, by hash.

## Output formats

- **CBOM:** CycloneDX 1.6 JSON. Each finding is a `cryptographic-asset`
  component with `cryptoProperties` and an evidence occurrence (path or
  `host:port`, and line); rsa-scan's own fields are carried as `rsa-scan:*` properties
  (surface, use, control, detector, evidence, algorithm, key size, curve and
  attributes), and the scan metadata (OS, architecture, profile, rules
  version, scope and coverage) as `rsa-scan:*` metadata properties.
- **HTML report:** severity counts, "fails by" deadline bars, baseline
  comparison, a filterable and searchable findings table with a detail panel
  per finding, coverage and the cited sources. Light and dark modes,
  keyboard accessible, print-friendly.
- **`review.json`:** the review sidecar; see
  [docs/review-format.md](docs/review-format.md).

### What the outputs contain — review before sharing

The CBOM, the report and the skill's `scan-command.txt` never hold key
material, but they do describe your systems: absolute paths (including your
home directory and user name), the host name, OS and architecture, the
hosts and ports you probed, certificate subjects, issuers, SANs and
fingerprints, code-signing identity labels, dependency versions, and up to
200 characters of redacted source or config text per finding. `rsa-scan`
writes them readable by your user only (mode 0600; an owner-only access
list on Windows) and creates the output folder the same way, so files the
skill adds there (`findings.txt`, `review.json`, the plan, runbooks) are
private too. Read them before you attach them to a ticket, commit them or
send them outside your team.

## Limitations

- The v1 TLS probe uses Go's `crypto/tls` client, so it cannot test
  finite-field DHE suites or SSLv3, and does not enumerate cipher suites.
  Each TLS target records this in coverage as `not-detectable-v1`.
- STARTTLS (SMTP, IMAP, LDAP and similar) is not supported; only direct TLS
  and SSH.
- Reading the Windows and Linux certificate stores is verified by
  compilation only until the test workflow in `.github/workflows` runs on
  Windows and Linux runners.
- macOS elevated rerun: manual verification pending. Run through `sudo`,
  the scanner reads the invoking user's login keychain (from `SUDO_USER`)
  for personal certificates and code-signing identities; this is covered by
  unit tests but has not yet been exercised under a real `sudo`.
- Code detection is pattern-based. It finds calls and settings, not data
  flow, and it reports matches in comments and test fixtures; the review
  step is what removes false positives and adds implicit cryptography.
- The NSA documents' details come from secondary sources that quote them
  (see [docs/rules-sources.md](docs/rules-sources.md)).
- One machine per report; inventories from several hosts are not merged.
- PKCS#12 (`.p12`/`.pfx`) files are not parsed; they are listed in coverage
  as `encrypted`.
- A report maps findings to published deadlines. It is not a compliance
  attestation.

## Roadmap

- STARTTLS support for mail and directory services.
- A raw-handshake TLS prober for finite-field DHE, SSLv3 and cipher-suite
  enumeration.
- Merging inventories from several hosts into one report.
- Fallback-group awareness in curve lists, so a classical group listed after
  a post-quantum hybrid is ranked as a fallback without a review entry.

## Development

```sh
go test ./...
go vet ./...
gofmt -l .
```

| Path | Contents |
|---|---|
| `cmd/rsa-scan` | The CLI: `scan`, `report`, `rules`, `version`. |
| `internal/finding` | The shared data model, stable finding IDs and evidence redaction. |
| `internal/code` | Source-tree walker and the source, configuration, dependency and key detectors. |
| `internal/keyparse` | Certificate and key parsing that returns algorithm, size and fingerprint, never key bytes. |
| `internal/local` | Local-machine scan: key and config directories and OS certificate stores. |
| `internal/live` | TLS and SSH probes of named targets. |
| `internal/rules` | The embedded `rules.json` (algorithms, deadlines, severity, sources) and classification. |
| `internal/cbom` | CycloneDX 1.6 CBOM reading and writing. |
| `internal/report` | Report model, review sidecar, baseline comparison and the HTML template. |
| `skill/rsa-scan` | The agent skill: `SKILL.md`, references and the launcher. |
| `docs` | Rules sources, the review format, screenshots, and the demo (`docs/demo`: synthetic source tree, generator, inputs and [regeneration steps](docs/demo/README.md)). |

`scripts/build.sh` cross-compiles the six binaries (`CGO_ENABLED=0`) into
`skill/rsa-scan/bin/`, unsigned, for development. `scripts/test-launcher.sh`
checks that the launcher picks the right binary.

### Release (maintainers)

```sh
bash scripts/release.sh --dry-run   # print the plan and build unsigned into a temp dir; signs nothing
bash scripts/release.sh             # sign, notarize and write dist/rsa-scan-<version>/
```

A real release refuses to run unless the working tree has no uncommitted
changes to tracked files and `HEAD` has an exact tag (`git tag vX.Y.Z`). It
needs the maintainer's Developer ID Application certificate in the keychain
(the script refuses a certificate from any other team) and a `notary`
notarytool keychain profile. To pin the certificate, copy
`.release.local.example` to `.release.local` (gitignored) and set its hash.
The macOS binaries are signed and notarized; `dist/` gets all six binaries
and a `SHA256SUMS` file. Publishing is a separate, manual step:

```sh
gh release create vX.Y.Z dist/rsa-scan-vX.Y.Z/*
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately through GitHub Security Advisories,
not in public issues. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
