# v1 acceptance results (code + local)

Part A of the end-to-end acceptance run. Part B (live hosts) is pending.

- Date: 2026-12-06
- Go: go1.27.4, darwin/arm64 (macOS 27.2)
- Scanner build: c10bc5d (rules 2026.12.1)
- Driven through the skill launcher (`skill/rsa-scan/scripts/run.sh`), following `skill/rsa-scan/SKILL.md`.
- `<out>` below is a scratch folder outside the repo.

## Checks

| Step | Result | Time |
|---|---|---|
| `go test ./...` | PASS (all packages) | cached |
| `go vet ./...` | clean | <1 s |
| CI | not run (no remote) | n/a |
| `bash scripts/build.sh` (6 targets) | OK | 1.5 s |
| `git clone --depth 1 https://github.com/certbot/certbot <out>/certbot` | OK | 1.4 s |
| scan (code + local, general) | OK | 1.9 s |
| report render | OK | 0.03 s |
| rescan into run2 | OK | 1.8 s |

## Commands

```sh
run.sh scan --code <out>/certbot --local --profile general -o <out>/run1/inventory.cbom.json
run.sh report <out>/run1/inventory.cbom.json                       # first render, no review
run.sh report <out>/run1/inventory.cbom.json --review <out>/run1/review.json
run.sh scan --code <out>/certbot --local --profile general -o <out>/run2/inventory.cbom.json
run.sh report <out>/run2/inventory.cbom.json --baseline <out>/run1/inventory.cbom.json --review <out>/run2/review.json
run.sh scan ... -o <out>/run1/inventory.cbom.json                  # overwrite check
```

The command was saved to `scan-command.txt` as SKILL.md says.

## Aggregate results (run1, before review)

- Findings: 538 (151 vendor-controlled). Files read: 782. Skipped: 519.
- Severity: critical 4, high 66, medium 91, low 217, info 160.
- By surface and severity:

| Surface | critical | high | medium | low | info |
|---|---|---|---|---|---|
| code | 4 | 37 | 54 | 7 | 9 |
| local | 0 | 29 | 37 | 210 | 151 |

- Fails by: 2030: 522, 2035: 517.
- Skip reasons: type-not-claimed 440, symlink 49, malformed 25, needs-elevation 4, excluded-dir 1.
  `needs-elevation` covers the `/etc/ssh` host keys, as expected.
- Review: `review.json` marked 3 test or example findings false positive and confirmed 1.
  The review render shows 535 findings, 3 false positives (critical 3, high 65, medium 90).

## Privacy checks

- `grep -c "PRIVATE KEY-----"`: inventory.cbom.json 26, report.html 1 (the report is a single line).
  This does not meet the brief's literal "expect 0". Every hit is the PEM header
  label stored as `evidence` by the `*.key.private-key` detectors (for example
  `-----BEGIN RSA PRIVATE KEY-----`), next to a SHA-256 fingerprint. No key
  body follows: a search for base64 key material (`MII` followed by 40 base64
  characters) gives 0 hits in both files. A stricter check is therefore the
  key-body search, not the header grep.
- Other `BEGIN` lines are `-----BEGIN CERTIFICATE-----` labels only.

## Baseline

run2 rendered with `--baseline run1`: fixed 0, new 0, unchanged 535 (plus 3 false positives).
Finding IDs are stable across runs.
Rerunning `scan -o <out>/run1/inventory.cbom.json` without `--force` exits 1
("output exists ... (use --force to overwrite)").

## Browser check

The run2 report was loaded in a headless browser from 127.0.0.1: 0 console
messages (no errors or warnings), 1 network request (the page itself, so 0
external), findings table populated (539 table rows including header rows),
coverage section present, baseline summary shows 0 new and 0 fixed. The
screenshot is kept outside the repo (`<out>/report-run2.png`).

## Notes and deviations

- Part A used the code and local surfaces only. No network host was contacted.
- The privacy grep deviates from the brief as described above.
- The first command in SKILL.md step 2 has the scanner print one summary line;
  the elevated rerun was not exercised in this run.
- macOS elevated rerun: manual verification pending. Under `sudo` the scanner
  reads the invoking user's login keychain (resolved from `SUDO_USER`) for
  personal certificates and code-signing identities; unit tests cover this
  through the injected `security` runner only.

## Part B: live hosts

Pending user-approved targets.
