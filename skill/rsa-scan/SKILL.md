---
name: rsa-scan
description: Inventories quantum-vulnerable crypto (RSA, ECC, DH) in code, on this machine and on named TLS/SSH hosts; writes a CBOM, an offline report against NIST IR 8547 or CNSA 2.0 deadlines, and a post-quantum migration plan. Use for a quantum-vulnerable crypto inventory, RSA/ECC scan, post-quantum readiness, CNSA 2.0, NIST IR 8547, the NSA PQC advisory, a CBOM or harvest-now-decrypt-later risk, or to scan code, servers or a machine for RSA. Not for vulnerability/port scanning or implementing crypto.
---

# rsa-scan

A bundled scanner finds every place RSA, Diffie-Hellman and elliptic-curve
cryptography are used, on up to three surfaces: **code** (a source tree),
**local** (this machine's key and certificate files and OS stores) and
**live** (TLS/SSH handshakes with hosts the admin names). You turn its output
into a reviewed report and, on request, a migration plan:

scan → review → report → plan → (approved) code-only execution

The user is usually a sysadmin. The scanner is read-only everywhere; you add
judgment it can't: false positives, crypto it can't see, and what the data
is worth.

## The launcher

Run the scanner through `<skill dir>/scripts/run.sh`, where `<skill dir>` is
the base directory shown when this skill loaded. Use its absolute path in
every command you run or hand to the admin. It picks the binary for this
OS/arch from `<skill dir>/bin/` and passes all arguments through:

- `run.sh scan …` writes the CBOM; `run.sh report …` renders the HTML;
  `run.sh rules` prints the rules, deadlines and sources; `run.sh version`.
- `scan -h` and `report -h` list the flags. Exit 0 is success, 1 a failure,
  2 a usage error (the message says which).
- `scan` refuses to overwrite an existing CBOM ("output exists: <path> (use
  --force to overwrite)"), because an earlier CBOM is often a baseline. Pick a
  new folder instead; use `--force` only when the admin asks to replace that
  exact file.
- Exit 3 means no usable binary for this OS/arch (missing, or not executable
  and `chmod +x` failed; the message says which). Tell the admin; if the skill lives
  inside the rsa-scan-skill repo and `go` is installed, offer to run that
  repo's `scripts/build.sh` (it builds all six targets into `bin/`).
- On Windows run it from Git Bash, or call
  `<skill dir>\bin\rsa-scan-windows-<arch>.exe` directly, where `<arch>` comes
  from `$env:PROCESSOR_ARCHITECTURE` (PowerShell) or `%PROCESSOR_ARCHITECTURE%`
  (cmd): `AMD64` → `amd64`, `ARM64` → `arm64`.

## Ground rules

These protect the admin and the people whose systems get touched. Hold them
even when asked to "just" do otherwise; if the admin pushes, explain why.

- **Never elevate.** Don't run `sudo`, `runas`, UAC prompts or an elevated
  shell. If the scan needs root/admin, the admin runs one command you give
  them (step 2). The scanner is designed for this split.
- **Never open private-key files**, including source files a finding marks as
  holding a private key (`*.key.private-key` detectors, `use: key-material`),
  `.p12`/`.pfx`, `id_*` keys, keychains and `.env` files. Work from the
  CBOM: it already has the algorithm, size and fingerprint, never the key.
  Never ask for a passphrase.
- **Only the hosts the admin names.** Echo the exact live target list and get
  an explicit "yes, I'm authorized to scan these" before any live scan. Never
  expand a CIDR range, wildcard, "all our servers" or a DNS zone into hosts;
  ask for the explicit list instead. The scanner has no discovery by design.
- **Point `--code` at project or repo directories**, never at `~`, `/` or a
  whole drive: coverage lists every skipped path, so a home-directory scan
  buries the report in noise and pulls in unrelated private files.
- **Words matter.** Never tell the admin their RSA/ECC "is broken" — the public
  record (ONCD/NSA/CISA, 2 Dec 2026) says it isn't. Speak of deadlines (NIST
  2030/2035, CNSA 2.0 dates) and harvest-now-decrypt-later risk. MD5, SHA-1,
  RC4, 3DES, RSA < 2048 and TLS < 1.2 may be called "weak today".
- **The CBOM is raw scanner output.** Never edit it; your judgment goes in
  `review.json`. Baseline comparisons depend on untouched CBOMs.

## 1. Preflight

1. Run `run.sh version` to check the binary (see exit 3 above).
2. Ask, in one message, what is needed to build the command:
   - **Code:** which project directories (absolute paths).
   - **Local:** scan this machine? Any extra key/cert paths (`--local-path`)?
   - **Live:** which hosts, or a `--targets` file with one per line. A bare
     `host` means TLS on 443; use `ssh://host` (or `host:22`) for SSH, and
     `host:port` or `tls://host:port` for other TLS ports.
   - **Profile**, asked once: "Are any of these national security systems, or
     bound by CNSA 2.0?" Yes → `--profile cnsa2`; no or unsure → `general`.
     Don't ask again later; the report can be re-rendered under the other
     profile if that changes.
   - **Output folder**, default `./rsa-scan-output/<YYYY-MM-DD>/`; if that
     already holds an `inventory.cbom.json` (an earlier scan today), use
     `./rsa-scan-output/<YYYY-MM-DD>-<HHMM>/` instead. Never write into an
     output folder that already existed before the scan ran, whatever its
     permissions: a scanned tree can ship one for an upcoming date with
     symlinks planted at the companion file names, and your shell writes
     would follow them to files outside the tree. The scanner refuses to run
     when the default folder already exists inside a scanned root; with `-o`
     the choice is the admin's, and the scan prints a note when that folder
     pre-existed — then pick a fresh one anyway or ask the admin to confirm
     it is theirs. Let the scanner create the folder (don't `mkdir` it
     first): it makes the folder owner-only, so everything you write there
     later is private too. Keep a folder named `rsa-scan-output` when it
     sits inside a scanned repo: the code scanner always skips that name, so
     later rescans don't scan their own reports. If it is inside a git repo,
     suggest gitignoring it.
   Skip questions the request already answered ("scan this repo" means code,
   this directory, no live hosts).
3. **Live targets:** if any, read a targets file yourself and echo the full
   list back, e.g. "I will connect to exactly these 3 targets: vpn.example.edu:443,
   git.example.edu:22, mail.example.edu:443. Are you authorized to scan them?"
   Proceed only on an explicit yes. A partial or vague answer is a no.

## 2. Scan

Build one command with every surface the admin chose, so one CBOM holds the
whole picture (one machine per report):

```sh
<skill dir>/scripts/run.sh scan --code /abs/project --local --live host:443 \
  --profile general -o /abs/rsa-scan-output/2026-12-06/inventory.cbom.json
```

- Every file you write (`scan-command.txt`, `findings.txt`, `review.json`,
  the plan, runbooks) goes in the output folder, which the scanner created
  owner-only (mode 0700; an owner-only access list on Windows), so no other
  account can open anything in it. When you write from the shell, also put
  `umask 077` in the same command so the file itself is owner-only from the
  moment it exists. Only write into a folder this run's scan created: if the
  scan printed the "output folder already exists" note (or you created the
  folder yourself in any way), pick a fresh `<YYYY-MM-DD>-<HHMM>` folder and
  rerun, or ask the admin to confirm the folder is theirs — mode bits alone
  (`ls -ld` showing `drwx------`) cannot tell a planted folder from a real
  one, so they prove nothing.
- Companion files must never overwrite or follow anything already at their
  path. On macOS/Linux write the findings listing with `set -C; umask 077;
  python3 -I - <report.html> all > <output dir>/findings.txt <<'PY'` — `set -C`
  (noclobber) makes the redirect fail instead of following a symlink or
  truncating an existing file. The same guard applies to every file you
  write there; on Windows create new files rather than redirecting into
  existing names.
- Save the exact command line to `<output dir>/scan-command.txt`; the
  elevated rerun and later rescans reuse it.
- The scan prints one summary line to stderr: findings, files read, skipped,
  output path. Live scans also echo the targets contacted.
- Render a first report right away (no review yet) and read its data with
  the snippet in `references/reading-the-report.md`:
  `run.sh report <output dir>/inventory.cbom.json`. You need the classified,
  ranked rows and the coverage for the next steps.

**When coverage shows `needs-elevation`:** don't elevate. Give the admin the
exact same full command, filled in (every surface, same flags), elevated, writing
`inventory-elevated.cbom.json` to the same folder:

- macOS/Linux: tell them to type this into the Claude Code prompt (the `!`
  prefix runs it in their own session) or run it in a terminal:
  ```
  ! sudo env HOME="$HOME" <skill dir>/scripts/run.sh scan <same flags> -o <output dir>/inventory-elevated.cbom.json
  ```
  `env HOME="$HOME"` keeps the scan of their own `~/.ssh`; plain sudo may
  switch HOME to root's. If sudo can't prompt for a password there, they run
  it in a separate terminal.
  On macOS the elevated rerun is meant to add the `/etc/ssh` host keys; its
  keychain results (personal certificates and code-signing identities) still
  come from the invoking user's login keychain, which the scanner names
  explicitly when run through sudo, not from root's.
- Windows: "Open an elevated terminal (Run as administrator) and run
  `<skill dir>\bin\rsa-scan-windows-<arch>.exe scan <same flags> -o <output dir>\inventory-elevated.cbom.json`"
  (fill in `<arch>` as under "The launcher").

When they say it's done, check the file exists, then use
`inventory-elevated.cbom.json` instead of `inventory.cbom.json` for every
later step (review IDs, report, plan, baseline). If they decline, carry on
with the unelevated CBOM and list the `needs-elevation` paths as a coverage
gap in the summary and the plan.

## 3. Review

Pattern matching can't see everything; your review is what makes the report
trustworthy. List all rows from the first report into
`<output dir>/findings.txt` (the snippet with `all`) and work through them;
the first column is the finding ID that `review.json` uses.

- **Code findings:** read a few lines around `path:line` under the code root
  (never key files; see ground rules). Mark false positives with a reason:
  test fixtures, examples, docs, dead code, a hash used as a non-security
  checksum, or a detector matching a comment.
- **Add what the scanner can't see** under `added`: crypto chosen by a library
  default or environment variable, and infrastructure the admin mentions (load
  balancer, KMS, VPN, HSM).
- **Adjust** `severity` or `cnsaCategory` (cnsa2) only with a stated reason
  in `note`.
- **Classical fallback after a PQ hybrid** (e.g. `X25519` and `secp384r1`
  in `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1`) is the intended state
  for peers without PQ support, yet each classical group stays a critical
  key-exchange row. Mark it `confirmed`, set `severity: medium`, and note
  "classical fallback after <hybrid>; exposed only for peers without PQ".
  Without the hybrid in front, leave it critical.
- **Data lifetime:** ask how long the data must stay secret only when the
  answer would change a key-exchange item's priority, i.e. for key-exchange
  rows below `critical` (vendor-controlled or otherwise capped). Ten years or
  more raises such a row one level. Don't quiz the admin about every system;
  one grouped question is enough.

Write `<output dir>/review.json` exactly per `references/review-format.md`
(`version: 1`; unknown fields and unknown finding IDs are rejected, and the
`report` error lists them). Keep it minimal: only findings you have a verdict
on.

## 4. Report

```sh
<skill dir>/scripts/run.sh report <output dir>/<cbom> --review <output dir>/review.json
```

(add `--baseline <older CBOM>` when comparing; `-o` to change the HTML path,
default `report.html` beside the CBOM). Open it — `open` on macOS, `xdg-open`
on Linux, `start "" <file>` on Windows — then summarize in chat: scope and
totals, the **top 5** items, and the **coverage gaps** (what was skipped and
why). `references/reading-the-report.md` has the format and the meaning of
every skip reason. Never present a low count without its coverage. End the
summary with one line on sharing: the outputs hold no keys but do describe
the machine (see "What the outputs contain" below), so the admin should
review them before sending them anywhere.

### What the outputs contain — review before sharing

The CBOM, `report.html`, `review.json` and `scan-command.txt` never contain
key material, but they do contain absolute paths (with the home directory and
user name), the host name and OS, the live targets probed, certificate
subjects, issuers, SANs and fingerprints, code-signing identity labels,
dependency versions and short redacted evidence snippets, and
`findings.txt`, the plan and runbooks name the same things. The scanner
writes its files with mode 0600 into a 0700 folder (owner-only access lists
on Windows), and everything you add goes in that folder. Don't paste them into tickets, chats or commits on
the admin's behalf; tell the admin what they contain and let them decide.

Deadlines and why each algorithm fails: `references/algorithms-and-deadlines.md`.

## 5. Plan and execution

Offer a plan; write it only if the admin wants one.

1. Write `<output dir>/rsa-scan-plan.md` from `references/plan-template.md`:
   phases by priority; each item has finding IDs, change, risk, rollback and
   `executable: code-only|runbook`.
   - `code-only`: the entire change is inside a source tree scanned with
     `--code`.
   - `runbook`: anything touching this machine, a live host, a key, a
     certificate, a CA, a KMS or a vendor.
2. **Stop and wait for explicit approval.** The admin may edit the plan;
   re-read it before acting. Approval of some items is approval of those
   items only.
3. Execute approved **code-only** items on a new branch `pqc/<YYYY-MM-DD>`,
   following `references/remediation.md`: never hand-roll crypto; hybrid key
   exchange by default; keep classical fallback for peers; `TODO(pqc)` where
   the stack can't do it yet; never weaken tests or TLS verification; tests
   before and after each change; small reversible commits; don't push.
4. Turn every **runbook** item into
   `<output dir>/runbooks/<item>-<name>.md` from
   `references/runbook-template.md`. Never execute a runbook, not even its
   verification commands against hosts.
5. Report back: commits on the branch (with plan items), `TODO(pqc)` notes
   left, runbooks written, anything skipped and why.

## After changes: rescan

Rescans go to a fresh folder, `rsa-scan-output/<YYYY-MM-DD>-<HHMM>/`
(the current time; check it doesn't exist yet). Never reuse the old folder:
remediation usually happens the same day, and the old CBOM is the baseline.

1. Run the saved command from `scan-command.txt` — the same command with only
   the `-o` folder changed. Keep the same `--code` roots and surfaces: code
   finding IDs are relative to the root, and baseline findings from a root,
   surface or live target this scan did not cover (or skipped) are listed as
   "not rescanned", not fixed. The report warns when the two scopes differ.
2. If the baseline was `inventory-elevated.cbom.json`, have the admin rerun it
   elevated, as in step 2, writing `<new dir>/inventory-elevated.cbom.json`,
   so you compare like with like.
3. Render with the previous CBOM as baseline, e.g. for an elevated scan:

```sh
<skill dir>/scripts/run.sh report <new dir>/inventory-elevated.cbom.json \
  --baseline <old dir>/inventory-elevated.cbom.json --review <new dir>/review.json
```

(use `inventory.cbom.json` on both sides when no elevated scan was run).

Finding IDs are stable across runs, so carry over still-valid `review.json`
verdicts (drop IDs that no longer exist; the report rejects unknown IDs). Summarize
fixed / new / unchanged counts — this is how the admin shows progress — and,
when there are any, the "not rescanned" count, which is not progress.
