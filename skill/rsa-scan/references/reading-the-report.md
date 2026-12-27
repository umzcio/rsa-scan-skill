# Reading the inventory and the report

## Files

| File | What it is |
|---|---|
| `inventory.cbom.json` | Raw scanner output, CycloneDX 1.6 CBOM. Never edit it: baselines compare CBOMs. |
| `inventory-elevated.cbom.json` | Same scan, run elevated by the admin. When it exists, it replaces `inventory.cbom.json` for everything that follows. |
| `review.json` | Your review sidecar (`references/review-format.md`). |
| `report.html` | Rendered report: one offline file, no network requests. |

`report` classifies at render time from the CBOM plus the built-in rules, so
the same CBOM can be re-rendered with a review, a baseline or the other
profile at any time.

## Getting the data into chat

The report embeds its full data model (findings already classified and sorted
critical-first, plus coverage) in `<script id="data" type="application/json">`.
Read it with this, rather than the HTML or the CBOM by hand (the second
argument is how many findings to list, or `all`). Keep the `-I`: without it
Python imports modules from the working directory first, which is usually
the repository being scanned, so a file there named `json.py` would run:

```sh
python3 -I - <report.html> 5 <<'PY'
import json, re, sys, collections
html = open(sys.argv[1], encoding="utf-8").read()
m = json.loads(re.search(r'<script id="data" type="application/json">(.*?)</script>', html, re.S).group(1))
n = len(m["rows"]) if sys.argv[2] == "all" else int(sys.argv[2])
# esc renders a model string as one line of visible text: control and format
# characters become \xNN / \uNNNN, so nothing scanned can add rows here or
# send escape sequences to a terminal. It covers CBOMs from older scanner
# versions and baselines, whatever they hold.
esc = lambda s: s.encode("unicode_escape").decode("ascii").replace("\\\\", "\\") if isinstance(s, str) else s
print("profile", m["profile"], "| counts", m["counts"], "| fails by", m["failsBy"], "| vendor", m["vendorCount"])
for r in m["rows"][:n]:
    loc = esc(r["path"]) + (":%d" % r["line"] if r.get("line") else "")
    size = esc(r.get("curve")) or r.get("keySize") or ""
    rv = r["review"].get("status") or ""
    print(f'{r["id"]}  {r["severity"]:8} {r["surface"]:5} {loc}  {r["algorithm"]} {size} {r["use"]} [{r["control"]}] {esc(r["detector"])} {rv} | {esc(r["evidence"])[:100]}')
delta = collections.Counter(r.get("delta") or "-" for r in m["rows"])
print("false positives:", len(m["falsePositives"]), "| since baseline:", f'fixed {len(m["fixed"] or [])}, not rescanned {len(m.get("notRescanned") or [])}, new {delta["new"]}, unchanged {delta["unchanged"]}' if m["hasBaseline"] else "n/a")
cov = m["scan"]["coverage"]
by = collections.defaultdict(list)
for s in cov["skipped"]:
    by[s["reason"]].append(esc(s["path"]))
print("coverage: files read", cov["filesRead"], "| targets ok", cov["targetsOK"])
for reason, paths in sorted(by.items()):
    print(f"  skipped {reason}: {len(paths)}  e.g. {', '.join(paths[:3])}")
PY
```

No `python3` (common on Windows)? Use PowerShell:
`$m = ([regex]::Match((Get-Content -Raw report.html), '(?s)<script id="data" type="application/json">(.*?)</script>').Groups[1].Value | ConvertFrom-Json)`,
then `$m.rows | Select-Object -First 5 id,severity,surface,path,line,algorithm,use`
and `$m.scan.coverage.skipped | Group-Object reason`.

For a large inventory, list `all` into a file in the output folder, with
`set -C; umask 077` in the same command so the file is owner-only from the
start and the redirect creates the file rather than following a symlink or
truncating anything already at the name (`set -C; umask 077; python3 -I -
<report.html> all > <output dir>/findings.txt <<'PY'` … `PY`), and read it
in parts rather than pasting hundreds of rows into chat.

Row fields: `id` (stable finding ID, the key in `review.json`), `surface`
(code/local/live), `path` (relative to the code root; absolute for local;
`host:port` for live; `store:<name>` for OS stores; `package:<name>` for
installed packages), `line`, `algorithm`,
`keySize`, `curve`, `use`, `control` (you/vendor/ca), `detector`, `evidence`
(already redacted), `attrs` (certificate subject, issuer, notAfter, …),
`severity`, `failsBy`, `replacement`, `note`, `cnsaCategory`, `review`, and
`delta` (new/unchanged, with a baseline). A row with an empty `algorithm`
(a dependency, an encrypted key, a code-signing identity whose certificate
could not be read) is inventory only: the report does not count it "to
migrate". With a baseline, `fixed` lists findings gone from places this scan
looked at again; `notRescanned` lists those from places it did not cover
(another root, surface or target, or a skipped path), which are not progress.

Detectors ending in `-default` (`local.config.ssh-default`, `sshd-default`,
`tls-default`) are the key exchange the machine uses wherever no config file
sets one: `attrs.source` says whether it comes from the program's built-in
list, the system crypto policy or (run as root or administrator) `sshd -T`,
`attrs.offered` holds the whole list (cut at 300 characters) and
`attrs.version` the program's version. `attrs.modifier` is an sshd_config
`KexAlgorithms` starting with `+`, `-` or `^`, which changes the defaults
rather than replacing them. Each OpenSSH or OpenSSL install found gets its
own rows (on Windows also the Win32-OpenSSH install under Program Files and
Git for Windows' ssh and openssl). A client counts its first algorithm;
a server counts as post-quantum when it offers any post-quantum algorithm.
The fix for a classical default is usually an OpenSSH or OpenSSL upgrade
(hybrid by default from OpenSSH 9.0 and OpenSSL 3.5), or one config line.
`local.dep.*` rows are installed crypto libraries, with `attrs.pqCapable`
where the version tells.

## Coverage: what was not looked at

A report with few findings means nothing without its coverage. Always say what
was skipped. Reasons are a closed set:

| Reason | Meaning | What to tell the admin |
|---|---|---|
| `needs-elevation` | Permission denied (e.g. `/etc/ssh` host keys, System keychain, LocalMachine store) | Give the elevated command (SKILL.md step 2). |
| `encrypted` | Encrypted key or PKCS#12; algorithm from the header only | Size unknown; fine for inventory. Don't ask for the passphrase. |
| `unreadable` | Other read error; at `tool:<path>`, a system tool that failed to run | Name the paths. |
| `excluded-dir` | `node_modules`, `vendor`, build output… skipped by default; local directories below the depth limit (detail "depth limit") | Offer `--include-vendored` if dependencies' own crypto matters; for depth-limited local directories, offer `--local-path <dir>`. |
| `type-not-claimed`, `binary`, `too-large`, `symlink` | Not a file type the scanner reads | Usually fine; mention counts only. |
| `malformed` | Looked like key/cert material but didn't parse | Name the paths. |
| `match-limit` | One file repeated the same kind of finding more than 100 times, or a scan passed 200,000 findings; the rest are not listed | Name the files: they hold more of the same than the report shows. |
| `unreachable`, `refused`, `timeout` | Live target not scanned; at `tool:<path>`, a system tool that did not answer within 10 seconds; at a file path, a file the detectors could not finish in 30 seconds | Check the host name/port, or that it's up. |
| `not-detectable-v1` | Something Go's TLS client can't test (e.g. finite-field DHE suites, SSLv3) | A known blind spot; another tool is needed if it matters. |
| `not-testable-this-build` | A probe this build can't run | Rebuild with a newer Go. |

## Summarizing in chat

After opening the report, give the admin, in this order:

1. One line of scope and totals: surfaces, profile, counts by severity,
   "fails by" counts, vendor-controlled count.
2. The **top 5** findings (the first five rows): severity, where
   (`path:line` or `host:port`), what (algorithm, size, use), and the
   replacement, one line each. Group identical items ("3 nginx vhosts prefer
   X25519 without a PQ hybrid") so five lines cover more ground.
3. **Coverage gaps:** every skip reason other than the routine ones, with
   counts and examples; say plainly what the totals do not include.
4. One line on what comes next (the plan).

## Opening the report

- macOS: `open <report.html>`
- Linux: `xdg-open <report.html>`
- Windows: `start "" "<report.html>"` (cmd), or `Start-Process <report.html>` (PowerShell)
