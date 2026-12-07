# Plan template

Write the plan to `rsa-scan-plan.md` in the scan's output folder. Group items
into phases by priority (critical first). Every item covers one or more finding
IDs from the report; every non-false-positive finding at medium or above should
be covered by some item, or listed under "Not planned" with a reason.

`executable` is `code-only` when the whole change is in a source tree you
scanned with `--code` (you may make it after approval, on the `pqc/<date>`
branch, under `references/remediation.md`). Anything touching the local
machine, a live host, a certificate, a key, a CA, a KMS or a vendor is
`runbook`: you write the runbook, the admin runs it.

```markdown
# rsa-scan remediation plan

- Scan: <path to CBOM> (<host>, <date>, profile <general|cnsa2>, rules <version>)
- Report: <path to report.html>
- Status: DRAFT — awaiting approval. Edit freely; nothing runs until you approve.

## Summary

<2–4 sentences: what dominates the inventory, which deadline matters most for
these systems, and what this plan changes first.>

## Phase 1: <name, e.g. "Key exchange protecting long-lived data">

### 1.1 <short title>

- Findings: `<id>`, `<id>` (<severity>, <surface> <path:line or host:port>)
- Change: <exactly what changes, in which file or system>
- Why: <deadline / harvest-now-decrypt-later reasoning, one or two lines>
- Risk: <what could break: peers without PQ support, library version, performance>
- Rollback: <how to undo: revert commit <branch>, restore config file, re-enable old group>
- Verification: <tests to run, or the rescan that should show the finding as fixed>
- executable: code-only | runbook
- Runbook: <runbooks/<file>.md, for runbook items>

### 1.2 …

## Phase 2: <e.g. "Long-lived signatures (CA, code signing)">

…

## Phase 3: <e.g. "Short-lived authentication and inventory-only items">

…

## Not planned

| Finding(s) | Reason |
|---|---|
| `<id>` | Vendor-controlled trust root; the OS vendor ships replacements. |

## After approval

1. Code items run on branch `pqc/<YYYY-MM-DD>`, one small commit each, tests
   before and after; the branch is not pushed.
2. Runbook items are written to `runbooks/` for the admin to run.
3. Rescan with the same command, changing only `-o` to a fresh folder
   `rsa-scan-output/<YYYY-MM-DD>-<HHMM>/` (never this scan's folder: its CBOM
   is the baseline), and render the report with
   `--baseline <this scan's CBOM>` to show what was fixed.
```
