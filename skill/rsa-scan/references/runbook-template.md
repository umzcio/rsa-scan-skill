# Runbook template

One runbook per `executable: runbook` plan item, written to
`<output dir>/runbooks/<plan item number>-<short-name>.md`. You write it; the
admin runs it. Never run any of its commands yourself, including "harmless"
checks against live hosts that weren't confirmed for scanning.

Write commands for the system's actual OS and software (the CBOM records the
scanning host's OS; ask about live hosts' software when it isn't evident from
the finding). If you don't know a version-specific detail, say what to check
rather than guessing.

```markdown
# Runbook <plan item>: <title>

- Findings: `<id>`, `<id>` — <surface> <path or host:port>, <algorithm> <size/curve>
- Target: <host / service / store>, owned by <team if known>
- Change window: <needed? restart required? expected impact>
- Status: not started

## Why

<One paragraph: which deadline it fails under the active profile and, for key
exchange, the harvest-now-decrypt-later exposure. No "is broken".>

## Prerequisites

- [ ] <software version that supports the change, e.g. OpenSSL ≥ 3.5 / OpenSSH ≥ 9.9>
- [ ] <backup of the file/config/key to be changed, with the command>
- [ ] <peers/clients that must support the new algorithm, and how to check>

## Steps

1. <command or console action>
   ```sh
   <exact command>
   ```
   Expected: <what success looks like>
2. …

## Verification

- <command that shows the new state, e.g. `openssl s_client -groups X25519MLKEM768 -connect host:443`>
- Rescan: `<run.sh path> scan <same flags as the original scan> -o rsa-scan-output/<YYYY-MM-DD>-<HHMM>/inventory.cbom.json`
  (a fresh folder; elevated if the original was),
  then `report <new CBOM> --baseline <old CBOM>`; the finding(s) above should be listed as fixed.

## Rollback

1. <restore the backup / re-enable the old setting>
2. <restart/reload command>
3. <check that clients reconnect>

## Notes

<Interop caveats, vendor tickets, who to tell.>
```

Private keys: a runbook may tell the admin to generate, rotate or revoke a key,
but never asks them to paste key material into the chat, and never `cat`s a key
file.
