# Review sidecar format

A review sidecar is a JSON file the reviewer (usually Claude, after reading the
code around each finding) writes next to a scan. `rsa-scan report --review
<file>` applies it: it can dismiss false positives, adjust severity, and add
findings the scanner cannot see. It never changes the scan file.

## Fields

- `version`: must be `1`.
- `findings`: map from finding ID (the `id` in the scan JSON) to a verdict.
  An ID that is not in the scan (or in `added`) is an error, and the report
  lists every unknown ID.
  - `status`: `"confirmed"`, `"false-positive"` or `""`. False positives are
    removed from the counts and listed separately.
  - `reason`: why, shown next to the row (especially for false positives).
  - `note`: free text shown with the row.
  - `severity`: one of `critical`, `high`, `medium`, `low`, `info`. Replaces
    the computed severity.
  - `dataLifetimeYears`: how long the protected data must stay secret. At 10 or
    more on a key-exchange finding the severity rises one level (never past
    critical), because recorded traffic can be decrypted later. An explicit
    `severity` wins over this raise. Ignored for other uses.
  - `cnsaCategory`: `web`, `network`, `signing`, `os` or `other`. Under the
    `cnsa2` profile this replaces the detector-derived category, and with it
    the failing year. Ignored under `general`.
- `added`: findings the scanner missed (implicit cryptography such as a
  library default, or infrastructure). Each needs `surface` (`code`, `local`
  or `live`), `path` and `algorithm`; `use`, `keySize`, `curve`, `line`,
  `evidence`, `attrs` and `control` (`you` default, `vendor`, `ca`) are
  optional. The detector is always set to `review.manual` and the ID is
  assigned on load, so it is stable for the same content and can be reviewed
  in `findings` too. Added findings have no baseline delta.

Unknown fields are rejected.

## Example

```json
{
  "version": 1,
  "findings": {
    "3f9c1a2b7d4e5f60": {
      "status": "false-positive",
      "reason": "Test fixture, never deployed"
    },
    "a81b22c9d0e1f345": {
      "status": "confirmed",
      "severity": "high",
      "dataLifetimeYears": 15,
      "note": "Archive traffic must stay confidential until 2041"
    },
    "0c5d6e7f8a9b1c2d": {
      "cnsaCategory": "network"
    }
  },
  "added": [
    {
      "surface": "code",
      "path": "svc/token.go",
      "line": 42,
      "algorithm": "RSA",
      "keySize": 2048,
      "use": "signature",
      "evidence": "JWT signed with RS256 through the library default"
    }
  ]
}
```
