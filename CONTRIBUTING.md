# Contributing to rsa-scan

Thank you for helping. Issues and pull requests are welcome; for anything
larger than a small fix, please open an issue first to agree on the
approach. Report security problems privately as described in
[SECURITY.md](SECURITY.md), not in issues.

## Ground rules

- **American English** everywhere: code, comments, documentation, report and
  CLI text, commit messages ("normalize", "behavior", "color", "license").
- **Test first.** Write a failing test, see it fail for the expected reason,
  then make it pass. Detector changes need fixtures for both what must match
  and what must not.
- **Keep the build clean.** Before you push, run:

  ```sh
  gofmt -l .      # must print nothing
  go vet ./...
  go test ./...
  ```

  Builds use `CGO_ENABLED=0`. Dependencies are limited to the Go standard
  library, `golang.org/x/crypto` and `golang.org/x/sys`.
- **Rules are data.** Algorithms, deadlines, severities and replacements live
  in `internal/rules/rules.json`. Every change there must cite a published
  source in the file's `sources` list and be recorded in
  `docs/rules-sources.md`, with what was quoted and any difference from
  earlier guidance. Bump the rules version.
- **No hand-rolled cryptography.** rsa-scan observes and parses; it never
  implements cryptographic algorithms. Use the standard library and
  `golang.org/x/crypto`.
- **Never commit key material.** No real private keys, certificates from
  real systems, credentials or scan output from real machines. Tests
  generate throwaway keys and certificates at run time; documentation uses
  synthetic data (`example.com`, `example.org`, RFC 5737 addresses such as
  `192.0.2.10`).
- **Keep the safety guarantees.** The scanner stays read-only, never puts
  private-key bytes in any output, contacts only named live targets, never
  elevates itself, and records every skipped file or target in coverage with
  a reason from the closed set. The report stays one offline HTML file.
- **Wording.** Do not describe current RSA or elliptic-curve cryptography as
  "broken". Speak of deadlines and harvest-now-decrypt-later risk; MD5,
  SHA-1, RC4, 3DES, RSA under 2048 bits and TLS below 1.2 may be called
  "weak today".

## Pull requests

Keep each pull request focused, describe what changed and why, and include
the test that covers it. Contributions are accepted under the Apache License
2.0 (see [LICENSE](LICENSE)).
