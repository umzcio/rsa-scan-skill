# Security policy

## Supported versions

Only the latest release receives security fixes. If you build from source,
use the latest commit on the default branch.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories:
on the repository's **Security** tab, choose **Report a vulnerability**. Do
not open a public issue, pull request or discussion for a suspected
vulnerability. (Maintainers: this needs private vulnerability reporting
enabled under Settings → Code security.)

Include what you found, the version (`rsa-scan version`) and platform, and
the steps or input needed to reproduce it. Use synthetic keys and hosts in
any example; never send real private keys, credentials or scan output from
systems you do not want to disclose. You will get an acknowledgment, and the
fix and advisory will be coordinated with you before anything is published.

## Scope

In scope, for example:

- Private-key material, passphrases or other secrets reaching any output
  (CBOM, HTML report, terminal output).
- The scanner writing anywhere other than its output path, or modifying any
  key, certificate, store or configuration.
- Live scans contacting anything other than the targets given with `--live`
  or `--targets`.
- Script execution, network requests or data exfiltration from a rendered
  report, including through crafted scan or review input.
- Weaknesses in the release process, such as binaries signed outside the
  maintainer's team.

Out of scope:

- Detection gaps and false positives: please open a normal issue (with
  synthetic examples).
- The security of the algorithms rsa-scan reports on, and the deadlines in
  the rules, which come from published guidance (see
  `docs/rules-sources.md`).
- Problems that need an attacker who can already modify the binary, the
  rules file or the machine being scanned.
