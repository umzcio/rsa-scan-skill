# Algorithms and deadlines

What the rules judge and why, so you can explain a finding without guessing.
The binary is the authority: `run.sh rules` (or `rules --profile cnsa2`,
`rules --json`) prints the active rules version, every algorithm's verdict,
replacements and the cited sources. If this page and `rules` disagree, trust
`rules`.

Sources, honestly: NIST IR 8547 (final, Oct 2026; primary text) deprecates all quantum-vulnerable algorithms after 2030 and disallows them after 2035; the NSA documents' details (CNSA 2.0, PP-26-4956) come from secondary sources quoting them (see `docs/rules-sources.md` in the rsa-scan-skill repo).

## How to talk about it

- Never say the admin's RSA or elliptic-curve crypto "is broken". It isn't
  today, and the joint ONCD/NSA/CISA statement of 2 December 2026 says so.
  Speak of **deadlines** (NIST 2030/2035, CNSA 2.0 category dates) and of
  **harvest now, decrypt later**: traffic recorded today can be decrypted once
  a large quantum computer exists, so key exchange protecting long-lived data
  matters now.
- MD5, SHA-1, RC4, 3DES, RSA under 2048 bits and TLS below 1.2 may be called
  "weak today". They are a classical problem, separate from the quantum one.
- The report maps findings to published deadlines. It certifies nothing.

## Profiles

Ask once, at the start: "Are any of these national security systems, or bound
by CNSA 2.0?" Yes → `--profile cnsa2`. No or unsure → `general` (the default).
A report can be re-rendered under the other profile from the same CBOM
(`report --profile …`), so this choice is cheap to revisit.

### `general` (NIST IR 8547)

| Algorithm | Verdict | Fails by |
|---|---|---|
| RSA, ECDSA, EdDSA, DSA, ECDH, X25519, DH (any size or curve) | quantum vulnerable | 2030 (deprecated) and 2035 (disallowed) |
| MD5, SHA-1, 3DES, RC4, TLS 1.0/1.1 | weak today | 2030 (a floor, not a grace period) |
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, SNTRUP761X25519 (hybrids) | pass | — |
| ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS, AES | pass | — |

Federal agencies have earlier dates. High-value assets and high-impact
systems must adopt PQC for key establishment by 31 Dec 2030 and for
signatures by 31 Dec 2031 (EO 14412 / OMB M-26-15), and agencies generally
must support TLS 1.3 by 2 Jan 2030 (EO 14306 and OMB M-26-15). Mention them
only if the admin says a system is federal.

### `cnsa2` (NSA CNSA 2.0)

Passes: ML-KEM-1024, ML-DSA-87, LMS/XMSS (software and firmware signing),
SecP384r1MLKEM1024, AES-256, SHA-384/512.

Does not pass: everything quantum vulnerable; ML-KEM-512/768, ML-DSA-44/65,
X25519MLKEM768 and SLH-DSA (not in CNSA 2.0). ECDH/ECDSA on P-384/P-521 and RSA
≥ 3072 are CNSA 1.0: they do not pass, but carry the note "CNSA 1.0 interim —
allowed until <category year>".

Each finding maps to a CNSA 2.0 category from its detector; the category's
"exclusively use by" year is its failing year. Correct a wrong category with
`cnsaCategory` in `review.json`.

| Category | Covers | Fails by |
|---|---|---|
| `signing` | software and firmware signing | 2030 |
| `network` | VPNs, routers, SSH (`live.ssh.*`, `local.ssh.*`) | 2030 |
| `web` | web servers, browsers, cloud services (`live.tls.*`) | 2033 |
| `os` | operating systems (`local.truststore`) | 2033 |
| `other` | custom applications, niche and legacy equipment | 2033 |

The 1 January 2027 rule (new NSS acquisitions must support CNSA 2.0) is about
purchases, which a scan can't see. It appears as a procurement note, never as
a "fails by 2027" count.

## The NSA inventory flag (PP-26-4956, 2 Dec 2026)

The advisory asks owners to record which algorithms each system uses and flags
in particular DSA, elliptic curves other than P-384/P-521 for ECDH or ECDSA,
EdDSA and deprecated Diffie-Hellman groups. Findings in that list cite it. It
sets no new deadline ("immediately"); it restates the CNSA 2.0 milestones. For
hybrid key exchange it points to IETF RFC 10024.

## Severity (how the report ranks)

1. **Critical:** quantum-vulnerable key exchange or encryption you control
   (harvest-now-decrypt-later).
2. **High:** weak today; long-lived quantum-vulnerable signatures you control
   (CAs, code signing, firmware).
3. **Medium:** other quantum-vulnerable signatures, certificates and keys you
   control; algorithms that don't pass the profile.
4. **Low:** vendor- or CA-controlled items (capped), `known_hosts` entries,
   dependencies and configuration mentions.
5. **Info:** OS trust-store roots, and passing algorithms.

A `dataLifetimeYears` of 10 or more in `review.json` raises a key-exchange
finding one level (never past critical); an explicit `severity` wins.

## Replacements

- Key exchange: hybrid **X25519MLKEM768** in TLS 1.3 (`general`),
  **SecP384r1MLKEM1024** or ML-KEM-1024 (`cnsa2`); `mlkem768x25519-sha256` or
  `sntrup761x25519-sha512` for SSH (`general`).
- Signatures: **ML-DSA** (FIPS 204) or SLH-DSA (FIPS 205) under `general`;
  ML-DSA-87, or LMS/XMSS for software and firmware signing, under `cnsa2`.
- Weak-today items: replace now (SHA-256+, AES-GCM, RSA ≥ 2048 as a stopgap,
  TLS 1.2+ and preferably 1.3).
