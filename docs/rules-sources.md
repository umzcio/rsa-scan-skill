# Rules sources (rules v2026.12.1)

Retrieved 2026-12-06 while building `internal/rules/rules.json`. Each section
gives the source ID used in `rules.json`, what was quoted, and how the rules
use it. Where a source disagrees with the design spec
(`docs/superpowers/specs/2026-12-06-rsa-scan-design.md`), the source wins and
the difference is listed at the end of that section.

Retrieval status:

| ID | Retrieved from | Status |
|---|---|---|
| `nist-ir-8547` | NIST (primary PDF) | Primary text read in full. |
| `nsa-cnsa2-algorithms` | media.defense.gov | **Not fetched**: HTTP 403 to automated clients. Secondary sources used, marked below. |
| `nsa-cnsa2-faq` | media.defense.gov | **Not fetched**: HTTP 403. Secondary sources used, marked below. |
| `ietf-ntruprime-ssh` | IETF datatracker | **Not fetched**. Cited by name only, for the sntrup761x25519-sha512 SSH KEX definition. |
| `nsa-pp-26-4956` | media.defense.gov, nsa.gov | **Not fetched**: HTTP 403 on both. Verbatim excerpts taken from secondary sources that quote it, marked below. |

Re-check the three NSA documents by hand (a browser fetches them) before the
next rules release, and replace the secondary quotes with primary ones.

---

## `nist-ir-8547`: NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final)

- **Publisher:** NIST, Computer Security Division
- **Date:** October 2026 (final published 2026-10-27; initial public draft 2024-11-12)
- **URL:** https://doi.org/10.6028/NIST.IR.8547
  (PDF: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf; CSRC page:
  https://csrc.nist.gov/pubs/ir/8547/final)
- **Retrieved:** primary PDF, 2026-12-06.

Statements used (exact):

- Table 2, *Quantum-vulnerable digital signature algorithms*:
  - "ECDSA … ≥ 112 bits of classical security strength … Deprecated after 2030 / Disallowed after 2035"
  - "EdDSA … ≥ 128 bits of classical security strength … Deprecated after 2030 / Disallowed after 2035"
  - "RSA … ≥ 112 bits of classical security strength … Deprecated after 2030 / Disallowed after 2035"
- "NIST will instead deprecate all quantum-vulnerable digital signature
  algorithms after 2030 and disallow their use under NIST standards and
  guidelines after 2035."
- Table 4, *Quantum-vulnerable key-establishment schemes*: "Finite Field DH
  and MQV", "Elliptic Curve DH and MQV" and "RSA", each "≥ 112 bits of
  classical security strength", each "Deprecated after 2030 / Disallowed
  after 2035".
- "Similar to the transition for digital signature algorithms, NIST will
  deprecate all quantum-vulnerable cryptography after 2030 and disallow its
  use under NIST standards and guidelines after 2035."
- "in order to mitigate the risk of “harvest now, decrypt later” attacks on
  network communications, application-specific guidance, as described in
  Sec. 4.2, may require or recommend migration to quantum-resistant
  key-establishment schemes before the classical schemes are generally
  disallowed."
- "as long as at least one of the inputs to an approved composite (i.e.,
  hybrid) key-establishment technique comes from an approved
  key-establishment scheme, the combination can be FIPS 140-validated, even if
  other inputs are disallowed."
- "TLS 1.3 also provides a practical near-term path to quantum-resistant key
  establishment, including through hybrid key-exchange mechanisms that
  combine ML-KEM with classical algorithms."
- "NIST recommends using ML-KEM-768 as the default parameter set"
- Table 3 lists ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/HSS and XMSS as
  post-quantum signature algorithms; Table 5 lists ML-KEM-512/768/1024.
- Footnote 4: "The SHA-1 hash function is currently deprecated for all
  remaining technical applications and will be disallowed for use in
  FIPS-validated cryptographic modules after 2030."
- "NIST has a few symmetric cryptography standards at the 112-bit security
  level, which will be disallowed in 2030."
- "These systems must adopt post-quantum cryptography for key establishment by
  December 31, 2030, and for digital signatures by December 31, 2031." (high
  value assets and high impact federal systems, under EO 14412 / OMB M-26-15)
- "agencies are also required by Executive Order 14306 [EO14306] and OMB
  Memorandum M-26-15 to support TLS version 1.3 no later than January 2,
  2030."
- Deprecated "means that the algorithm and key length/strength may be used,
  but there is some security risk"; Disallowed "means that the algorithm, key
  length/strength, parameter set, or scheme is no longer allowed for the
  stated purpose."

How the rules use it (`general` profile):

- Every quantum-vulnerable public-key algorithm (RSA, ECDSA, EdDSA, ECDH,
  X25519, DH, DSA), at any size, fails by **2030** (deprecated) and **2035**
  (disallowed): `FailsBy = [2030, 2035]`.
- Hybrid X25519MLKEM768 and SecP384r1MLKEM1024, ML-KEM, ML-DSA and SLH-DSA
  pass.
- Classically weak items (MD5, SHA-1, RC4, 3DES, TLS < 1.2) fail by **2030**,
  the earliest NIST milestone (SHA-1 footnote; 112-bit symmetric disallowed in
  2030). They are already weak today, so the date is a floor, not a grace
  period.
- The EO 14412 dates (key establishment 31 Dec 2030, signatures 31 Dec 2031)
  apply only to federal high-value / high-impact systems. They are not
  encoded as `FailsBy` years; the report may mention them as a note.

Differences from spec:

1. **All strengths are deprecated after 2030, not only 112-bit.** The spec
   says "112-bit-security RSA/ECC is deprecated after 2030". That was the
   initial public draft (Nov 2024), whose tables read "112 bits of security
   strength … Deprecated after 2030 / Disallowed after 2035" and "≥ 128 bits of
   security strength … Disallowed after 2035". The final (Oct 2026) deprecates
   every strength after 2030. So ECDSA P-384, RSA-3072, Ed25519 etc. now fail
   by 2030 *and* 2035 under `general`; the brief's test row "ECDSA P-384 →
   FailsBy [2035]" is changed to `[2030, 2035]`.
2. The final adds EO 14412 / OMB M-26-15 federal dates (31 Dec 2030 key
   establishment, 31 Dec 2031 signatures) that the spec does not mention.
   Not encoded as years (see above).

---

## `nsa-cnsa2-algorithms`: NSA, Announcing the Commercial National Security Algorithm Suite 2.0

- **Publisher:** National Security Agency, Cybersecurity Advisory
- **Date:** 2022-09-07 (URL path date; later revisions not verified)
- **URL:** https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
- **Retrieved:** **not fetched** (HTTP 403). Content below is from
  **secondary sources**:
  - PostQuantum.com, "CNSA 2.0 complete guide",
    https://postquantum.com/cnsa-2-0/complete-guide/ (article dated 2026-05-14)
  - PostQuantum.com, "NSA CNSA 2.0 FAQ v2.1 update",
    https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/
  - Entrust, "NSA announces new Post-Quantum resistant algorithm Suite 2.0 and
    Transition Timetable" (Oct 2022),
    https://www.entrust.com/blog/2022/10/nsa-announces-new-post-quantum-resistant-algorithm-suite-2-0-and-transition-timetable

Statements used (exact quotes **of the secondary articles**, describing the
NSA advisory):

- "ML-KEM-1024 (FIPS 203), formerly CRYSTALS-Kyber, handles key establishment."
- "ML-DSA-87 (FIPS 204), formerly CRYSTALS-Dilithium, covers digital signatures."
- "AES-256" (FIPS 197) remains the symmetric block cipher; "SHA-384 or
  SHA-512" (FIPS 180-4) for hashing.
- LMS and XMSS "are stateful hash-based signature schemes approved exclusively
  for firmware and software signing"; "Only single-tree LMS and XMSS are
  allowed for software and firmware signing."
- "Lower parameter sets (ML-KEM-512 and ML-KEM-768) are not approved for NSS"
- "SLH-DSA (formerly SPHINCS+)" is the most significant exclusion"

How the rules use it (`cnsa2` profile): only ML-KEM-1024, ML-DSA-87,
SecP384r1MLKEM1024 (hybrid containing ML-KEM-1024), LMS, XMSS and AES-256
pass. ML-KEM-512/768, ML-DSA-44/65, X25519MLKEM768 and SLH-DSA do not pass.
ECDH/ECDSA on P-384/P-521 and RSA ≥ 3072 (CNSA 1.0) do not pass either; they
carry the note "CNSA 1.0 interim — allowed until <category year>" (controller
ruling R9).

Differences from spec:

1. **SLH-DSA is not a CNSA 2.0 algorithm.** The project's global constraints
   list SLH-DSA as passing under `cnsa2`; per the sources it does not.
   `rules.json` sets `cnsa2.pass = false` for SLH-DSA (it still passes under
   `general`; controller ruling R8). LMS/XMSS are the CNSA 2.0 hash-based
   signatures, for software/firmware signing; they are not yet in the finding
   package's canonical names, but `rules.json` has entries so they pass under
   both profiles if a finding ever carries them.

---

## `nsa-cnsa2-faq`: NSA, The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ

- **Publisher:** National Security Agency, Cybersecurity Information
- **Date:** v2.1, December 2024 (first issued 2022-09-07; an October 2026
  update was reported by one search result but could not be verified)
- **URL:** https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
- **Retrieved:** **not fetched** (HTTP 403). Content below is from the
  **secondary sources** listed under `nsa-cnsa2-algorithms`.

Per-category transition timeline (exact quotes **of PostQuantum.com**, which
says the dates come from the CNSA 2.0 advisory/FAQ v2.0 and "remain" in force):

| Category (`rules.json` id) | Support and prefer by | Exclusively use by |
|---|---|---|
| Software/firmware signing (`signing`) | "support and prefer CNSA 2.0 by 2025" | "exclusively use by 2030" |
| Web browsers/servers and cloud services (`web`) | "support and prefer by 2025" | "exclusively use by 2033" |
| Traditional networking equipment, VPNs, routers (`network`) | "support and prefer by 2026" | "exclusively use by 2030" |
| Operating systems (`os`) | "support and prefer by 2027" | "exclusively use by 2033" |
| Niche equipment (folded into `other`) | "support and prefer by 2030" | "exclusively use by 2033" |
| Custom applications and legacy equipment (`other`) | — | "update or replace by 2033" |

Other statements used (secondary):

- 1 January 2027: "All new acquisitions for NSS must support CNSA 2.0
  algorithms, unless an exception is explicitly noted." Encoded only as the
  `cnsa2.procurementNote`, never as a `FailsBy` year.
- Hybrid: "CNSA 2.0 algorithms must be present and preferred even in hybrid
  configurations." (article's summary of the FAQ, not verbatim NSA text).
  Used to pass SecP384r1MLKEM1024 (contains ML-KEM-1024) and fail
  X25519MLKEM768 (contains ML-KEM-768).

How the rules use it: under `cnsa2`, each finding maps to a category from its
detector ID (`live.tls.*` and web-server config such as nginx, Apache and
HAProxy → `web`; `live.ssh.*`, `local.ssh.*` (which includes keys found in
SSH directories), SSH and VPN/router config → `network`; code-signing/firmware
→ `signing`; `local.truststore` → `os`; everything else → `other`). Config
rules apply the same way to `code.config.*` and `local.config.*` findings. A finding that does not pass, or is quantum
vulnerable, fails by that category's "exclusively use by" year.

Differences from spec:

1. The spec says "Legacy equipment must be transitioned by 2030, and use must
   be exclusive by 2033." The category table is more specific: signing and
   networking are exclusive by **2030**; web, OS, niche and custom/legacy by
   **2033**. The rules use the per-category years.
2. **P-384/P-521 and RSA ≥ 3072 under `cnsa2`.** CNSA 2.0 itself lists no
   elliptic-curve or RSA algorithms; P-384/P-521 ECDH/ECDSA and RSA ≥ 3072
   are CNSA 1.0. The spec said P-384/P-521 pass under `cnsa2`. Per controller
   ruling R9 (CNSA 2.0 compliance needs the post-quantum algorithms), they
   have `Passes = false` and the note "CNSA 1.0 interim — allowed until
   <category year>", keep a normal quantum-vulnerable severity, and fail by
   their category's year. PP-26-4956 (below) does not flag them, so they do
   not carry that source.

---

## `nsa-pp-26-4956`: NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956)

- **Publisher:** National Security Agency, Cybersecurity Advisory
- **Date:** 2026-12-02 (press release date; the PDF's URL path is dated
  2026-12-01)
- **URL:** https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
  (press release: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- **Retrieved:** **not fetched** (HTTP 403). The advisory's own words below
  are taken from **secondary sources that quote it**:
  - Bruce Schneier, "NSA Urging Transition to Post-Quantum Cryptography",
    https://schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html
    (2026-12-03)
  - Cloud Security Alliance, "Urgency From Undisclosed Findings: The NSA's
    Immediate-PQC Advisory" (research note, 2026-12-03),
    https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/12/CSA_research_note_nsa_immediate_pqc_directive_private_disclosure_20261203-csa-styled-r2.pdf

Statements used (exact quotes of the advisory as reproduced by those sources):

- "Record which algorithms each system uses for key establishment,
  signatures, and certificates," "particularly checking for algorithms not
  approved in CNSA 2.0 or CNSA 1.0" "(e.g., DSA, elliptic curves other than
  P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups,
  pairing-based cryptography)."
- "If needing a hybrid key exchange, configure according to IETF RFC 10024
  specifications."
- Firmware signatures and hardware roots of trust "may be difficult to update
  throughout a device's operational lifetime".
- Secondary reports agree that the advisory sets no new deadline and restates
  the CNSA 2.0 milestones (CSA note: "The NSA advisory sets no new deadline
  beyond "immediately" and "now"").

How the rules use it: EdDSA, DSA, finite-field DH, X25519, and ECDH/ECDSA on
any curve other than P-384/P-521 carry this source ID in `Sources` (an
inventory flag). It adds no `FailsBy` year. The long-lived-signature severity
(code signing, firmware, CA) follows its firmware/root-of-trust warning.

Differences from spec:

1. The spec's summary matches the quoted flag list. RSA is not on the list;
   the rules do not attach this source to RSA findings.
2. The advisory adds no new year, so no `FailsBy` value comes from it.

---

## `ietf-ntruprime-ssh`: IETF draft-josefsson-ntruprime-ssh

- **Used by:** the `SNTRUP761X25519` rule (OpenSSH `sntrup761x25519-sha512` and
  `sntrup761x25519-sha512@openssh.com` key exchange).
- **Retrieved:** not fetched; only the algorithm's existence and definition
  are relied on. The general-profile pass reflects that it is a hybrid with
  X25519; the cnsa2 verdict (fail: not ML-KEM-1024) rests on
  `nsa-cnsa2-algorithms`, which is also cited. The schema has no per-profile
  source list, so both are cited on the rule.
