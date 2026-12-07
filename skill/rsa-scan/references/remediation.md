# Remediation rules (code items)

These apply when you execute approved `executable: code-only` plan items.
They come from the quantum-safe skill's rules, adopted by the rsa-scan design.
The point of all of them: a migration that breaks interoperability or quietly
weakens security is worse than a late one.

## Before you start

- Work only on items the admin approved in `rsa-scan-plan.md`, in plan order.
- Create the branch `pqc/<YYYY-MM-DD>` (today's date) from the current branch.
  If the working tree is dirty, stop and ask; don't stash or commit someone
  else's work.
- Find and run the project's tests once before any change and record the
  result. If they already fail, tell the admin which ones; don't fix unrelated
  failures as part of this work.

## The rules

1. **Never hand-roll cryptography.** No custom KEMs, signatures, padding,
   key derivation or protocol framing. Use what the platform or a maintained
   library provides (Go `crypto/tls` and `crypto/mlkem`, OpenSSL ≥ 3.5, BoringSSL,
   AWS-LC, liboqs/oqs-provider, Bouncy Castle, the cloud KMS's own PQ key
   specs). If no maintained implementation exists for the stack, it's a
   `TODO(pqc)` (rule 4), not a project.
2. **Hybrid key exchange by default.** Prefer X25519MLKEM768 (or
   SecP384r1MLKEM1024 under `cnsa2`) over pure ML-KEM: it stays at least as
   strong as today's exchange if either half fails. In TLS this is usually a
   curve/group preference list change, e.g. putting `X25519MLKEM768` first.
3. **Keep classical fallback for peers that can't do PQ yet.** Add the hybrid
   group in front; don't remove X25519/P-256 from the list unless every peer
   is known to support the hybrid. Signatures: issue new keys or certs
   alongside the old ones and switch verifiers before signers.
4. **`TODO(pqc)` where the stack can't do it yet.** When the language,
   library or a peer has no PQ option, leave the code working and add a
   comment at the finding's line, in the file's own comment syntax (`//` in
   Go/JS/Java/C, `#` in Python, nginx, sshd, HAProxy, Terraform and YAML):
   `TODO(pqc): <what to switch to> when <library/version> supports it
   (rsa-scan <finding id>)`. That is a valid, complete outcome for the item.
5. **Never weaken tests or TLS verification.** Don't skip, delete or loosen
   tests to get green. Don't set `InsecureSkipVerify`, `verify=False`,
   `rejectUnauthorized: false`, `-k`, or lower minimum TLS versions. If a test
   fails because behaviour changed on purpose, update its expectation and say
   so in the commit message.
6. **Tests before and after each change.** Run the relevant tests before the
   edit and after it. A change whose tests fail after the edit is reverted,
   not committed; report it back to the admin.
7. **Small, reversible commits.** One plan item (or less) per commit. The
   message names the plan item and finding IDs, e.g.
   `pqc: prefer X25519MLKEM768 in api TLS config (rsa-scan 21ece6270ef4ad6c)`.
   Follow the repo's own commit conventions if it has them.
8. **Don't push.** Leave the branch local. The admin reviews, pushes and opens
   the pull request.
9. **Stay in code.** No changes to live systems, OS stores, installed keys or
   certificates, even if a code change "needs" one; write that part into a
   runbook.
10. **Never open private-key files** in the tree, even to "check" them. Work
    from the finding's algorithm and size. Rotating committed keys is a
    runbook item (and the key should be treated as exposed).

## Typical changes by finding

| Finding | Usual code change |
|---|---|
| TLS curve/group list without a PQ hybrid (nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Curves`, HAProxy `curves`, Go `CurvePreferences`) | Put `X25519MLKEM768` first, keep the classical groups after it. Note the TLS library version it needs (OpenSSL ≥ 3.5, Go ≥ 1.24). |
| `ssl_protocols`/`MinVersion` allowing TLS 1.0/1.1 | Raise the floor to TLS 1.2; prefer 1.3. |
| sshd/ssh `KexAlgorithms` without PQ | Prepend `mlkem768x25519-sha256,sntrup761x25519-sha512` (OpenSSH ≥ 9.9 / 9.0). |
| RSA/EC key generation in application code for key exchange or encryption | Switch to the library's hybrid or ML-KEM API if one exists; otherwise `TODO(pqc)`. |
| JWT RS*/ES*/PS*/EdDSA | Usually `TODO(pqc)` until the JOSE library ships ML-DSA; short-lived tokens are low priority. |
| Terraform/KMS RSA or EC key specs | Use the provider's PQ key spec if it exists; else `TODO(pqc)`. Applying it is a runbook item. |
| MD5/SHA-1 for security purposes | Replace with SHA-256 or better (check it isn't a non-security checksum first). |
| Dependency without PQ support | Note the version that adds it; upgrading is a plan item of its own with its own tests. |
