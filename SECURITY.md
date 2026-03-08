# Security Policy — restore-prove

## What needs protecting

`restore-prove` executes backup restore verifications in an ephemeral sandbox, hashes restored artifacts with SHA-256, signs the resulting proof manifest with Ed25519, and produces compliance certificates.

- **Assets at risk:** Ed25519 signing private keys, backup archive contents, host filesystem outside the ephemeral sandbox, and integrity of compliance certificates.
- **Threat actors & vectors:** Path traversal (`../` or symlink escapes) inside untrusted backup archives/tarballs writing outside the sandbox; Ed25519 private key exposure or weak key generation; manifest tampering after verification; supply-chain vulnerabilities in `cryptography`.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| Ephemeral sandbox & path-traversal containment (`runner.py`, `verifiers.py`) | Restores run in isolated temporary directories with path normalization/boundary checks against archive member escapes. | OWASP A01 (Broken Access Control / Path Traversal) |
| SHA-256 evidence hashing & Ed25519 signatures (`crypto.py`) | Computes SHA-256 digests of verified artifacts and signs manifests with Ed25519 via `cryptography`. | OWASP A02, A08 (Data Integrity) |
| Minimal dependency footprint | Only `cryptography` is required at runtime for Ed25519 operations. | OWASP A06 |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

Protect Ed25519 private signing keys with strict OS permissions (e.g., `0600`) and never commit private keys to repositories or include them in compliance bundles. Only public keys should be distributed to auditors for manifest verification.

## Known limits

- Verification runs as the invoking OS user without kernel-level container/VM isolation; do not run against untrusted executable backup payloads.
- Private key storage relies on host filesystem permissions (no built-in HSM/KMS integration).
- Archive format support is limited to the configured verifiers.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/restore-prove/security/advisories/new
