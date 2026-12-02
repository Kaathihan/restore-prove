# restore-prove

[![CI](https://github.com/Kaathihan/restore-prove/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/restore-prove/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/restore-prove/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/restore-prove/actions/workflows/codeql.yml)

Proof-of-restore verification runner for MSPs and compliance audits (HIPAA, CMMC, SOC 2, cyber-insurance).

Restores backups into an ephemeral sandbox, measures Recovery Time Objective (RTO), runs integrity and canary checks, hashes restored evidence with SHA-256, signs the manifest with Ed25519, and outputs Markdown and self-contained HTML certificates.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="restore-prove terminal preview" src="assets/hero-light.svg" width="880">
</picture>

## Workflow

```mermaid
flowchart LR
    A[plan.json + Backup Artifacts] --> B[Ephemeral Sandbox]
    B --> C1[filesystem Verifier]
    B --> C2[sqlite Verifier]
    B --> C3[mbox_or_json Verifier]
    C1 --> D[SHA-256 Evidence + RTO ms]
    C2 --> D
    C3 --> D
    D --> E[Sandbox Destroyed]
    E --> F[Ed25519 Signed proof.json]
    F --> G[Markdown & HTML Certificates]
    F --> H[restore-prove verify]
```

## Install

Requires Python >= 3.11.

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"
```

## Usage

Generate an Ed25519 signing keypair (`0600` private key permissions):

```bash
restore-prove keygen --out-dir ./keys
```

Run sandboxed restore verification against a declarative `plan.json`:

```bash
restore-prove run --plan plan.json --key ./keys/restore_prove.key --out-dir ./proofs
```

This writes `<proof_id>_proof.json`, `<proof_id>_certificate.md`, and `<proof_id>_certificate.html` into `./proofs`.

Verify a proof bundle offline using only the public key (exits `1` if anything was modified):

```bash
restore-prove verify --proof ./proofs/<proof_id>_proof.json --pubkey ./keys/restore_prove.pub
```

## Supported Verifiers

| Verifier (`type`) | Supported Inputs | Checks Performed |
| --- | --- | --- |
| `filesystem` | `.tar.gz`, `.tgz`, `.tar`, `.zip`, directory | Path-traversal-safe extraction, `min_files`, non-empty `critical_files`, `canary_files` substring match, `checksums` SHA-256 match |
| `sqlite` | `.db`, `.sqlite`, `.sqlite3` | Sandboxed copy, `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, read-only SQL assertions (`min_rows`, `expect_value`, `min_value`) |
| `mbox_or_json` | `.mbox`, `.json`, `.jsonl`, `.ndjson` | Parseability, non-empty mbox bodies, `min_records`, `required_fields` validation |

## Examples

- [`examples/demo.sh`](examples/demo.sh) (Bash demo: keygen, fixture creation, run, and verify)
- [`examples/demo.ps1`](examples/demo.ps1) (PowerShell equivalent)
- [`examples/sample-certificate.md`](examples/sample-certificate.md) (generated Markdown certificate)

```bash
./examples/demo.sh
```

## Tests & Security

```bash
.venv/bin/pytest -q
```

19 tests. See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
