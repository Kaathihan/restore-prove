# restore-prove

[![CI](https://github.com/Kaathihan/restore-prove/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/restore-prove/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/restore-prove/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/restore-prove/actions/workflows/codeql.yml)

**Immutable "Proof-of-Restore" Verification Runner** for Managed Service Providers (MSPs), security teams, and compliance auditors (**HIPAA**, **CMMC**, **SOC 2**, and **cyber-insurance**).

`restore-prove` automates the missing half of backup compliance: **proving that backups actually restore cleanly**, measuring exact **Recovery Time Objective (RTO)** in an ephemeral isolated sandbox, hashing all restored evidence with **SHA-256**, signing the resulting manifest with **Ed25519**, and generating auditor-ready **Markdown** and **self-contained HTML** certificates.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="restore-prove terminal preview" src="assets/hero-light.svg" width="880">
</picture>

## Architecture & Workflow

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

## Installation

Requires Python **>= 3.11**.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quickstart

### 1. Generate an Ed25519 Signing Keypair

```bash
restore-prove keygen --out-dir ./keys
```

Creates `./keys/restore_prove.key` (`0600` permissions) and `./keys/restore_prove.pub`.

### 2. Author a Declarative Verification Plan (`plan.json`)

```json
{
  "plan_id": "q4-hipaa-restore-drill",
  "client_name": "Northstar Clinic",
  "environment": "production",
  "compliance_frameworks": ["HIPAA", "SOC 2", "CMMC"],
  "rto_target_ms": 15000,
  "targets": [
    {
      "name": "ehr-config-snapshot",
      "type": "filesystem",
      "source": "./backups/ehr_files.tar.gz",
      "config": {
        "min_files": 2,
        "critical_files": ["ehr_config.ini"],
        "canary_files": {
          "canary.txt": "CANARY_VERIFIED"
        }
      }
    },
    {
      "name": "patient-ledger-db",
      "type": "sqlite",
      "source": "./backups/patients.db",
      "config": {
        "assertions": [
          {
            "name": "patient_count",
            "query": "SELECT COUNT(*) FROM patients",
            "min_value": 1
          }
        ]
      }
    },
    {
      "name": "executive-mailbox-export",
      "type": "mbox_or_json",
      "source": "./backups/audit_records.json",
      "config": {
        "format": "json",
        "min_records": 2,
        "required_fields": ["id", "subject"]
      }
    }
  ]
}
```

### 3. Run Sandboxed Restore Verification

```bash
restore-prove run --plan plan.json --key ./keys/restore_prove.key --out-dir ./proofs
```

Outputs:
- `proofs/<proof_id>_proof.json` — Canonical manifest + Ed25519 signature
- `proofs/<proof_id>_certificate.md` — Auditor-ready Markdown certificate
- `proofs/<proof_id>_certificate.html` — Self-contained HTML certificate

### 4. Independently Verify a Proof Bundle

Auditors or cyber-insurance carriers can verify any proof bundle offline using only the public key:

```bash
restore-prove verify --proof ./proofs/<proof_id>_proof.json --pubkey ./keys/restore_prove.pub
```

Any modification to the manifest, timestamps, RTO, check statuses, or evidence hashes will cause `verify` to fail with exit code `1`.

## Supported Verifiers

| Verifier (`type`) | Supported Inputs | Checks Performed |
| --- | --- | --- |
| `filesystem` | `.tar.gz`, `.tgz`, `.tar`, `.zip`, directory | Safe sandbox extraction (path-traversal protected), `min_files`, non-empty `critical_files`, `canary_files` substring match, `checksums` SHA-256 match |
| `sqlite` | `.db`, `.sqlite`, `.sqlite3` | Sandboxed copy, `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, read-only SQL assertions (`min_rows`, `expect_value`, `min_value`) |
| `mbox_or_json` | `.mbox`, `.json`, `.jsonl`, `.ndjson` | Parseability & non-corruption, non-empty mbox bodies, `min_records`, `required_fields` validation |

## Sample Proof-of-Restore Certificate

```markdown
# Proof of Restore Verification Certificate

**Overall Status:** `PASSED`

## Engagement & Run Metadata

| Field | Value |
| --- | --- |
| Client | Northstar Clinic |
| Proof ID | `q4-hipaa-restore-drill_20261201T080500Z_a1b2c3d4` |
| Plan ID | `q4-hipaa-restore-drill` |
| Environment | `production` |
| Compliance Frameworks | HIPAA, SOC 2, CMMC |
| Timestamp (UTC) | `2026-12-01T08:05:00Z` |
| RTO Measured | `18.42 ms` |
| RTO Target | `15000.0 ms` (Met: Yes) |
| Ephemeral Sandbox Cleaned | `Yes` |

## Verification Checks

| Target | Verifier | Status | Duration (ms) | Notes / Error |
| --- | --- | --- | ---: | --- |
| `ehr-config-snapshot` | `filesystem` | **PASS** | 3.12 | restore_mode=tar_extract, file_count=2, total_bytes=64 |
| `patient-ledger-db` | `sqlite` | **PASS** | 2.45 | integrity_check=ok, foreign_key_violations=0 |
| `executive-mailbox-export` | `mbox_or_json` | **PASS** | 1.18 | format=json, record_count=2, min_records=2 |
```

## Field Use Cases

### 1. Quarterly HIPAA / SOC 2 / Cyber-Insurance Restore Drill
- **Scenario:** A healthcare MSP must provide tamper-evident proof to a cyber-insurance underwriter that patient databases and EHR configs restore within a 15-second RTO.
- **Command:** `restore-prove run --plan plan.json --key ./keys/restore_prove.key --out-dir ./proofs`
- **Outcome:** Restores backups into an ephemeral sandbox, runs SQLite integrity/foreign-key checks and filesystem canary checks, destroys the sandbox, and outputs an Ed25519-signed `proof.json` plus Markdown and HTML certificates.

### 2. Independent Offline Verification by External Auditors
- **Scenario:** An external SOC 2 auditor needs to verify that a submitted restore certificate has not been altered since the drill ran.
- **Command:** `restore-prove verify --proof ./proofs/<proof_id>_proof.json --pubkey ./keys/restore_prove.pub`
- **Outcome:** Validates the Ed25519 signature and SHA-256 evidence hashes offline using only the public key, exiting non-zero immediately if any timestamp, RTO, or check status was tampered with.

---

## Runnable Examples

End-to-end runnable scripts and a sample signed certificate are available in [`examples/`](examples/):

- [`examples/demo.sh`](examples/demo.sh) — Bash demo script (generates an Ed25519 keypair, creates temporary backup fixtures, runs sandboxed verification, and verifies the signed proof)
- [`examples/demo.ps1`](examples/demo.ps1) — Windows PowerShell equivalent
- [`examples/sample-certificate.md`](examples/sample-certificate.md) — Real generated Proof-of-Restore Markdown certificate

```bash
./examples/demo.sh
```

---

## Running Tests

```bash
.venv/bin/pytest
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
