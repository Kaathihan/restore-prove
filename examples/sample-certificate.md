# Proof of Restore Verification Certificate

**Overall Status:** `PASSED`

## Engagement & Run Metadata

| Field | Value |
| --- | --- |
| Client | Northstar Clinic |
| Proof ID | `q4-hipaa-restore-drill_20261201T194358Z_b28f18f4` |
| Plan ID | `q4-hipaa-restore-drill` |
| Environment | `production` |
| Compliance Frameworks | HIPAA, SOC 2, CMMC |
| Timestamp (UTC) | `2026-12-01T19:43:58Z` |
| RTO Measured | `5.324 ms` |
| RTO Target | `15000.0 ms` (Met: Yes) |
| Ephemeral Sandbox Cleaned | `Yes` |

## Verification Checks

| Target | Verifier | Status | Duration (ms) | Notes / Error |
| --- | --- | --- | ---: | --- |
| `ehr-config-snapshot` | `filesystem` | **PASS** | 2.07 | restore_mode=tar_extract, file_count=2, total_bytes=32, critical_files_checked=1, canary_files_checked=1, checksums_checked=0 |
| `patient-ledger-db` | `sqlite` | **PASS** | 0.80 | integrity_check=ok, foreign_key_violations=0 |
| `executive-mailbox-export` | `mbox_or_json` | **PASS** | 0.35 | format=json, record_count=2, min_records=2 |

## Restored Evidence Artifact Hashes (SHA-256)

| Artifact | SHA-256 |
| --- | --- |
| `ehr-config-snapshot/canary.txt` | `6456b947d52b7202a2c3dc3c546623de8eccc97ace5c97c3b281f94552659990` |
| `ehr-config-snapshot/ehr_config.ini` | `556f4f8a8abb8d27c6132553aa627d33aa8d49d6ac3669d0d06645dcce196f0e` |
| `patient-ledger-db/patients.db` | `96c901f39a7c893469add59a73bb23f20f69d1138b320155edaf5de1ec0bafc8` |
| `executive-mailbox-export/audit_records.json` | `62394d3d55080a704f82adcb3a250862d1182c1cb67a77cf1e0a8d60416e8435` |

## Cryptographic Attestation

| Property | Value |
| --- | --- |
| Signature Algorithm | `Ed25519` |
| Public Key Fingerprint | `2e06923369e82435beb318b37712d7314389df4f83b2dd2368b7e41749f815ac` |
| Manifest SHA-256 | `054da42820966cdcc27bdeec618c30e2c655e11732e1754d3025a1537628d4c7` |
| Signature (Base64) | `pwYcC1e5Xq6qnxb6BU37lXn4poM9fF5gsG2NEl8IAf3VZrqELomllRlWR3lPQWLUb5kZnk3YNABVHYs9mcaQBQ==` |

> Independently verify this certificate's source bundle with:
> `restore-prove verify --proof q4-hipaa-restore-drill_20261201T194358Z_b28f18f4_proof.json --pubkey <public_key.pub>`
