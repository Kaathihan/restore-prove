#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_DIR}/.venv/bin/restore-prove"
PY="${REPO_DIR}/.venv/bin/python3"
if [[ ! -x "$CLI" ]]; then
  CLI="restore-prove"
  PY="python3"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Running restore-prove demo in ${WORK_DIR}..."

"$PY" - "$WORK_DIR" <<'PYEOF'
import io, json, sqlite3, sys, tarfile
from pathlib import Path

w = Path(sys.argv[1])
b = w / "backups"
b.mkdir(parents=True, exist_ok=True)

tar_path = b / "ehr_files.tar.gz"
with tarfile.open(tar_path, "w:gz") as tf:
    for name, data in [("ehr_config.ini", b"[ehr]\nmode=prod\n"), ("canary.txt", b"CANARY_VERIFIED\n")]:
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

db_path = b / "patients.db"
conn = sqlite3.connect(db_path)
conn.execute("CREATE TABLE patients (id INTEGER PRIMARY KEY, name TEXT)")
conn.execute("INSERT INTO patients (name) VALUES ('Alice'), ('Bob')")
conn.commit()
conn.close()

json_path = b / "audit_records.json"
json_path.write_text(json.dumps([
    {"id": "rec-1", "subject": "Q4 Backup Drill"},
    {"id": "rec-2", "subject": "HIPAA Restore Check"}
]))

plan = {
    "plan_id": "q4-hipaa-restore-drill",
    "client_name": "Northstar Clinic",
    "environment": "production",
    "compliance_frameworks": ["HIPAA", "SOC 2", "CMMC"],
    "rto_target_ms": 15000,
    "targets": [
        {
            "name": "ehr-config-snapshot",
            "type": "filesystem",
            "source": str(tar_path),
            "config": {
                "min_files": 2,
                "critical_files": ["ehr_config.ini"],
                "canary_files": {"canary.txt": "CANARY_VERIFIED"}
            }
        },
        {
            "name": "patient-ledger-db",
            "type": "sqlite",
            "source": str(db_path),
            "config": {
                "assertions": [
                    {"name": "patient_count", "query": "SELECT COUNT(*) FROM patients", "min_value": 1}
                ]
            }
        },
        {
            "name": "executive-mailbox-export",
            "type": "mbox_or_json",
            "source": str(json_path),
            "config": {
                "format": "json",
                "min_records": 2,
                "required_fields": ["id", "subject"]
            }
        }
    ]
}
(w / "plan.json").write_text(json.dumps(plan, indent=2))
PYEOF

"$CLI" keygen --out-dir "${WORK_DIR}/keys"
"$CLI" run --plan "${WORK_DIR}/plan.json" --key "${WORK_DIR}/keys/restore_prove.key" --out-dir "${WORK_DIR}/proofs"
"$CLI" verify --proof "${WORK_DIR}/proofs/"*_proof.json --pubkey "${WORK_DIR}/keys/restore_prove.pub"

echo ""
echo "Generated proof artifacts in ${WORK_DIR}/proofs:"
ls -lh "${WORK_DIR}/proofs"
