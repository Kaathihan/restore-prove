$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $ScriptDir
$Cli = Join-Path $RepoDir ".venv\Scripts\restore-prove.exe"
$Py = Join-Path $RepoDir ".venv\Scripts\python.exe"
if (-not (Test-Path $Cli)) {
    $Cli = "restore-prove"
    $Py = "python"
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("restore-prove-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

try {
    Write-Host "Running restore-prove demo in $WorkDir..."

    $PyScript = @'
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
'@
    $PyScript | & $Py - $WorkDir

    $KeysDir = Join-Path $WorkDir "keys"
    $ProofsDir = Join-Path $WorkDir "proofs"
    & $Cli keygen --out-dir $KeysDir
    & $Cli run --plan (Join-Path $WorkDir "plan.json") --key (Join-Path $KeysDir "restore_prove.key") --out-dir $ProofsDir
    $ProofFile = Get-ChildItem -Path $ProofsDir -Filter "*_proof.json" | Select-Object -First 1
    & $Cli verify --proof $ProofFile.FullName --pubkey (Join-Path $KeysDir "restore_prove.pub")

    Write-Host ""
    Write-Host "Generated proof artifacts in ${ProofsDir}:"
    Get-ChildItem $ProofsDir | Format-Table Name, Length
} finally {
    Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
