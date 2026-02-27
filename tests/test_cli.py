"""End-to-end CLI tests for keygen -> run -> verify."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from restore_prove.cli import main


def test_cli_end_to_end_keygen_run_verify(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    proofs_dir = tmp_path / "proofs"

    assert main(["keygen", "--out-dir", str(keys_dir), "--prefix", "audit"]) == 0
    priv = keys_dir / "audit.key"
    pub = keys_dir / "audit.pub"
    assert priv.is_file()
    assert pub.is_file()

    db_path = tmp_path / "app.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
    conn.execute("INSERT INTO users (email) VALUES ('ops@example.com')")
    conn.commit()
    conn.close()

    plan_path = tmp_path / "plan.json"
    plan_path.write_text(
        json.dumps(
            {
                "plan_id": "cli-e2e",
                "client_name": "CyberInsure Demo",
                "compliance_frameworks": ["SOC 2", "HIPAA"],
                "rto_target_ms": 15000,
                "targets": [
                    {
                        "name": "app-sqlite",
                        "type": "sqlite",
                        "source": "app.db",
                        "config": {
                            "assertions": [
                                {"name": "has_users", "query": "SELECT COUNT(*) FROM users", "min_value": 1}
                            ]
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    rc_run = main(
        ["run", "--plan", str(plan_path), "--key", str(priv), "--out-dir", str(proofs_dir)]
    )
    assert rc_run == 0

    proof_files = list(proofs_dir.glob("*_proof.json"))
    assert len(proof_files) == 1
    proof_json = proof_files[0]

    assert main(["verify", "--proof", str(proof_json), "--pubkey", str(pub)]) == 0

    # Tamper with proof JSON and ensure verify exits with 1
    bundle = json.loads(proof_json.read_text(encoding="utf-8"))
    bundle["manifest"]["client_name"] = "Tampered Client"
    proof_json.write_text(json.dumps(bundle), encoding="utf-8")

    assert main(["verify", "--proof", str(proof_json), "--pubkey", str(pub)]) == 1
