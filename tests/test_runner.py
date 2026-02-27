"""Integration tests for the sandboxed verification runner."""

from __future__ import annotations

import json
import sqlite3
import tarfile
from pathlib import Path

from restore_prove.crypto import generate_keypair, verify_proof_bundle
from restore_prove.models import TargetSpec, VerificationPlan
from restore_prove.runner import run_verification


def _build_sample_fixtures(root: Path) -> tuple[Path, Path, Path]:
    src_files = root / "files"
    src_files.mkdir()
    (src_files / "manifest.txt").write_text("HIPAA_CANARY_OK\n", encoding="utf-8")

    tar_path = root / "fs_backup.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(src_files / "manifest.txt", arcname="manifest.txt")

    db_path = root / "billing.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY, amount INTEGER)")
    conn.execute("INSERT INTO invoices (amount) VALUES (100), (250)")
    conn.commit()
    conn.close()

    json_path = root / "mailbox_export.json"
    json_path.write_text(
        json.dumps([{"id": 1, "subject": "Backup"}, {"id": 2, "subject": "Audit"}]),
        encoding="utf-8",
    )
    return tar_path, db_path, json_path


def test_runner_executes_all_verifiers_and_signs_bundle(tmp_path: Path) -> None:
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    tar_path, db_path, json_path = _build_sample_fixtures(fixtures)

    priv, pub, _ = generate_keypair(tmp_path / "keys")
    plan = VerificationPlan(
        plan_id="q4-hipaa-drill",
        client_name="Northstar Clinic",
        environment="production",
        compliance_frameworks=["HIPAA", "SOC 2"],
        rto_target_ms=10000.0,
        targets=[
            TargetSpec(
                name="ehr-files",
                type="filesystem",
                source=tar_path.name,
                config={"canary_files": {"manifest.txt": "HIPAA_CANARY_OK"}},
            ),
            TargetSpec(
                name="billing-db",
                type="sqlite",
                source=db_path.name,
                config={
                    "assertions": [
                        {"name": "invoice_count", "query": "SELECT COUNT(*) FROM invoices", "min_value": 2}
                    ]
                },
            ),
            TargetSpec(
                name="mail-export",
                type="mbox_or_json",
                source=json_path.name,
                config={"min_records": 2, "required_fields": ["id", "subject"]},
            ),
        ],
    )

    out_dir = tmp_path / "proofs"
    artifacts = run_verification(plan, priv, out_dir=out_dir, base_dir=fixtures)

    assert artifacts.proof_json_path.is_file()
    assert artifacts.markdown_path.is_file()
    assert artifacts.html_path.is_file()

    manifest = artifacts.bundle["manifest"]
    assert manifest["status"] == "PASSED"
    assert manifest["sandbox_cleaned"] is True
    assert manifest["rto_measured_ms"] > 0
    assert manifest["rto_met"] is True
    assert len(manifest["checks"]) == 3
    assert len(manifest["evidence_hashes"]) >= 3

    verify_res = verify_proof_bundle(artifacts.bundle, pub)
    assert verify_res.valid is True


def test_runner_marks_failed_when_target_fails(tmp_path: Path) -> None:
    priv, pub, _ = generate_keypair(tmp_path / "keys")
    plan = VerificationPlan(
        plan_id="fail-drill",
        client_name="Broken Corp",
        targets=[
            TargetSpec(
                name="missing-tar",
                type="filesystem",
                source="does_not_exist.tar.gz",
                config={},
            )
        ],
    )

    artifacts = run_verification(plan, priv, out_dir=tmp_path / "proofs", base_dir=tmp_path)
    manifest = artifacts.bundle["manifest"]
    assert manifest["status"] == "FAILED"
    assert manifest["sandbox_cleaned"] is True
    assert manifest["checks"][0]["passed"] is False
    assert verify_proof_bundle(artifacts.bundle, pub).valid is True
