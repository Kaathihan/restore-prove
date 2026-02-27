"""Unit tests for filesystem, sqlite, and mbox_or_json verifiers."""

from __future__ import annotations

import json
import mailbox
import sqlite3
import tarfile
import zipfile
from email.message import EmailMessage
from pathlib import Path

from restore_prove.crypto import sha256_file
from restore_prove.models import TargetSpec
from restore_prove.verifiers import FilesystemVerifier, MboxOrJsonVerifier, SqliteVerifier


def test_filesystem_verifier_tar_gz_success(tmp_path: Path) -> None:
    src_dir = tmp_path / "src_files"
    src_dir.mkdir()
    (src_dir / "ehr_config.ini").write_text("encryption=aes256\n", encoding="utf-8")
    (src_dir / "canary.txt").write_text("CANARY_OK_2026\n", encoding="utf-8")
    expected_sha = sha256_file(src_dir / "ehr_config.ini")

    archive = tmp_path / "backup.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(src_dir / "ehr_config.ini", arcname="ehr_config.ini")
        tf.add(src_dir / "canary.txt", arcname="canary.txt")

    target = TargetSpec(
        name="ehr-files",
        type="filesystem",
        source=str(archive),
        config={
            "min_files": 2,
            "critical_files": ["ehr_config.ini"],
            "canary_files": {"canary.txt": "CANARY_OK_2026"},
            "checksums": {"ehr_config.ini": expected_sha},
        },
    )

    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = FilesystemVerifier().verify(target, archive, sandbox)
    assert result.passed is True
    assert result.error is None
    assert result.details["file_count"] == 2
    assert len(result.artifacts) == 2


def test_filesystem_verifier_zip_catches_empty_critical_file(tmp_path: Path) -> None:
    archive = tmp_path / "backup.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("empty.db", b"")

    target = TargetSpec(
        name="zip-backup",
        type="filesystem",
        source=str(archive),
        config={"critical_files": ["empty.db"]},
    )
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = FilesystemVerifier().verify(target, archive, sandbox)
    assert result.passed is False
    assert "empty" in (result.error or "").lower()


def test_filesystem_verifier_rejects_zip_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "pwned")

    target = TargetSpec(name="evil", type="filesystem", source=str(archive), config={})
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = FilesystemVerifier().verify(target, archive, sandbox)
    assert result.passed is False
    assert "escapes sandbox" in (result.error or "").lower()


def test_sqlite_verifier_integrity_and_assertions(tmp_path: Path) -> None:
    db_path = tmp_path / "patients.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE patients (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
    conn.execute("INSERT INTO patients (name) VALUES ('Alice'), ('Bob'), ('Charlie')")
    conn.commit()
    conn.close()

    target = TargetSpec(
        name="patient-db",
        type="sqlite",
        source=str(db_path),
        config={
            "assertions": [
                {"name": "patient_count", "query": "SELECT COUNT(*) FROM patients", "min_value": 3},
                {"name": "first_patient", "query": "SELECT name FROM patients WHERE id = 1", "expect_value": "Alice"},
                {"name": "all_rows", "query": "SELECT id FROM patients", "min_rows": 3},
            ]
        },
    )
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = SqliteVerifier().verify(target, db_path, sandbox)
    assert result.passed is True
    assert result.details["integrity_check"] == "ok"
    assert result.details["foreign_key_violations"] == 0
    assert len(result.artifacts) == 1


def test_sqlite_verifier_detects_corrupt_db(tmp_path: Path) -> None:
    bad_db = tmp_path / "corrupt.db"
    bad_db.write_bytes(b"not a valid sqlite database header at all")

    target = TargetSpec(name="bad-db", type="sqlite", source=str(bad_db), config={})
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = SqliteVerifier().verify(target, bad_db, sandbox)
    assert result.passed is False
    assert result.error is not None


def test_mbox_verifier_success(tmp_path: Path) -> None:
    mbox_path = tmp_path / "executive.mbox"
    mbox = mailbox.mbox(mbox_path)
    for idx in range(3):
        msg = EmailMessage()
        msg["From"] = "ciso@acme.example"
        msg["Subject"] = f"Audit Notice #{idx}"
        msg.set_content(f"Compliance archive message {idx}")
        mbox.add(msg)
    mbox.flush()
    mbox.close()

    target = TargetSpec(
        name="exec-mail",
        type="mbox_or_json",
        source=str(mbox_path),
        config={"format": "mbox", "min_records": 3, "required_fields": ["From", "Subject"]},
    )
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = MboxOrJsonVerifier().verify(target, mbox_path, sandbox)
    assert result.passed is True
    assert result.details["record_count"] == 3


def test_json_verifier_detects_corrupt_json(tmp_path: Path) -> None:
    bad_json = tmp_path / "records.json"
    bad_json.write_text('[{"id": 1}, {"id": ', encoding="utf-8")

    target = TargetSpec(
        name="bad-json",
        type="mbox_or_json",
        source=str(bad_json),
        config={"format": "json", "min_records": 1},
    )
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = MboxOrJsonVerifier().verify(target, bad_json, sandbox)
    assert result.passed is False
    assert result.error is not None


def test_jsonl_verifier_success(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "audit.jsonl"
    lines = [
        json.dumps({"event_id": "e1", "actor": "admin"}),
        json.dumps({"event_id": "e2", "actor": "system"}),
    ]
    jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    target = TargetSpec(
        name="audit-log",
        type="mbox_or_json",
        source=str(jsonl_path),
        config={"min_records": 2, "required_fields": ["event_id", "actor"]},
    )
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    result = MboxOrJsonVerifier().verify(target, jsonl_path, sandbox)
    assert result.passed is True
    assert result.details["format"] == "jsonl"
    assert result.details["record_count"] == 2
