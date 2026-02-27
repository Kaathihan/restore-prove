"""Pluggable backup restore verifiers for filesystem, SQLite, and mbox/JSON targets."""

from __future__ import annotations

import json
import mailbox
import shutil
import sqlite3
import tarfile
import time
import zipfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from restore_prove.crypto import sha256_file
from restore_prove.models import ArtifactEvidence, CheckResult, TargetSpec


class Verifier(ABC):
    """Abstract base class for restore verifiers."""

    verifier_type: str

    @abstractmethod
    def verify(self, target: TargetSpec, source_path: Path, sandbox_dir: Path) -> CheckResult:
        """Restore `source_path` into `sandbox_dir` and run verification assertions."""


def _is_within_directory(base: Path, candidate: Path) -> bool:
    """Return True if resolved `candidate` resides inside resolved `base`."""
    base_resolved = base.resolve()
    cand_resolved = candidate.resolve()
    return cand_resolved == base_resolved or base_resolved in cand_resolved.parents


def _safe_extract_tar(archive: Path, dest: Path) -> None:
    """Safely extract a tar/tar.gz archive into `dest`, preventing path traversal."""
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            member_path = dest / member.name
            if not _is_within_directory(dest, member_path):
                raise ValueError(f"Unsafe tar member path escapes sandbox: {member.name!r}")
        tf.extractall(dest, filter="data")


def _safe_extract_zip(archive: Path, dest: Path) -> None:
    """Safely extract a zip archive into `dest`, preventing path traversal."""
    with zipfile.ZipFile(archive, "r") as zf:
        for info in zf.infolist():
            member_path = dest / info.filename
            if not _is_within_directory(dest, member_path):
                raise ValueError(f"Unsafe zip member path escapes sandbox: {info.filename!r}")
        zf.extractall(dest)


class FilesystemVerifier(Verifier):
    """Restores a filesystem snapshot (tar/tar.gz/zip/directory) and validates contents."""

    verifier_type = "filesystem"

    def verify(self, target: TargetSpec, source_path: Path, sandbox_dir: Path) -> CheckResult:
        start = time.perf_counter()
        restore_root = sandbox_dir / "restored"
        restore_root.mkdir(parents=True, exist_ok=True)
        cfg = target.config

        try:
            if not source_path.exists():
                raise FileNotFoundError(f"Backup source not found: {source_path}")

            if source_path.is_dir():
                shutil.copytree(source_path, restore_root, dirs_exist_ok=True)
                restore_mode = "directory_copy"
            elif tarfile.is_tarfile(source_path):
                _safe_extract_tar(source_path, restore_root)
                restore_mode = "tar_extract"
            elif zipfile.is_zipfile(source_path):
                _safe_extract_zip(source_path, restore_root)
                restore_mode = "zip_extract"
            else:
                raise ValueError(f"Unsupported filesystem backup format: {source_path.name}")

            all_files = sorted(p for p in restore_root.rglob("*") if p.is_file())
            total_bytes = sum(p.stat().st_size for p in all_files)
            file_count = len(all_files)

            failures: list[str] = []
            min_files = int(cfg.get("min_files", 1))
            if file_count < min_files:
                failures.append(f"Expected at least {min_files} files, found {file_count}.")

            critical_files = cfg.get("critical_files", [])
            for rel in critical_files:
                cand = restore_root / rel
                if not _is_within_directory(restore_root, cand) or not cand.is_file():
                    failures.append(f"Missing critical file: {rel}")
                elif cand.stat().st_size == 0:
                    failures.append(f"Critical file is empty (0 bytes): {rel}")

            canary_files = cfg.get("canary_files", {})
            for rel, expected_text in canary_files.items():
                cand = restore_root / rel
                if not _is_within_directory(restore_root, cand) or not cand.is_file():
                    failures.append(f"Missing canary file: {rel}")
                else:
                    content = cand.read_text(encoding="utf-8", errors="replace")
                    if expected_text not in content:
                        failures.append(
                            f"Canary mismatch in {rel}: expected substring {expected_text!r}."
                        )

            checksums = cfg.get("checksums", {})
            for rel, expected_sha in checksums.items():
                cand = restore_root / rel
                if not _is_within_directory(restore_root, cand) or not cand.is_file():
                    failures.append(f"Missing checksummed file: {rel}")
                else:
                    actual_sha = sha256_file(cand)
                    if actual_sha.lower() != str(expected_sha).lower():
                        failures.append(
                            f"SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}."
                        )

            # Record cryptographic evidence for restored files (up to 50 files to keep manifest bounded)
            artifacts: list[ArtifactEvidence] = []
            for p in all_files[:50]:
                rel_str = p.relative_to(restore_root).as_posix()
                artifacts.append(
                    ArtifactEvidence(
                        name=f"{target.name}/{rel_str}",
                        sha256=sha256_file(p),
                        size_bytes=p.stat().st_size,
                    )
                )

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CheckResult(
                name=target.name,
                verifier_type=self.verifier_type,
                passed=len(failures) == 0,
                duration_ms=elapsed_ms,
                details={
                    "restore_mode": restore_mode,
                    "file_count": file_count,
                    "total_bytes": total_bytes,
                    "critical_files_checked": len(critical_files),
                    "canary_files_checked": len(canary_files),
                    "checksums_checked": len(checksums),
                },
                artifacts=artifacts,
                error="; ".join(failures) if failures else None,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CheckResult(
                name=target.name,
                verifier_type=self.verifier_type,
                passed=False,
                duration_ms=elapsed_ms,
                details={},
                artifacts=[],
                error=str(exc),
            )


class SqliteVerifier(Verifier):
    """Copies a SQLite database into the sandbox and runs integrity and SQL assertions."""

    verifier_type = "sqlite"

    def verify(self, target: TargetSpec, source_path: Path, sandbox_dir: Path) -> CheckResult:
        start = time.perf_counter()
        cfg = target.config
        sandbox_db = sandbox_dir / source_path.name

        try:
            if not source_path.is_file():
                raise FileNotFoundError(f"SQLite backup file not found: {source_path}")

            shutil.copy2(source_path, sandbox_db)
            db_sha = sha256_file(sandbox_db)
            db_size = sandbox_db.stat().st_size

            failures: list[str] = []
            assertion_results: list[dict[str, Any]] = []

            conn = sqlite3.connect(f"file:{sandbox_db}?mode=ro", uri=True)
            try:
                cur = conn.cursor()
                integrity_rows = cur.execute("PRAGMA integrity_check;").fetchall()
                integrity_ok = integrity_rows == [("ok",)]
                if not integrity_ok:
                    failures.append(f"PRAGMA integrity_check failed: {integrity_rows}")

                fk_rows = cur.execute("PRAGMA foreign_key_check;").fetchall()
                fk_ok = len(fk_rows) == 0
                if not fk_ok:
                    failures.append(f"PRAGMA foreign_key_check found {len(fk_rows)} violation(s).")

                for item in cfg.get("assertions", []):
                    a_name = str(item.get("name", "unnamed_assertion"))
                    query = str(item["query"]).strip()
                    normalized = query.lstrip("(").upper()
                    if not (
                        normalized.startswith("SELECT")
                        or normalized.startswith("WITH")
                        or normalized.startswith("PRAGMA")
                    ):
                        failures.append(
                            f"Assertion '{a_name}' rejected: only read-only SELECT/WITH/PRAGMA queries allowed."
                        )
                        continue

                    rows = cur.execute(query).fetchall()
                    a_passed = True
                    a_msg = "ok"

                    if "min_rows" in item and len(rows) < int(item["min_rows"]):
                        a_passed = False
                        a_msg = f"Expected >= {item['min_rows']} rows, got {len(rows)}."

                    if a_passed and "expect_value" in item:
                        actual_val = rows[0][0] if rows else None
                        if actual_val != item["expect_value"]:
                            a_passed = False
                            a_msg = f"Expected value {item['expect_value']!r}, got {actual_val!r}."

                    if a_passed and "min_value" in item:
                        actual_val = rows[0][0] if rows else None
                        if actual_val is None or float(actual_val) < float(item["min_value"]):
                            a_passed = False
                            a_msg = (
                                f"Expected value >= {item['min_value']}, got {actual_val!r}."
                            )

                    if not a_passed:
                        failures.append(f"Assertion '{a_name}' failed: {a_msg}")

                    assertion_results.append(
                        {
                            "name": a_name,
                            "passed": a_passed,
                            "rows_returned": len(rows),
                            "message": a_msg,
                        }
                    )
            finally:
                conn.close()

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CheckResult(
                name=target.name,
                verifier_type=self.verifier_type,
                passed=len(failures) == 0,
                duration_ms=elapsed_ms,
                details={
                    "integrity_check": "ok" if integrity_ok else "failed",
                    "foreign_key_violations": len(fk_rows),
                    "assertions": assertion_results,
                },
                artifacts=[
                    ArtifactEvidence(
                        name=f"{target.name}/{sandbox_db.name}",
                        sha256=db_sha,
                        size_bytes=db_size,
                    )
                ],
                error="; ".join(failures) if failures else None,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CheckResult(
                name=target.name,
                verifier_type=self.verifier_type,
                passed=False,
                duration_ms=elapsed_ms,
                details={},
                artifacts=[],
                error=str(exc),
            )


class MboxOrJsonVerifier(Verifier):
    """Restores an mbox, JSON, or JSONL export into the sandbox and validates record integrity."""

    verifier_type = "mbox_or_json"

    def verify(self, target: TargetSpec, source_path: Path, sandbox_dir: Path) -> CheckResult:
        start = time.perf_counter()
        cfg = target.config
        sandbox_file = sandbox_dir / source_path.name

        try:
            if not source_path.is_file():
                raise FileNotFoundError(f"Export backup file not found: {source_path}")

            shutil.copy2(source_path, sandbox_file)
            file_sha = sha256_file(sandbox_file)
            file_size = sandbox_file.stat().st_size

            fmt = str(cfg.get("format", "")).lower().strip()
            if not fmt:
                suffix = sandbox_file.suffix.lower()
                if suffix == ".mbox":
                    fmt = "mbox"
                elif suffix in {".jsonl", ".ndjson"}:
                    fmt = "jsonl"
                else:
                    fmt = "json"

            required_fields: list[str] = list(cfg.get("required_fields", []))
            min_records = int(cfg.get("min_records", 1))
            failures: list[str] = []
            record_count = 0

            if fmt == "mbox":
                mbox = mailbox.mbox(sandbox_file)
                try:
                    for idx, msg in enumerate(mbox):
                        record_count += 1
                        for field_name in required_fields:
                            if field_name not in msg or not str(msg[field_name]).strip():
                                failures.append(
                                    f"Mbox message #{idx} missing required header '{field_name}'."
                                )
                                break
                        payload = msg.get_payload()
                        if payload is None or (isinstance(payload, str) and not payload.strip()):
                            failures.append(f"Mbox message #{idx} has an empty body.")
                finally:
                    mbox.close()

            elif fmt == "jsonl":
                with sandbox_file.open("r", encoding="utf-8") as fh:
                    for line_no, raw_line in enumerate(fh, start=1):
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        obj = json.loads(stripped)
                        record_count += 1
                        if required_fields and isinstance(obj, dict):
                            missing = [f for f in required_fields if f not in obj]
                            if missing:
                                failures.append(
                                    f"JSONL line {line_no} missing required fields: {missing}"
                                )

            elif fmt == "json":
                parsed = json.loads(sandbox_file.read_text(encoding="utf-8"))
                records_key = cfg.get("records_key")
                if records_key:
                    if not isinstance(parsed, dict) or records_key not in parsed:
                        raise ValueError(f"JSON object missing records_key {records_key!r}.")
                    records = parsed[records_key]
                else:
                    records = parsed

                if isinstance(records, list):
                    record_count = len(records)
                    for idx, rec in enumerate(records):
                        if required_fields and isinstance(rec, dict):
                            missing = [f for f in required_fields if f not in rec]
                            if missing:
                                failures.append(
                                    f"JSON record #{idx} missing required fields: {missing}"
                                )
                                break
                elif isinstance(records, dict):
                    record_count = 1
                    missing = [f for f in required_fields if f not in records]
                    if missing:
                        failures.append(f"JSON object missing required fields: {missing}")
                else:
                    raise ValueError("Parsed JSON records must be a list or object.")
            else:
                raise ValueError(f"Unsupported format {fmt!r} for mbox_or_json verifier.")

            if record_count < min_records:
                failures.append(
                    f"Expected at least {min_records} records, found {record_count}."
                )

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CheckResult(
                name=target.name,
                verifier_type=self.verifier_type,
                passed=len(failures) == 0,
                duration_ms=elapsed_ms,
                details={
                    "format": fmt,
                    "record_count": record_count,
                    "min_records": min_records,
                },
                artifacts=[
                    ArtifactEvidence(
                        name=f"{target.name}/{sandbox_file.name}",
                        sha256=file_sha,
                        size_bytes=file_size,
                    )
                ],
                error="; ".join(failures) if failures else None,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CheckResult(
                name=target.name,
                verifier_type=self.verifier_type,
                passed=False,
                duration_ms=elapsed_ms,
                details={},
                artifacts=[],
                error=str(exc),
            )


VERIFIER_REGISTRY: dict[str, Verifier] = {
    FilesystemVerifier.verifier_type: FilesystemVerifier(),
    SqliteVerifier.verifier_type: SqliteVerifier(),
    MboxOrJsonVerifier.verifier_type: MboxOrJsonVerifier(),
}


def get_verifier(verifier_type: str) -> Verifier:
    """Look up a registered verifier by type name."""
    verifier = VERIFIER_REGISTRY.get(verifier_type)
    if verifier is None:
        supported = ", ".join(sorted(VERIFIER_REGISTRY))
        raise ValueError(f"Unknown verifier type {verifier_type!r}. Supported: {supported}")
    return verifier
