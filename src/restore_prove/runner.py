"""Verification runner orchestrating isolated sandbox restore, RTO measurement, signing, and reporting."""

from __future__ import annotations

import json
import re
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from restore_prove.crypto import sign_manifest
from restore_prove.models import CheckResult, ProofManifest, VerificationPlan
from restore_prove.report import render_html_certificate, render_markdown_certificate
from restore_prove.verifiers import get_verifier


@dataclass(frozen=True, slots=True)
class RunArtifacts:
    """Paths and bundle produced by a verification run."""

    bundle: dict[str, Any]
    proof_json_path: Path
    markdown_path: Path
    html_path: Path


def _sanitize_slug(value: str) -> str:
    """Create a filesystem-safe slug for filenames."""
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", value).strip("-")
    return slug or "plan"


def run_verification(
    plan: VerificationPlan,
    private_key_path: Path,
    out_dir: Path,
    base_dir: Path | None = None,
) -> RunArtifacts:
    """Execute a VerificationPlan in an ephemeral sandbox, sign the proof, and write certificates."""
    out_dir.mkdir(parents=True, exist_ok=True)
    resolved_base = (base_dir or Path.cwd()).resolve()

    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    short_uid = uuid.uuid4().hex[:8]
    proof_id = f"{_sanitize_slug(plan.plan_id)}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{short_uid}"

    checks: list[CheckResult] = []
    sandbox_path: Path | None = None

    rto_start = time.perf_counter()
    try:
        with tempfile.TemporaryDirectory(prefix="restore_prove_") as tmp_dir:
            sandbox_path = Path(tmp_dir)
            for idx, target in enumerate(plan.targets):
                target_sandbox = sandbox_path / f"target_{idx:02d}_{_sanitize_slug(target.name)}"
                target_sandbox.mkdir(parents=True, exist_ok=True)

                src = Path(target.source)
                if not src.is_absolute():
                    src = (resolved_base / src).resolve()

                try:
                    verifier = get_verifier(target.type)
                    result = verifier.verify(target, src, target_sandbox)
                except Exception as exc:
                    result = CheckResult(
                        name=target.name,
                        verifier_type=target.type,
                        passed=False,
                        duration_ms=0.0,
                        details={},
                        artifacts=[],
                        error=str(exc),
                    )
                checks.append(result)
    finally:
        sandbox_cleaned = sandbox_path is not None and not sandbox_path.exists()

    rto_measured_ms = (time.perf_counter() - rto_start) * 1000.0
    rto_met: bool | None = (
        rto_measured_ms <= plan.rto_target_ms if plan.rto_target_ms is not None else None
    )

    all_checks_passed = all(c.passed for c in checks)
    overall_passed = all_checks_passed and (rto_met is not False) and sandbox_cleaned

    evidence_hashes: dict[str, str] = {}
    for chk in checks:
        for art in chk.artifacts:
            evidence_hashes[art.name] = art.sha256

    manifest = ProofManifest(
        schema_version="1.0",
        proof_id=proof_id,
        plan_id=plan.plan_id,
        client_name=plan.client_name,
        environment=plan.environment,
        compliance_frameworks=plan.compliance_frameworks,
        timestamp_utc=timestamp_utc,
        status="PASSED" if overall_passed else "FAILED",
        rto_measured_ms=rto_measured_ms,
        rto_target_ms=plan.rto_target_ms,
        rto_met=rto_met,
        sandbox_cleaned=sandbox_cleaned,
        checks=checks,
        evidence_hashes=evidence_hashes,
    )

    bundle = sign_manifest(manifest.to_dict(), private_key_path)

    proof_json_path = out_dir / f"{proof_id}_proof.json"
    markdown_path = out_dir / f"{proof_id}_certificate.md"
    html_path = out_dir / f"{proof_id}_certificate.html"

    proof_json_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown_certificate(bundle), encoding="utf-8")
    html_path.write_text(render_html_certificate(bundle), encoding="utf-8")

    return RunArtifacts(
        bundle=bundle,
        proof_json_path=proof_json_path,
        markdown_path=markdown_path,
        html_path=html_path,
    )
