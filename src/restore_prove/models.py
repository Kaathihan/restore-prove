"""Data models for restore-prove verification plans, check results, and proof manifests."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class TargetSpec:
    """Declarative specification for a single backup target to restore and verify."""

    name: str
    type: str
    source: str
    config: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TargetSpec:
        """Validate and construct a TargetSpec from a dictionary."""
        if not isinstance(data, dict):
            raise ValueError("Each target must be a JSON object.")
        name = data.get("name")
        target_type = data.get("type")
        source = data.get("source")
        if not name or not isinstance(name, str):
            raise ValueError("Target 'name' must be a non-empty string.")
        if not target_type or not isinstance(target_type, str):
            raise ValueError(f"Target '{name}' must define a string 'type'.")
        if not source or not isinstance(source, str):
            raise ValueError(f"Target '{name}' must define a string 'source'.")
        config = data.get("config", {})
        if not isinstance(config, dict):
            raise ValueError(f"Target '{name}' 'config' must be a JSON object.")
        return cls(name=name, type=target_type, source=source, config=config)


@dataclass(slots=True)
class VerificationPlan:
    """Declarative backup verification plan loaded from plan.json."""

    plan_id: str
    client_name: str
    targets: list[TargetSpec]
    environment: str = "production"
    compliance_frameworks: list[str] = field(default_factory=lambda: ["SOC 2"])
    rto_target_ms: float | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VerificationPlan:
        """Validate and construct a VerificationPlan from a dictionary."""
        if not isinstance(data, dict):
            raise ValueError("Verification plan must be a JSON object.")
        plan_id = data.get("plan_id")
        client_name = data.get("client_name")
        if not plan_id or not isinstance(plan_id, str):
            raise ValueError("Plan 'plan_id' must be a non-empty string.")
        if not client_name or not isinstance(client_name, str):
            raise ValueError("Plan 'client_name' must be a non-empty string.")

        raw_targets = data.get("targets")
        if not isinstance(raw_targets, list) or not raw_targets:
            raise ValueError("Plan 'targets' must be a non-empty list.")

        targets = [TargetSpec.from_dict(item) for item in raw_targets]
        environment = str(data.get("environment", "production"))
        frameworks = data.get("compliance_frameworks", ["SOC 2"])
        if not isinstance(frameworks, list) or not all(isinstance(f, str) for f in frameworks):
            raise ValueError("Plan 'compliance_frameworks' must be a list of strings.")

        rto_target_ms = data.get("rto_target_ms")
        if rto_target_ms is not None:
            if not isinstance(rto_target_ms, (int, float)) or rto_target_ms <= 0:
                raise ValueError("Plan 'rto_target_ms' must be a positive number.")
            rto_target_ms = float(rto_target_ms)

        return cls(
            plan_id=plan_id,
            client_name=client_name,
            targets=targets,
            environment=environment,
            compliance_frameworks=frameworks,
            rto_target_ms=rto_target_ms,
        )

    @classmethod
    def from_file(cls, path: Path) -> VerificationPlan:
        """Load and validate a VerificationPlan from a JSON file."""
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls.from_dict(raw)


@dataclass(slots=True)
class ArtifactEvidence:
    """Cryptographic hash and metadata for a restored artifact."""

    name: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class CheckResult:
    """Outcome of restoring and verifying a single target."""

    name: str
    verifier_type: str
    passed: bool
    duration_ms: float
    details: dict[str, Any] = field(default_factory=dict)
    artifacts: list[ArtifactEvidence] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "verifier_type": self.verifier_type,
            "passed": self.passed,
            "duration_ms": round(self.duration_ms, 3),
            "details": self.details,
            "artifacts": [a.to_dict() for a in self.artifacts],
            "error": self.error,
        }


@dataclass(slots=True)
class ProofManifest:
    """Unsigned proof manifest containing all restore verification evidence."""

    schema_version: str
    proof_id: str
    plan_id: str
    client_name: str
    environment: str
    compliance_frameworks: list[str]
    timestamp_utc: str
    status: str
    rto_measured_ms: float
    rto_target_ms: float | None
    rto_met: bool | None
    sandbox_cleaned: bool
    checks: list[CheckResult]
    evidence_hashes: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "proof_id": self.proof_id,
            "plan_id": self.plan_id,
            "client_name": self.client_name,
            "environment": self.environment,
            "compliance_frameworks": self.compliance_frameworks,
            "timestamp_utc": self.timestamp_utc,
            "status": self.status,
            "rto_measured_ms": round(self.rto_measured_ms, 3),
            "rto_target_ms": self.rto_target_ms,
            "rto_met": self.rto_met,
            "sandbox_cleaned": self.sandbox_cleaned,
            "checks": [c.to_dict() for c in self.checks],
            "evidence_hashes": self.evidence_hashes,
        }
