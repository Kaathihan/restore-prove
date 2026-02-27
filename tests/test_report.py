"""Unit tests for Markdown and self-contained HTML certificate rendering."""

from __future__ import annotations

from restore_prove.report import render_html_certificate, render_markdown_certificate


def _sample_bundle() -> dict:
    return {
        "manifest": {
            "schema_version": "1.0",
            "proof_id": "plan_20261201T000000Z_abcd1234",
            "plan_id": "plan",
            "client_name": "Acme <Health> & Co",
            "environment": "production",
            "compliance_frameworks": ["HIPAA", "CMMC"],
            "timestamp_utc": "2026-12-01T00:00:00Z",
            "status": "PASSED",
            "rto_measured_ms": 14.5,
            "rto_target_ms": 5000.0,
            "rto_met": True,
            "sandbox_cleaned": True,
            "checks": [
                {
                    "name": "ehr-db",
                    "verifier_type": "sqlite",
                    "passed": True,
                    "duration_ms": 4.2,
                    "details": {"integrity_check": "ok"},
                    "artifacts": [],
                    "error": None,
                }
            ],
            "evidence_hashes": {"ehr-db/ehr.db": "a" * 64},
        },
        "signature": {
            "algorithm": "Ed25519",
            "key_fingerprint": "b" * 64,
            "manifest_sha256": "c" * 64,
            "value": "dGVzdHNpZ25hdHVyZQ==",
        },
    }


def test_render_markdown_certificate_contains_key_sections() -> None:
    md = render_markdown_certificate(_sample_bundle())
    assert "# Proof of Restore Verification Certificate" in md
    assert "Acme <Health> & Co" in md
    assert "14.5 ms" in md
    assert "Ed25519" in md
    assert "a" * 64 in md


def test_render_html_certificate_is_self_contained_and_escaped() -> None:
    html_out = render_html_certificate(_sample_bundle())
    assert "<!DOCTYPE html>" in html_out
    assert "Acme &lt;Health&gt; &amp; Co" in html_out
    assert "<script" not in html_out
    assert "b" * 64 in html_out
