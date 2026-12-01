"""Unit tests for Ed25519 keygen, SHA-256 hashing, signing, and tamper detection."""

from __future__ import annotations

import copy
import os
import stat
from pathlib import Path

from restore_prove.crypto import (
    generate_keypair,
    sha256_file,
    sign_manifest,
    verify_proof_bundle,
)


def test_keygen_creates_keypair_with_strict_permissions(tmp_path: Path) -> None:
    priv, pub, fp = generate_keypair(tmp_path / "keys", prefix="msp_audit")
    assert priv.is_file()
    assert pub.is_file()
    assert len(fp) == 64  # SHA-256 hex

    if os.name != "nt":
        priv_mode = stat.S_IMODE(priv.stat().st_mode)
        assert priv_mode == 0o600


def test_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    priv, pub, fp = generate_keypair(tmp_path / "keys")
    manifest = {
        "proof_id": "proof-001",
        "client_name": "Acme Health",
        "status": "PASSED",
        "rto_measured_ms": 12.34,
    }
    bundle = sign_manifest(manifest, priv)
    result = verify_proof_bundle(bundle, pub)
    assert result.valid is True
    assert result.key_fingerprint == fp
    assert len(result.manifest_sha256) == 64


def test_verify_detects_manifest_tampering(tmp_path: Path) -> None:
    priv, pub, _ = generate_keypair(tmp_path / "keys")
    bundle = sign_manifest({"status": "FAILED", "client_name": "Acme"}, priv)

    tampered = copy.deepcopy(bundle)
    tampered["manifest"]["status"] = "PASSED"

    result = verify_proof_bundle(tampered, pub)
    assert result.valid is False
    assert "Tampering detected" in result.reason


def test_verify_detects_wrong_public_key(tmp_path: Path) -> None:
    priv1, _, _ = generate_keypair(tmp_path / "k1")
    _, pub2, _ = generate_keypair(tmp_path / "k2")

    bundle = sign_manifest({"status": "PASSED"}, priv1)
    result = verify_proof_bundle(bundle, pub2)
    assert result.valid is False
    assert "fingerprint mismatch" in result.reason.lower()


def test_verify_detects_corrupted_signature_even_with_updated_hash(tmp_path: Path) -> None:
    priv, pub, _ = generate_keypair(tmp_path / "keys")
    bundle = sign_manifest({"status": "PASSED"}, priv)

    tampered = copy.deepcopy(bundle)
    # Flip a character in base64 signature
    sig_val = tampered["signature"]["value"]
    flipped = ("A" if sig_val[0] != "A" else "B") + sig_val[1:]
    tampered["signature"]["value"] = flipped

    result = verify_proof_bundle(tampered, pub)
    assert result.valid is False


def test_sha256_file_streaming(tmp_path: Path) -> None:
    sample = tmp_path / "data.bin"
    sample.write_bytes(b"restore-prove-evidence" * 1000)
    digest = sha256_file(sample)
    assert len(digest) == 64
    assert digest == sha256_file(sample)
