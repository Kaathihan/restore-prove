"""Cryptographic primitives for Ed25519 keygen, SHA-256 hashing, signing, and verification."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Outcome of verifying a signed proof bundle against a public key."""

    valid: bool
    reason: str
    key_fingerprint: str
    manifest_sha256: str


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    """Compute SHA-256 hex digest for a file by streaming in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(data: dict[str, Any]) -> bytes:
    """Serialize a dictionary into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Compute a stable SHA-256 fingerprint over the raw 32-byte Ed25519 public key."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return sha256_bytes(raw)


def generate_keypair(out_dir: Path, prefix: str = "restore_prove") -> tuple[Path, Path, str]:
    """Generate an Ed25519 keypair in `out_dir` and return (priv_path, pub_path, fingerprint)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    priv_key = Ed25519PrivateKey.generate()
    pub_key = priv_key.public_key()

    priv_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path = out_dir / f"{prefix}.key"
    pub_path = out_dir / f"{prefix}.pub"

    priv_path.write_bytes(priv_pem)
    os.chmod(priv_path, 0o600)
    pub_path.write_bytes(pub_pem)
    os.chmod(pub_path, 0o644)

    return priv_path, pub_path, public_key_fingerprint(pub_key)


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file."""
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519 private key in {path}, got {type(key).__name__}.")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a PEM file."""
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"Expected Ed25519 public key in {path}, got {type(key).__name__}.")
    return key


def sign_manifest(manifest: dict[str, Any], private_key_path: Path) -> dict[str, Any]:
    """Sign a proof manifest dictionary and return the complete proof bundle."""
    priv_key = load_private_key(private_key_path)
    pub_key = priv_key.public_key()

    payload = canonical_json(manifest)
    manifest_hash = sha256_bytes(payload)
    sig_bytes = priv_key.sign(payload)

    return {
        "manifest": manifest,
        "signature": {
            "algorithm": "Ed25519",
            "key_fingerprint": public_key_fingerprint(pub_key),
            "manifest_sha256": manifest_hash,
            "value": base64.b64encode(sig_bytes).decode("ascii"),
        },
    }


def verify_proof_bundle(bundle: dict[str, Any], public_key_path: Path) -> VerifyResult:
    """Verify a signed proof bundle against an Ed25519 public key."""
    if not isinstance(bundle, dict) or "manifest" not in bundle or "signature" not in bundle:
        return VerifyResult(
            valid=False,
            reason="Malformed proof bundle: missing 'manifest' or 'signature' block.",
            key_fingerprint="",
            manifest_sha256="",
        )

    manifest = bundle["manifest"]
    sig_block = bundle["signature"]
    if not isinstance(manifest, dict) or not isinstance(sig_block, dict):
        return VerifyResult(
            valid=False,
            reason="Malformed proof bundle: 'manifest' and 'signature' must be objects.",
            key_fingerprint="",
            manifest_sha256="",
        )

    algorithm = sig_block.get("algorithm")
    if algorithm != "Ed25519":
        return VerifyResult(
            valid=False,
            reason=f"Unsupported signature algorithm: {algorithm!r}.",
            key_fingerprint=str(sig_block.get("key_fingerprint", "")),
            manifest_sha256=str(sig_block.get("manifest_sha256", "")),
        )

    pub_key = load_public_key(public_key_path)
    expected_fp = public_key_fingerprint(pub_key)
    claimed_fp = str(sig_block.get("key_fingerprint", ""))

    payload = canonical_json(manifest)
    actual_hash = sha256_bytes(payload)
    claimed_hash = str(sig_block.get("manifest_sha256", ""))

    if claimed_hash != actual_hash:
        return VerifyResult(
            valid=False,
            reason=(
                "Tampering detected: manifest SHA-256 mismatch "
                f"(claimed {claimed_hash[:12]}..., actual {actual_hash[:12]}...)."
            ),
            key_fingerprint=expected_fp,
            manifest_sha256=actual_hash,
        )

    if claimed_fp and claimed_fp != expected_fp:
        return VerifyResult(
            valid=False,
            reason=(
                "Key fingerprint mismatch: proof was signed by a different key "
                f"(claimed {claimed_fp[:12]}..., provided {expected_fp[:12]}...)."
            ),
            key_fingerprint=expected_fp,
            manifest_sha256=actual_hash,
        )

    raw_sig = sig_block.get("value")
    if not isinstance(raw_sig, str):
        return VerifyResult(
            valid=False,
            reason="Malformed signature: missing base64 signature value.",
            key_fingerprint=expected_fp,
            manifest_sha256=actual_hash,
        )

    try:
        sig_bytes = base64.b64decode(raw_sig, validate=True)
    except Exception as exc:
        return VerifyResult(
            valid=False,
            reason=f"Malformed base64 signature: {exc}",
            key_fingerprint=expected_fp,
            manifest_sha256=actual_hash,
        )

    try:
        pub_key.verify(sig_bytes, payload)
    except InvalidSignature:
        return VerifyResult(
            valid=False,
            reason="Invalid Ed25519 cryptographic signature: proof bundle failed verification.",
            key_fingerprint=expected_fp,
            manifest_sha256=actual_hash,
        )

    return VerifyResult(
        valid=True,
        reason="Ed25519 signature and manifest SHA-256 verified.",
        key_fingerprint=expected_fp,
        manifest_sha256=actual_hash,
    )
