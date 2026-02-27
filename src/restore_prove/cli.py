"""Command-line interface for restore-prove."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from restore_prove import __version__
from restore_prove.crypto import generate_keypair, verify_proof_bundle
from restore_prove.models import VerificationPlan
from restore_prove.runner import run_verification


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="restore-prove",
        description=(
            "Immutable Proof-of-Restore Verification Runner for MSP backup auditing "
            "and compliance (HIPAA, CMMC, SOC 2, cyber-insurance)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_keygen = subparsers.add_parser(
        "keygen",
        help="Generate an Ed25519 signing keypair for proof bundles.",
    )
    p_keygen.add_argument(
        "--out-dir",
        type=Path,
        default=Path("./keys"),
        help="Directory where the keypair will be written (default: ./keys).",
    )
    p_keygen.add_argument(
        "--prefix",
        default="restore_prove",
        help="Filename prefix for the generated .key and .pub files (default: restore_prove).",
    )

    # run
    p_run = subparsers.add_parser(
        "run",
        help="Execute a verification plan in an isolated sandbox and emit signed proof artifacts.",
    )
    p_run.add_argument(
        "--plan",
        type=Path,
        required=True,
        help="Path to declarative verification plan JSON (plan.json).",
    )
    p_run.add_argument(
        "--key",
        type=Path,
        required=True,
        help="Path to Ed25519 private key (.key) for signing the proof manifest.",
    )
    p_run.add_argument(
        "--out-dir",
        type=Path,
        default=Path("./proofs"),
        help="Directory where proof JSON and Markdown/HTML certificates will be written.",
    )

    # verify
    p_verify = subparsers.add_parser(
        "verify",
        help="Independently verify a signed proof bundle against an Ed25519 public key.",
    )
    p_verify.add_argument(
        "--proof",
        type=Path,
        required=True,
        help="Path to signed proof JSON bundle (*_proof.json).",
    )
    p_verify.add_argument(
        "--pubkey",
        type=Path,
        required=True,
        help="Path to Ed25519 public key (.pub).",
    )

    return parser


def _cmd_keygen(args: argparse.Namespace) -> int:
    priv_path, pub_path, fingerprint = generate_keypair(args.out_dir, prefix=args.prefix)
    print("Generated Ed25519 signing keypair:")
    print(f"  Private key : {priv_path}")
    print(f"  Public key  : {pub_path}")
    print(f"  Fingerprint : {fingerprint}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    plan_path: Path = args.plan.resolve()
    if not plan_path.is_file():
        print(f"Error: verification plan not found: {plan_path}", file=sys.stderr)
        return 1
    if not args.key.is_file():
        print(f"Error: private key not found: {args.key}", file=sys.stderr)
        return 1

    plan = VerificationPlan.from_file(plan_path)
    artifacts = run_verification(
        plan=plan,
        private_key_path=args.key,
        out_dir=args.out_dir,
        base_dir=plan_path.parent,
    )

    manifest = artifacts.bundle["manifest"]
    sig = artifacts.bundle["signature"]
    print(f"Proof ID      : {manifest['proof_id']}")
    print(f"Client        : {manifest['client_name']}")
    print(f"Status        : {manifest['status']}")
    print(f"RTO Measured  : {manifest['rto_measured_ms']} ms")
    print(f"Sandbox Clean : {manifest['sandbox_cleaned']}")
    print(f"Manifest Hash : {sig['manifest_sha256']}")
    print("Outputs:")
    print(f"  Proof JSON  : {artifacts.proof_json_path}")
    print(f"  Markdown    : {artifacts.markdown_path}")
    print(f"  HTML        : {artifacts.html_path}")

    return 0 if manifest["status"] == "PASSED" else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    if not args.proof.is_file():
        print(f"Error: proof bundle not found: {args.proof}", file=sys.stderr)
        return 1
    if not args.pubkey.is_file():
        print(f"Error: public key not found: {args.pubkey}", file=sys.stderr)
        return 1

    bundle = json.loads(args.proof.read_text(encoding="utf-8"))
    result = verify_proof_bundle(bundle, args.pubkey)

    status_label = "VALID" if result.valid else "INVALID"
    print(f"Verification  : {status_label}")
    print(f"Reason        : {result.reason}")
    print(f"Fingerprint   : {result.key_fingerprint}")
    print(f"Manifest Hash : {result.manifest_sha256}")
    return 0 if result.valid else 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `restore-prove` console script."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "keygen":
        return _cmd_keygen(args)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "verify":
        return _cmd_verify(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
