"""Verifiable evidence provenance and signing (audit A6 / spec S6).

Builds a hash-chained, HMAC-SHA256-signed evidence manifest from a pipeline or
gate result so that any tampering with an evidence record, reordering of the
records, or substitution of the signature is detectable at verification time.

Design rules:

- The signing key is operator-supplied and loaded ONLY from outside the
  repository: an explicit path via parameter, or the environment variable
  ``ISTARI_EVIDENCE_KEY_FILE``. There is no repo-relative default and the key
  is never committed. A key path that resolves inside the repository is
  refused.
- Missing or unusable key means signing is refused explicitly (fail closed,
  recorded as an error); a manifest is never silently presented as signed.
- Verification recomputes the hash chain and the HMAC and returns per-record
  verdicts. An unsigned manifest fails verification.
- Everything is offline: no network access anywhere in this module.

CLI (offline):

    python3 -m harness.gate.evidence_signing sign <evidence.json> [-o manifest.json] [--key-file PATH]
    python3 -m harness.gate.evidence_signing verify <manifest.json> [--key-file PATH]

The ``evidence.json`` input may be a full pipeline result (``candidate`` plus
``phases`` or ``records``) or any JSON object; ``records`` is taken from the
``records`` key, else from ``phases``, else the whole object becomes one record.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from harness.gate.integrity import sha256_bytes

MANIFEST_VERSION = 1
GENERATOR_NAME = "istari-evidence-signing"
GENERATOR_VERSION = "1.0.0"
SIGNATURE_ALGORITHM = "HMAC-SHA256"
KEY_ENV_VAR = "ISTARI_EVIDENCE_KEY_FILE"

# Repository root: this file lives at <repo>/harness/gate/evidence_signing.py.
_REPO_ROOT = Path(__file__).resolve().parents[2]


class EvidenceKeyError(Exception):
    """Raised when no usable operator signing key is available (fail closed)."""


def canonical_json(value: Any) -> bytes:
    """Return the canonical UTF-8 JSON encoding used for hashing and signing."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_tool_versions() -> dict[str, str]:
    return {"python": platform.python_version()}


def chain_records(records: Sequence[Any]) -> list[str]:
    """Hash-chain ``records`` in order.

    ``chain[0] = sha256(canonical(record_0))`` and
    ``chain[i] = sha256(chain[i-1] || canonical(record_i))``, so tampering with
    any record or reordering the list breaks every subsequent chain value.
    """
    chain: list[str] = []
    previous = ""
    for record in records:
        previous = sha256_bytes(previous.encode("utf-8") + canonical_json(record))
        chain.append(previous)
    return chain


def load_signing_key(key_file: str | os.PathLike[str] | None = None) -> bytes:
    """Load the operator signing key from outside the repository.

    Resolution order: the explicit ``key_file`` parameter, then the
    ``ISTARI_EVIDENCE_KEY_FILE`` environment variable. There is no
    repo-relative default. Raises :class:`EvidenceKeyError` when no key is
    configured, the file is missing or empty, or the resolved path lies inside
    the repository (fail closed).
    """
    source = key_file if key_file is not None else os.environ.get(KEY_ENV_VAR)
    if source is None or str(source).strip() == "":
        raise EvidenceKeyError(
            "no signing key configured: pass --key-file or set "
            f"{KEY_ENV_VAR} to a key file outside the repository"
        )
    path = Path(source)
    resolved = path.resolve()
    try:
        resolved.relative_to(_REPO_ROOT)
    except ValueError:
        pass
    else:
        raise EvidenceKeyError(
            f"signing key must live outside the repository: {resolved}"
        )
    if not resolved.is_file():
        raise EvidenceKeyError(f"signing key file not found: {resolved}")
    key = resolved.read_bytes()
    if not key:
        raise EvidenceKeyError(f"signing key file is empty: {resolved}")
    return key


def build_manifest(
    candidate: Any,
    records: Sequence[Any],
    generator: dict | None = None,
    tool_versions: dict | None = None,
    created_at: str | None = None,
) -> dict:
    """Build an unsigned evidence manifest with provenance metadata and chain.

    The manifest records the candidate identity, generator name and version,
    available tool versions (scanners, Python), the UTC creation timestamp and
    the ordered evidence records together with their hash chain. It carries no
    signature until :func:`sign_manifest` is called.
    """
    records = list(records)
    return {
        "manifest_version": MANIFEST_VERSION,
        "candidate": candidate,
        "generator": generator
        or {"name": GENERATOR_NAME, "version": GENERATOR_VERSION},
        "tool_versions": {**_default_tool_versions(), **(tool_versions or {})},
        "created_at": created_at or _utc_now(),
        "records": records,
        "chain": chain_records(records),
        "signature": None,
    }


def _signing_payload(manifest: dict) -> bytes:
    """Canonical bytes of the manifest excluding the signature field."""
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    return canonical_json(unsigned)


def sign_manifest(
    manifest: dict,
    key_file: str | os.PathLike[str] | None = None,
    key: bytes | None = None,
) -> dict:
    """Return a copy of ``manifest`` signed with HMAC-SHA256.

    The key is loaded via :func:`load_signing_key` (parameter or
    ``ISTARI_EVIDENCE_KEY_FILE``); a missing or unusable key raises
    :class:`EvidenceKeyError` — signing is refused explicitly, never silently
    skipped.
    """
    if key is None:
        key = load_signing_key(key_file)
    signed = dict(manifest)
    signed["signature"] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "value": hmac.new(key, _signing_payload(manifest), hashlib.sha256).hexdigest(),
    }
    return signed


def verify_manifest(
    manifest: dict,
    key_file: str | os.PathLike[str] | None = None,
    key: bytes | None = None,
) -> dict:
    """Verify the hash chain and HMAC signature of ``manifest``.

    Returns a result dict with ``ok`` (overall verdict), ``chain_ok``,
    ``signature_ok``, per-record verdicts in ``records`` (each with ``index``
    and ``chain_ok``) and human-readable ``errors``. An unsigned manifest
    fails verification.
    """
    errors: list[str] = []
    records = manifest.get("records") or []
    stored_chain = manifest.get("chain") or []

    recomputed = chain_records(records)
    chain_ok = recomputed == stored_chain
    record_verdicts: list[dict] = []
    for index, (expected, actual) in enumerate(zip(stored_chain, recomputed)):
        record_verdicts.append({"index": index, "chain_ok": expected == actual})
    if len(record_verdicts) < len(stored_chain) or len(record_verdicts) < len(
        recomputed
    ):
        chain_ok = False
    if not chain_ok:
        errors.append("hash chain mismatch: records were tampered with or reordered")

    signature = manifest.get("signature")
    signature_ok = False
    if not isinstance(signature, dict) or not signature.get("value"):
        errors.append("manifest is unsigned")
    else:
        if key is None:
            try:
                key = load_signing_key(key_file)
            except EvidenceKeyError as exc:
                errors.append(f"cannot verify signature: {exc}")
                key = None
        if key is not None:
            expected = hmac.new(
                key, _signing_payload(manifest), hashlib.sha256
            ).hexdigest()
            signature_ok = hmac.compare_digest(expected, str(signature["value"]))
            if not signature_ok:
                errors.append("HMAC signature mismatch: wrong key or tampered manifest")

    return {
        "ok": chain_ok and signature_ok and not errors,
        "chain_ok": chain_ok,
        "signature_ok": signature_ok,
        "records": record_verdicts,
        "errors": errors,
    }


def _records_from_evidence(data: Any) -> list[Any]:
    if isinstance(data, dict):
        if isinstance(data.get("records"), list):
            return data["records"]
        if isinstance(data.get("phases"), list):
            return data["phases"]
    return [data]


def _cmd_sign(args: argparse.Namespace) -> int:
    try:
        data = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read evidence file: {exc}", file=sys.stderr)
        return 2
    candidate = data.get("candidate", {}) if isinstance(data, dict) else {}
    tool_versions = data.get("tool_versions") if isinstance(data, dict) else None
    try:
        manifest = build_manifest(
            candidate,
            _records_from_evidence(data),
            tool_versions=tool_versions if isinstance(tool_versions, dict) else None,
        )
        signed = sign_manifest(manifest, key_file=args.key_file)
    except EvidenceKeyError as exc:
        print(f"refused: signing key unavailable (fail closed): {exc}", file=sys.stderr)
        return 2
    out_path = Path(args.output) if args.output else Path(args.evidence).with_suffix(
        ".signed.json"
    )
    out_path.write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"signed manifest written to {out_path}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read manifest: {exc}", file=sys.stderr)
        return 2
    try:
        result = verify_manifest(manifest, key_file=args.key_file)
    except EvidenceKeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for verdict in result["records"]:
        status = "OK" if verdict["chain_ok"] else "FAIL"
        print(f"record {verdict['index']}: {status}")
    for error in result["errors"]:
        print(f"error: {error}", file=sys.stderr)
    verdict = "OK" if result["ok"] else "FAIL"
    print(f"{verdict}: manifest {args.manifest}")
    return 0 if result["ok"] else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m harness.gate.evidence_signing",
        description="Build and verify hash-chained, signed evidence manifests (offline).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    sign_parser = subparsers.add_parser("sign", help="sign an evidence file")
    sign_parser.add_argument("evidence", help="path to the evidence JSON file")
    sign_parser.add_argument(
        "-o", "--output", default=None, help="output manifest path (default: <evidence>.signed.json)"
    )
    sign_parser.add_argument(
        "--key-file",
        default=None,
        help=f"signing key file outside the repository (default: ${KEY_ENV_VAR})",
    )
    sign_parser.set_defaults(handler=_cmd_sign)

    verify_parser = subparsers.add_parser("verify", help="verify a signed manifest")
    verify_parser.add_argument("manifest", help="path to the manifest JSON file")
    verify_parser.add_argument(
        "--key-file",
        default=None,
        help=f"signing key file outside the repository (default: ${KEY_ENV_VAR})",
    )
    verify_parser.set_defaults(handler=_cmd_verify)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())