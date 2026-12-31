"""Real phase adapters: GitHub acquisition, inspection, scanning, dependency review,
sandbox build, trusted test execution and evidence verification.

Network is restricted to api.github.com and codeload.github.com over HTTPS with
bounded redirects and no credentials. Nothing retrieved is ever executed outside
the disposable sandbox, and only allowlisted unittest commands built from our own
inspection inventory are ever run. The phase-6 govulncheck bridge is advisory
only: it runs an operator-configured binary offline against a local vulnerability
database with a strict argv allowlist, a scrubbed environment and ``shell=False``,
and it never changes an allow/deny verdict. The binary is operator-configured via
``GOVULNCHECK_BIN`` and the local database directory via ``GOVULNCHECK_DB_DIR``
(both read at call time, strictly validated); the harness never searches PATH or
the home directory, and unconfigured or invalid values degrade to an explicit
skip.

Threading boundary (F3/R4-A3, completed by the A3 remainder / T11): the
scanner bridges used to apply resource limits through a ``preexec_fn`` hook,
which per the Python subprocess documentation is not safe in multithreaded
contexts — the fork can deadlock in the child between fork and exec. The
govulncheck bridge now applies its limits through the spawn-safe
``harness/deterministic/rlaunch.py`` launcher (the same mechanism as
``harness/gate/scanners.py`` and the sandbox child launch): the parent uses a
plain ``subprocess.Popen`` (no ``preexec_fn`` anywhere) and the launcher
applies the limits in its own single-threaded process before ``os.execv`` of
the scanner. ``_apply_scanner_limits`` remains as the in-process applier for
the platform-degradation path (no ``resource`` module: every limit recorded
NOT applied, scanner launches directly).
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11 only
    # TOML manifest parsing degrades to a recorded unparsed_manifest
    # risk (see _toml_loads); the module stays importable.
    tomllib = None  # type: ignore[assignment]
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable

try:  # F4/R3-resource-import-portability: the Unix-only resource module is
    # optional; without it this module stays importable and the scanner
    # limits degrade to a recorded NOT applied (see _apply_scanner_limits).
    import resource
except ImportError:  # pragma: no cover - platform-dependent
    resource = None  # type: ignore[assignment]

# S3/R3-S2: the root identity-gate degradation contract is user-visible
# evidence text shared with harness/gate/scanners.py. It lives in the neutral
# harness.evidence_contract module — which imports neither harness layer, so
# there is no layering cycle — and both modules consume it, so the mirrored
# strings cannot drift.
from harness.evidence_contract import (
    ROOT_IDENTITY_GATE_DEGRADATION,
    identity_gate_degradations as _identity_gate_degradations,
)

from .models import Candidate, PhaseResult, PipelineContext, json_safe
from .phases import PHASES
from .pipeline import PhaseAdapters, scrub_approval_token
from .rlaunch import (
    STATE_EXEC_FAILED,
    STATE_REFUSED,
    STATE_USAGE_ERROR,
)
from .sandbox import (
    DEFAULT_LIMIT_POLICY,
    CommandResult,
    Sandbox,
    SandboxError,
)

USER_AGENT = "gandalf-deterministic-harness/1.0"
ALLOWED_HOSTS = frozenset({"api.github.com", "codeload.github.com"})
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 30.0
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024

COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+$")
PINNED_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
GO_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")

MAX_INVENTORY_FILES = 20000
MAX_INVENTORY_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 50000
MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024

INSTALL_SCRIPT_NAMES = frozenset(
    {"install.sh", "bootstrap.sh", "setup.sh", "preinstall.sh", "postinstall.sh"}
)
PYTHON_SETUP_NAMES = frozenset({"setup.py", "setup.cfg"})
CONFIG_MANIFEST_NAMES = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.mod",
        "go.sum",
        "Cargo.toml",
        "Cargo.lock",
        "Gemfile",
        "Gemfile.lock",
        "pom.xml",
        "build.gradle",
        "Makefile",
        "Dockerfile",
        "poetry.lock",
        "uv.lock",
    }
)
BINARY_EXTENSIONS = frozenset(
    {
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".bin",
        ".o",
        ".a",
        ".lib",
        ".class",
        ".jar",
        ".pyc",
        ".pyo",
        ".wasm",
        ".node",
        ".ko",
        ".elf",
    }
)
HOOK_DIR_NAMES = frozenset({".githooks", ".husky"})
INSTALL_LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare")
MANIFEST_NAMES = (
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "go.mod",
    "Cargo.toml",
    "Gemfile.lock",
)

TEST_TIMEOUT_SECONDS = 30
MAX_TEST_COMMANDS = 50
EXCLUDED_TEST_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        ".venv",
        "venv",
        "dist",
        "build",
        "__pycache__",
    }
)
SECRET_ENV_RE = re.compile(
    r"(TOKEN|SECRET|PASSW|CREDENTIAL|AUTH|API_KEY|ACCESS_KEY|PRIVATE_KEY"
    r"|^AWS_|^GITHUB_|^GH_|^OPENAI_|^ANTHROPIC_)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# S4 (audit-2): operator-selectable security gate profile
#
# Mirrors harness.gate.security_gate.GATE_PROFILES; the gate module stays
# lazily imported by phase 5 so an unavailable gate degrades to an explicit
# failure. Security-result evaluations (the main pipeline flow) use strict by
# default; the gate library default (evaluate_gate -> normal) is unchanged,
# so existing library callers are not silently broken.
# ---------------------------------------------------------------------------

GATE_PROFILES = ("strict", "normal", "exploratory")
DEFAULT_GATE_PROFILE = "strict"

# ---------------------------------------------------------------------------
# S5 (audit-2): explicit phase-8 test outcomes
#
# Three outcomes must stay distinguishable through the public interface:
# tests executed and passed; repository has no tests (explicit NOT
# APPLICABLE, never a success); tests not executed because of a problem.
# "failed" (executed, not satisfactory) is the historical failure case.
# ---------------------------------------------------------------------------

TEST_OUTCOME_PASSED = "passed"
TEST_OUTCOME_NOT_APPLICABLE = "NOT APPLICABLE"
TEST_OUTCOME_NOT_EXECUTED = "NOT EXECUTED"
TEST_OUTCOME_FAILED = "failed"


class UnsafeArchiveError(RuntimeError):
    """Raised when a tarball contains paths or members we refuse to extract."""


class InventoryError(RuntimeError):
    """Raised when the inspected tree exceeds inventory limits."""


class HttpFetchError(RuntimeError):
    """Raised when an allowlisted HTTP fetch returns an unusable response."""


class RedirectError(RuntimeError):
    """Raised when a redirect leaves the allowlisted GitHub hosts."""


def validate_gate_profile(value: Any) -> str:
    """Validates an operator-selected security gate profile (S4).

    Returns the profile unchanged; raises ValueError naming the valid
    profiles for anything else, so an invalid selection fails closed at
    every entry point instead of silently falling back to a default.
    """
    if not isinstance(value, str) or value not in GATE_PROFILES:
        raise ValueError(
            f"unknown gate profile {value!r}; expected one of {GATE_PROFILES}"
        )
    return value


# ---------------------------------------------------------------------------
# Result helpers
# ---------------------------------------------------------------------------


def _result(number: int, passed: bool, evidence: dict) -> PhaseResult:
    spec = PHASES[number - 1]
    return PhaseResult(
        number=spec.number,
        name=spec.name,
        passed=bool(passed),
        condition=spec.condition_to_advance,
        evidence=evidence,
    )


# ---------------------------------------------------------------------------
# Commit pinning and network policy
# ---------------------------------------------------------------------------


def is_pinned_commit(value: Any) -> bool:
    return isinstance(value, str) and bool(COMMIT_RE.fullmatch(value))


def normalize_commit(value: Any) -> str:
    if isinstance(value, str) and COMMIT_RE.fullmatch(value):
        return value.lower()
    raise ValueError("commit must be a 40-hex commit SHA")


def ensure_allowed_url(url: str) -> urllib.parse.SplitResult:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise ValueError(f"only https URLs are allowed: {url!r}")
    hostname = (parts.hostname or "").lower()
    if hostname not in ALLOWED_HOSTS:
        raise ValueError(f"host is not allowlisted: {hostname!r}")
    if parts.port not in (None, 443):
        raise ValueError(f"non-standard port is not allowed: {parts.port}")
    if parts.username or parts.password:
        raise ValueError("credentials in URLs are not allowed")
    return parts


class RestrictedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows only bounded redirects that stay on the allowlisted HTTPS hosts."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            ensure_allowed_url(newurl)
        except ValueError as exc:
            raise RedirectError(f"redirect refused: {exc}") from exc
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get(
    url: str, *, timeout: float = DEFAULT_TIMEOUT, max_bytes: int = MAX_DOWNLOAD_BYTES
) -> bytes:
    ensure_allowed_url(url)
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
        },
    )
    opener = urllib.request.build_opener(RestrictedRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", None) or response.getcode()
            if status != 200:
                raise HttpFetchError(f"unexpected HTTP status {status} for {url}")
            data = response.read(max_bytes + 1)
    except HttpFetchError:
        raise
    except RedirectError:
        raise
    except Exception as exc:
        raise HttpFetchError(f"request to {url} failed: {type(exc).__name__}: {exc}") from exc
    if len(data) > max_bytes:
        raise HttpFetchError(f"response from {url} exceeds {max_bytes} bytes")
    return data


# ---------------------------------------------------------------------------
# Archive extraction (no execution, no links, no devices, no traversal)
# ---------------------------------------------------------------------------


def safe_extract(archive: Path | str, dest: Path | str) -> Path:
    archive_path = Path(archive)
    dest_path = Path(dest)
    dest_path.mkdir(parents=True, exist_ok=True)
    try:
        tar = tarfile.open(archive_path, "r:*")
    except (tarfile.TarError, OSError) as exc:
        raise UnsafeArchiveError(f"cannot open archive: {exc}") from exc
    with tar:
        members = tar.getmembers()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise UnsafeArchiveError(
                f"archive has too many members: {len(members)}"
            )
        total = 0
        for member in members:
            name = member.name
            if not name:
                raise UnsafeArchiveError("archive member with empty name")
            if name.startswith("/") or PurePosixPath(name).is_absolute():
                raise UnsafeArchiveError(f"absolute path in archive: {name!r}")
            parts = PurePosixPath(name).parts
            if any(part == ".." for part in parts):
                raise UnsafeArchiveError(f"path traversal in archive: {name!r}")
            if member.issym():
                raise UnsafeArchiveError(f"symlink in archive: {name!r}")
            if member.islnk():
                raise UnsafeArchiveError(f"hardlink in archive: {name!r}")
            if member.ischr() or member.isblk() or member.isfifo():
                raise UnsafeArchiveError(f"device or fifo in archive: {name!r}")
            if not (member.isfile() or member.isdir()):
                raise UnsafeArchiveError(
                    f"unsupported member type in archive: {name!r}"
                )
            total += max(member.size, 0)
            if total > MAX_ARCHIVE_BYTES:
                raise UnsafeArchiveError(
                    f"archive expands beyond {MAX_ARCHIVE_BYTES} bytes"
                )
        try:
            tar.extractall(dest_path, members=members, filter="data")
        except tarfile.FilterError as exc:
            raise UnsafeArchiveError(f"archive rejected by data filter: {exc}") from exc
        except tarfile.TarError as exc:
            raise UnsafeArchiveError(f"cannot extract archive: {exc}") from exc
    children = sorted(dest_path.iterdir())
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return dest_path


# ---------------------------------------------------------------------------
# Phase 1: search
# ---------------------------------------------------------------------------


def adapter_search(ctx: PipelineContext) -> PhaseResult:
    candidate = ctx.candidate
    owner = candidate.owner.strip() if isinstance(candidate.owner, str) else ""
    repo = candidate.repo.strip() if isinstance(candidate.repo, str) else ""
    problems = []
    if not OWNER_RE.fullmatch(owner):
        problems.append(f"invalid owner: {candidate.owner!r}")
    if not REPO_RE.fullmatch(repo) or repo in (".", ".."):
        problems.append(f"invalid repo: {candidate.repo!r}")
    if problems:
        return _result(
            1,
            False,
            {"error": "; ".join(problems), "query": candidate.query},
        )
    url = f"https://github.com/{owner}/{repo}"
    return _result(
        1,
        True,
        {"url": url, "query": candidate.query, "owner": owner, "repo": repo},
    )


# ---------------------------------------------------------------------------
# Phase 2: verify owner and repo via the GitHub API
# ---------------------------------------------------------------------------


def adapter_verify(ctx: PipelineContext) -> PhaseResult:
    candidate = ctx.candidate
    expected = f"{candidate.owner}/{candidate.repo}"
    url = f"https://api.github.com/repos/{candidate.owner}/{candidate.repo}"
    base = {"url": url, "expected": expected}
    try:
        payload = json.loads(_http_get(url).decode("utf-8"))
    except Exception as exc:
        return _result(
            2,
            False,
            {
                **base,
                "error": f"github api request failed: {type(exc).__name__}: {exc}",
            },
        )
    if not isinstance(payload, dict):
        return _result(
            2, False, {**base, "error": "unexpected github api payload"}
        )
    full_name = payload.get("full_name")
    verified = isinstance(full_name, str) and full_name.lower() == expected.lower()
    evidence = {
        **base,
        "full_name": full_name,
        "html_url": payload.get("html_url"),
        "default_branch": payload.get("default_branch"),
        "private": bool(payload.get("private", False)),
        "archived": bool(payload.get("archived", False)),
        "size_kb": payload.get("size"),
        "verified": verified,
    }
    if not verified:
        evidence["error"] = (
            f"full_name mismatch: expected {expected!r}, got {full_name!r}"
        )
    return _result(2, verified, evidence)


# ---------------------------------------------------------------------------
# Phase 3: download at a pinned commit, hash, safe extract
# ---------------------------------------------------------------------------


def adapter_download(ctx: PipelineContext) -> PhaseResult:
    candidate = ctx.candidate
    try:
        commit = normalize_commit(candidate.commit)
    except ValueError as exc:
        return _result(
            3,
            False,
            {"error": f"commit must be pinned: {exc}", "commit": candidate.commit},
        )
    url = (
        f"https://api.github.com/repos/{candidate.owner}/{candidate.repo}"
        f"/tarball/{commit}"
    )
    workdir = Path(ctx.workdir)
    tarball_path = workdir / f"{candidate.repo}-{commit}.tar.gz"
    try:
        data = _http_get(url)
    except Exception as exc:
        return _result(
            3,
            False,
            {
                "error": f"tarball download failed: {type(exc).__name__}: {exc}",
                "url": url,
                "commit": commit,
            },
        )
    digest = hashlib.sha256(data).hexdigest()
    tarball_path.parent.mkdir(parents=True, exist_ok=True)
    tarball_path.write_bytes(data)
    dest = workdir / "extract"
    try:
        root = safe_extract(tarball_path, dest)
    except UnsafeArchiveError as exc:
        return _result(
            3,
            False,
            {
                "error": f"unsafe archive: {exc}",
                "commit": commit,
                "tarball_sha256": digest,
                "tarball_url": url,
                "tarball_path": str(tarball_path),
                "executed": False,
            },
        )
    files_extracted = sum(1 for path in root.rglob("*") if path.is_file())
    return _result(
        3,
        True,
        {
            "commit": commit,
            "tarball_url": url,
            "tarball_path": str(tarball_path),
            "tarball_bytes": len(data),
            "tarball_sha256": digest,
            "root": str(root),
            "files_extracted": files_extracted,
            "executed": False,
        },
    )


# ---------------------------------------------------------------------------
# Phase 4: read-only inspection inventory, no execution
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_hook_path(parts: tuple[str, ...]) -> bool:
    if ".git" in parts and "hooks" in parts:
        return True
    if any(part in HOOK_DIR_NAMES for part in parts):
        return True
    return False


def _is_binary(path: Path, name_lower: str) -> bool:
    if any(name_lower.endswith(extension) for extension in BINARY_EXTENSIONS):
        return True
    try:
        with path.open("rb") as handle:
            chunk = handle.read(8192)
    except OSError:
        return False
    return b"\x00" in chunk


def _is_ci_config(parts: tuple[str, ...], name_lower: str) -> bool:
    if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows":
        return name_lower.endswith((".yml", ".yaml"))
    return False


def build_inventory(root: Path | str) -> dict:
    """Read-only inventory: relative path, size, sha256 and classification flags."""
    root_path = Path(root)
    entries: list[dict] = []
    flags: dict[str, list[str]] = {
        "install_scripts": [],
        "python_build": [],
        "hooks": [],
        "binaries": [],
        "config_manifests": [],
        "executables": [],
        "symlinks": [],
        "path_traversal": [],
    }
    total_bytes = 0
    config_names_lower = {name.lower() for name in CONFIG_MANIFEST_NAMES}
    for current, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames.sort()
        current_path = Path(current)
        for name in sorted(filenames):
            path = current_path / name
            rel = path.relative_to(root_path).as_posix()
            if len(entries) >= MAX_INVENTORY_FILES:
                raise InventoryError(
                    f"inventory exceeds {MAX_INVENTORY_FILES} files"
                )
            if path.is_symlink():
                flags["symlinks"].append(rel)
                entries.append(
                    {
                        "path": rel,
                        "size": 0,
                        "sha256": None,
                        "executable": False,
                        "symlink": True,
                        "flags": ["symlink"],
                    }
                )
                continue
            try:
                stat_result = path.stat()
                digest = _sha256_file(path)
            except OSError as exc:
                raise InventoryError(f"cannot read {rel}: {exc}") from exc
            size = stat_result.st_size
            total_bytes += size
            if total_bytes > MAX_INVENTORY_BYTES:
                raise InventoryError(
                    f"inventory exceeds {MAX_INVENTORY_BYTES} bytes"
                )
            name_lower = name.lower()
            parts = PurePosixPath(rel).parts
            entry_flags: list[str] = []
            executable = bool(stat_result.st_mode & 0o111)
            if executable:
                flags["executables"].append(rel)
                entry_flags.append("executable")
            if name in INSTALL_SCRIPT_NAMES:
                flags["install_scripts"].append(rel)
                entry_flags.append("install_script")
            elif name_lower in PYTHON_SETUP_NAMES:
                flags["python_build"].append(rel)
                entry_flags.append("python_build")
            if _is_hook_path(parts):
                flags["hooks"].append(rel)
                entry_flags.append("hook")
            if _is_binary(path, name_lower):
                flags["binaries"].append(rel)
                entry_flags.append("binary")
            if (
                name in CONFIG_MANIFEST_NAMES
                or name_lower in config_names_lower
                or _is_ci_config(parts, name_lower)
            ):
                flags["config_manifests"].append(rel)
                entry_flags.append("config_manifest")
            entries.append(
                {
                    "path": rel,
                    "size": size,
                    "sha256": digest,
                    "executable": executable,
                    "symlink": False,
                    "flags": sorted(set(entry_flags)),
                }
            )
    entries.sort(key=lambda entry: entry["path"])
    sha256_manifest = {
        entry["path"]: entry["sha256"]
        for entry in entries
        if entry["sha256"] is not None
    }
    return {
        "inventory": entries,
        "flags": flags,
        "sha256_manifest": sha256_manifest,
        "file_count": len(entries),
        "total_bytes": total_bytes,
    }


def adapter_inspect(ctx: PipelineContext) -> PhaseResult:
    root_value = (ctx.evidence.get("download") or {}).get("root")
    if not root_value:
        return _result(
            4,
            False,
            {"error": "no downloaded root available for inspection",
             "no_execution": True, "executed": False},
        )
    root = Path(root_value)
    if not root.is_dir():
        return _result(
            4,
            False,
            {
                "error": f"downloaded root is not a directory: {root}",
                "root": str(root),
                "no_execution": True,
                "executed": False,
            },
        )
    try:
        summary = build_inventory(root)
    except InventoryError as exc:
        return _result(
            4,
            False,
            {
                "error": str(exc),
                "root": str(root),
                "no_execution": True,
                "executed": False,
            },
        )
    return _result(
        4,
        True,
        {
            "root": str(root),
            "file_count": summary["file_count"],
            "total_bytes": summary["total_bytes"],
            "inventory": summary["inventory"],
            "flags": summary["flags"],
            # Security-gate compatible inspection shape (exact keys).
            "sha256_manifest": summary["sha256_manifest"],
            "install_scripts": summary["flags"]["install_scripts"],
            "hooks": summary["flags"]["hooks"],
            "binaries": summary["flags"]["binaries"],
            "symlinks": summary["flags"]["symlinks"],
            "path_traversal": summary["flags"]["path_traversal"],
            "integrity_mismatches": [],
            "no_execution": True,
            "executed": False,
        },
    )


# ---------------------------------------------------------------------------
# Phase 5: static scan through the security gate (lazy imports)
# ---------------------------------------------------------------------------


def _scan_summary(scan: Any) -> dict:
    summary = {
        "name": getattr(scan, "name", "unknown"),
        "available": bool(getattr(scan, "available", False)),
        "ok": bool(getattr(scan, "ok", False)),
        "findings": json_safe(getattr(scan, "findings", 0)),
        "summary": json_safe(getattr(scan, "summary", "")),
    }
    # Analyzer-process hardening (A3/S3): carry the scanner's result
    # provenance and failure classification into the phase-5 evidence when
    # the scan result provides them (additive; absent for foreign shapes).
    provenance = getattr(scan, "provenance", None)
    if provenance:
        summary["provenance"] = json_safe(provenance)
    failure = getattr(scan, "failure", None)
    if failure:
        summary["failure"] = json_safe(failure)
    # F9/R4-A5: carry the scanner's deployment-shape degradation signal into
    # the phase-5 evidence when present (additive; absent for foreign shapes
    # and empty for a normal deployment, keeping the evidence byte-identical).
    degradations = getattr(scan, "degradations", None)
    if degradations:
        summary["degradations"] = json_safe(degradations)
    return summary


def _capability_outcome(ctx: PipelineContext) -> tuple[bool, list] | None:
    """Evaluate the optional capability request; deny-only and fail closed.

    Returns ``None`` when either the policy or the request is absent, so the
    phase-5 result and evidence stay byte-identical to the unwired adapter.
    """
    policy = getattr(ctx, "capability_policy", None)
    request = getattr(ctx, "capability_request", None)
    if policy is None or request is None:
        return None
    token = getattr(request, "approval_token", None)
    try:
        from harness.gate.capability_check import check_capability

        capability_decision = check_capability(
            policy,
            getattr(request, "wizard", None),
            getattr(request, "tool", None),
            resource=getattr(request, "resource", None),
            approval_token=getattr(request, "approval_token", None),
        )
        capability_allow = getattr(capability_decision, "allow", False) is True
        capability_reasons = [
            json_safe(reason)
            for reason in (getattr(capability_decision, "reasons", ()) or ())
        ]
    except Exception as exc:  # noqa: BLE001 - fail closed on any check failure
        capability_allow = False
        # R4-002 (parity with the pipeline governance fix): record the
        # exception message with the token-scrubbing pass applied (token
        # occurrences replaced by [REDACTED]) so failures whose message
        # carries no secret stay diagnosable, while any embedded approval
        # token value is still redacted. The type name is always recorded
        # and the check stays fail closed.
        capability_reasons = [
            f"capability: check failed: {type(exc).__name__}: "
            f"{scrub_approval_token(str(exc), token)}"
        ]
    if not capability_allow and not capability_reasons:
        capability_reasons = ["capability: denied without reason"]
    # Defense in depth: scrub any occurrence of the approval token value
    # from the recorded reasons before they reach durable evidence.
    capability_reasons = [
        scrub_approval_token(reason, token)
        if isinstance(reason, str)
        else reason
        for reason in capability_reasons
    ]
    return (capability_allow, capability_reasons)


def adapter_static_scan(
    ctx: PipelineContext, *, gate_profile: str = DEFAULT_GATE_PROFILE
) -> PhaseResult:
    try:
        profile = validate_gate_profile(gate_profile)
    except ValueError as exc:
        return _result(
            5,
            False,
            {
                "error": str(exc),
                "gate_profile": gate_profile,
                "scanners": [],
                "analysis_completed": False,
            },
        )
    root_value = (ctx.evidence.get("download") or {}).get("root") or (
        ctx.evidence.get("inspect") or {}
    ).get("root")
    inspect_evidence = dict(ctx.evidence.get("inspect") or {})
    try:
        from harness.gate.scanners import run_all_scanners
        from harness.gate.security_gate import DeterministicSecurityGate
        from harness.probabilistic.interfaces import GateEvidence
    except Exception as exc:
        return _result(
            5,
            False,
            {
                "error": f"security gate unavailable: {type(exc).__name__}: {exc}",
                "gate_profile": profile,
                "scanners": [],
                "analysis_completed": False,
            },
        )
    if not root_value:
        return _result(
            5,
            False,
            {
                "error": "no downloaded root available for scanning",
                "gate_profile": profile,
                "scanners": [],
                "analysis_completed": False,
            },
        )
    root = Path(root_value)
    try:
        scans = list(run_all_scanners(root, timeout=120))
    except Exception as exc:
        return _result(
            5,
            False,
            {
                "error": f"scanner execution failed: {type(exc).__name__}: {exc}",
                "gate_profile": profile,
                "scanners": [],
                "analysis_completed": False,
            },
        )
    summaries = [_scan_summary(scan) for scan in scans]
    try:
        gate_evidence = GateEvidence(
            inspection=inspect_evidence,
            scans=tuple(scans),
            dependencies={},
        )
        # S4: the operator-selected profile is applied explicitly; the
        # strict profile blocks an incomplete scan set, so it can never be
        # presented as a successful security validation.
        decision = DeterministicSecurityGate(profile=profile).evaluate(
            gate_evidence
        )
        allow = getattr(decision, "allow", False) is True
        reasons = [
            json_safe(reason)
            for reason in (getattr(decision, "reasons", ()) or ())
        ]
    except Exception as exc:
        return _result(
            5,
            False,
            {
                "error": f"gate evaluation failed: {type(exc).__name__}: {exc}",
                "gate_profile": profile,
                "scanners": summaries,
                "analysis_completed": False,
            },
        )
    capability = _capability_outcome(ctx)
    if capability is not None:
        capability_allow, capability_reasons = capability
        allow = allow and capability_allow
        if not capability_allow:
            reasons.extend(capability_reasons)
    evidence = {
        "root": str(root),
        "scanners": summaries,
        "gate": {"allow": allow, "reasons": reasons},
        "analysis_completed": True,
        "gate_profile": profile,
    }
    if capability is not None:
        evidence["capability"] = {
            "allow": capability[0],
            "reasons": capability[1],
        }
    if not allow:
        evidence["error"] = "security gate denied"
    return _result(5, allow, evidence)


# ---------------------------------------------------------------------------
# Phase 6: dependency review
# ---------------------------------------------------------------------------


def _risk(
    kind: str, manifest: str, detail: str, severity: str, blocking: bool
) -> dict:
    return {
        "kind": kind,
        "manifest": manifest,
        "detail": detail,
        "severity": severity,
        "blocking": blocking,
    }


def _declared(
    manifest: str,
    name: str,
    spec: str,
    pinned: bool,
    source: str,
    scope: str,
) -> dict:
    return {
        "manifest": manifest,
        "name": name,
        "spec": spec,
        "pinned": bool(pinned),
        "source": source,
        "scope": scope,
    }


def _classify_spec_source(spec: str, npm: bool = False) -> str:
    value = (spec or "").strip().lower()
    if not value:
        return "registry"
    if value.startswith(("git+", "git://", "ssh://", "hg+", "svn+", "bzr+")):
        return "git"
    if npm and value.startswith("github:"):
        return "git"
    if value.startswith(("http://", "https://")):
        return "url"
    if value.startswith(("file:", "link:", "workspace:")) or value.startswith(
        (".", "/")
    ):
        return "local"
    return "registry"


def _requirement_pinned(spec: str) -> bool:
    if not spec:
        return False
    return bool(re.search(r"(^|,)\s*==", spec))


def _add_requirement(
    manifest: str, raw: str, declared: list, risks: list, scope: str = "runtime"
) -> None:
    text = raw.strip()
    if not text:
        return
    text = text.split(";", 1)[0].strip()
    match = re.match(
        r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?\s*(?P<spec>.*)$",
        text,
    )
    if not match:
        risks.append(
            _risk(
                "unparsed_requirement",
                manifest,
                f"cannot parse requirement: {text}",
                "medium",
                False,
            )
        )
        return
    name = match.group("name")
    spec = (match.group("spec") or "").strip()
    if spec.startswith("@"):
        target = spec[1:].strip()
        source = _classify_spec_source(target)
        declared.append(_declared(manifest, name, spec, False, source, scope))
        if source in ("url", "git", "local"):
            risks.append(
                _risk(
                    "url_dependency",
                    manifest,
                    f"{name} {spec}",
                    "high",
                    True,
                )
            )
        return
    pinned = _requirement_pinned(spec)
    declared.append(_declared(manifest, name, spec, pinned, "registry", scope))
    if not pinned:
        risks.append(
            _risk(
                "unpinned_dependency",
                manifest,
                f"{name}: {spec or '(no version)'}",
                "low",
                False,
            )
        )


def _parse_requirements_txt(
    manifest: str, text: str, declared: list, risks: list, scope: str = "runtime"
) -> None:
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("--hash"):
            continue
        if line.startswith("-"):
            option = line.split()[0]
            if option in ("-e", "--editable"):
                risks.append(
                    _risk(
                        "editable_dependency",
                        manifest,
                        line,
                        "high",
                        True,
                    )
                )
            elif option in (
                "-i",
                "--index-url",
                "--extra-index-url",
                "-f",
                "--find-links",
            ):
                risks.append(
                    _risk(
                        "alternate_index",
                        manifest,
                        line,
                        "high",
                        True,
                    )
                )
            else:
                risks.append(
                    _risk("options_line", manifest, line, "medium", False)
                )
            continue
        _add_requirement(manifest, line, declared, risks, scope)


def _toml_loads(text: str) -> dict:
    """Load TOML text, degrading clearly when tomllib is unavailable.

    On Python 3.11+ this is a plain ``tomllib.loads`` call; on older
    interpreters the ValueError is recorded by the manifest scanner as
    an ``unparsed_manifest`` risk (fail closed).
    """
    if tomllib is None:
        raise ValueError(
            "TOML manifest parsing requires tomllib (Python 3.11+)"
        )
    return tomllib.loads(text)


def _parse_pyproject(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    data = _toml_loads(text)
    project = data.get("project") or {}
    if isinstance(project, dict):
        for raw in project.get("dependencies") or []:
            if isinstance(raw, str):
                _add_requirement(manifest, raw, declared, risks, "runtime")
        optional = project.get("optional-dependencies") or {}
        if isinstance(optional, dict):
            for group, items in sorted(optional.items()):
                for raw in items or []:
                    if isinstance(raw, str):
                        _add_requirement(
                            manifest, raw, declared, risks, f"optional:{group}"
                        )
    build = data.get("build-system") or {}
    if isinstance(build, dict):
        for raw in build.get("requires") or []:
            if isinstance(raw, str):
                _add_requirement(manifest, raw, declared, risks, "build")
    tool = data.get("tool") or {}
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    deps = poetry.get("dependencies") if isinstance(poetry, dict) else None
    if isinstance(deps, dict):
        for name, spec in sorted(deps.items()):
            if name.lower() == "python":
                continue
            spec_text = spec if isinstance(spec, str) else ""
            pinned = _requirement_pinned(spec_text)
            declared.append(
                _declared(manifest, name, spec_text, pinned, "registry", "runtime")
            )
            if not pinned:
                risks.append(
                    _risk(
                        "unpinned_dependency",
                        manifest,
                        f"{name}: {spec_text or '(no version)'}",
                        "low",
                        False,
                    )
                )


def _parse_package_json(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package.json is not a JSON object")
    for section, scope in (
        ("dependencies", "runtime"),
        ("devDependencies", "dev"),
        ("peerDependencies", "peer"),
        ("optionalDependencies", "optional"),
    ):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in sorted(deps.items()):
            spec_text = spec if isinstance(spec, str) else ""
            source = _classify_spec_source(spec_text, npm=True)
            pinned = bool(PINNED_SEMVER_RE.fullmatch(spec_text))
            declared.append(
                _declared(manifest, name, spec_text, pinned, source, scope)
            )
            if source in ("url", "git"):
                risks.append(
                    _risk(
                        "url_dependency",
                        manifest,
                        f"{name}: {spec_text}",
                        "high",
                        True,
                    )
                )
            elif source == "local":
                risks.append(
                    _risk(
                        "local_dependency",
                        manifest,
                        f"{name}: {spec_text}",
                        "medium",
                        False,
                    )
                )
            elif not pinned:
                risks.append(
                    _risk(
                        "unpinned_dependency",
                        manifest,
                        f"{name}: {spec_text or '(no version)'}",
                        "low",
                        False,
                    )
                )
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for hook in INSTALL_LIFECYCLE_HOOKS:
            if hook in scripts:
                risks.append(
                    _risk(
                        "install_hook",
                        manifest,
                        f"npm lifecycle hook {hook}: {scripts[hook]}",
                        "high",
                        True,
                    )
                )


def _parse_go_mod(manifest: str, text: str, declared: list, risks: list) -> None:
    in_require = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if in_require or line.startswith("require "):
            payload = (
                line[len("require") :].strip()
                if line.startswith("require ")
                else line
            )
            parts = payload.split()
            if len(parts) >= 2:
                module, version = parts[0], parts[1]
                pinned = bool(GO_VERSION_RE.fullmatch(version))
                declared.append(
                    _declared(manifest, module, version, pinned, "registry", "runtime")
                )
                if not pinned:
                    risks.append(
                        _risk(
                            "unpinned_dependency",
                            manifest,
                            f"{module} {version}",
                            "low",
                            False,
                        )
                    )
            continue
        if line.startswith("replace "):
            payload = line[len("replace ") :].strip()
            if "=>" in payload:
                risks.append(
                    _risk(
                        "replace_directive",
                        manifest,
                        payload,
                        "medium",
                        False,
                    )
                )


def _parse_cargo_toml(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    data = _toml_loads(text)
    sections: list[tuple[str, dict]] = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(data.get(key), dict):
            sections.append((key, data[key]))
    workspace = data.get("workspace") or {}
    if isinstance(workspace, dict) and isinstance(
        workspace.get("dependencies"), dict
    ):
        sections.append(("workspace.dependencies", workspace["dependencies"]))
    target = data.get("target") or {}
    if isinstance(target, dict):
        for target_name, target_table in sorted(target.items()):
            if not isinstance(target_table, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                if isinstance(target_table.get(key), dict):
                    sections.append(
                        (f"target.{target_name}.{key}", target_table[key])
                    )
    for section, deps in sections:
        if "dev" in section:
            scope = "dev"
        elif "build" in section:
            scope = "build"
        else:
            scope = "runtime"
        for name, spec in sorted(deps.items()):
            if isinstance(spec, dict):
                version = spec.get("version") if isinstance(spec.get("version"), str) else ""
                if isinstance(spec.get("git"), str):
                    declared.append(
                        _declared(
                            manifest,
                            name,
                            f"git {spec['git']}",
                            False,
                            "git",
                            scope,
                        )
                    )
                    risks.append(
                        _risk(
                            "url_dependency",
                            manifest,
                            f"{name}: git {spec['git']}",
                            "high",
                            True,
                        )
                    )
                    continue
                if isinstance(spec.get("path"), str):
                    declared.append(
                        _declared(
                            manifest,
                            name,
                            f"path {spec['path']}",
                            False,
                            "local",
                            scope,
                        )
                    )
                    risks.append(
                        _risk(
                            "local_dependency",
                            manifest,
                            f"{name}: path {spec['path']}",
                            "medium",
                            False,
                        )
                    )
                    continue
                spec_text = version
            elif isinstance(spec, str):
                spec_text = spec
            else:
                spec_text = ""
            pinned = bool(re.match(r"^=\s*\d", spec_text))
            declared.append(
                _declared(manifest, name, spec_text, pinned, "registry", scope)
            )
            if not pinned:
                risks.append(
                    _risk(
                        "unpinned_dependency",
                        manifest,
                        f"{name}: {spec_text or '(no version)'}",
                        "low",
                        False,
                    )
                )


def _parse_gemfile_lock(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    section = None
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        if not raw_line.startswith(" "):
            section = raw_line.strip()
            if section == "GIT":
                risks.append(
                    _risk(
                        "url_dependency",
                        manifest,
                        "Gemfile.lock declares a GIT source",
                        "high",
                        True,
                    )
                )
            elif section == "PATH":
                risks.append(
                    _risk(
                        "local_dependency",
                        manifest,
                        "Gemfile.lock declares a PATH source",
                        "medium",
                        False,
                    )
                )
            continue
        line = raw_line.strip()
        if section != "GEM":
            continue
        if line.startswith("remote:"):
            remote = line.split(":", 1)[1].strip()
            if remote.startswith("http://"):
                risks.append(
                    _risk(
                        "url_dependency",
                        manifest,
                        f"insecure gem remote {remote}",
                        "high",
                        True,
                    )
                )
            continue
        match = re.match(r"^(?P<name>[A-Za-z0-9._-]+)\s+\((?P<version>[^)]+)\)$", line)
        if match:
            declared.append(
                _declared(
                    manifest,
                    match.group("name"),
                    match.group("version"),
                    True,
                    "registry",
                    "runtime",
                )
            )


# ---------------------------------------------------------------------------
# Phase 6: lockfile parsers (transitive review; stdlib only, no network,
# no package managers ever executed)
# ---------------------------------------------------------------------------

NPM_REGISTRY_PREFIXES = (
    "https://registry.npmjs.org/",
    "https://registry.yarnpkg.com/",
)


def _classify_npm_resolved(resolved: str) -> str:
    value = (resolved or "").strip().lower()
    if value.startswith(("git+", "git://", "ssh://", "hg+", "svn+", "bzr+")):
        return "git"
    if value.startswith(("file:", "link:")):
        return "local"
    if value.startswith(("http://", "https://")):
        if value.startswith(NPM_REGISTRY_PREFIXES):
            return "registry"
        return "url"
    return "registry"


def _add_npm_lock_entry(
    manifest: str, key: str, entry: Any, declared: list, risks: list
) -> None:
    if not isinstance(entry, dict):
        risks.append(
            _risk(
                "unparsed_lock_entry",
                manifest,
                f"{key or '(unnamed)'}: entry is not an object",
                "medium",
                False,
            )
        )
        return
    name = key.rsplit("node_modules/", 1)[-1] if key else ""
    name = name or (entry.get("name") if isinstance(entry.get("name"), str) else "")
    version = entry.get("version") if isinstance(entry.get("version"), str) else ""
    resolved = entry.get("resolved") if isinstance(entry.get("resolved"), str) else ""
    if entry.get("link") or resolved.lower().startswith(("file:", "link:")):
        spec = resolved or "link"
        declared.append(_declared(manifest, name, spec, False, "local", "transitive"))
        risks.append(
            _risk("local_dependency", manifest, f"{name}: {spec}", "medium", False)
        )
        return
    source = _classify_npm_resolved(resolved)
    if source in ("git", "url"):
        declared.append(
            _declared(manifest, name, resolved, False, source, "transitive")
        )
        risks.append(
            _risk(
                "url_dependency",
                manifest,
                f"{name}: {resolved}",
                "high",
                True,
            )
        )
        return
    pinned = bool(version) and bool(entry.get("integrity"))
    spec = version or resolved or "(no version)"
    declared.append(
        _declared(manifest, name, spec, pinned, "registry", "transitive")
    )
    if not pinned:
        risks.append(
            _risk(
                "unpinned_dependency",
                manifest,
                f"{name}: {spec}",
                "low",
                False,
            )
        )


def _walk_npm_legacy(
    manifest: str, deps: dict, declared: list, risks: list
) -> None:
    for name in sorted(deps):
        entry = deps[name]
        _add_npm_lock_entry(manifest, name, entry, declared, risks)
        nested = entry.get("dependencies") if isinstance(entry, dict) else None
        if isinstance(nested, dict):
            _walk_npm_legacy(manifest, nested, declared, risks)


def _parse_package_lock(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package-lock.json is not a JSON object")
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key in sorted(packages):
            if key == "":
                continue
            _add_npm_lock_entry(manifest, key, packages[key], declared, risks)
        return
    legacy = data.get("dependencies")
    if isinstance(legacy, dict):
        _walk_npm_legacy(manifest, legacy, declared, risks)


def _strip_yaml_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def _parse_pnpm_lock(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    """Minimal line-based reader for the pnpm-lock.yaml packages section.

    pnpm-lock.yaml is YAML, but the stdlib has no YAML parser; the lockfile's
    rigid two-space indentation lets us read resolutions without one. Anything
    we cannot make sense of becomes a risk, never a crash.
    """
    lines = text.splitlines()
    if not any(re.match(r"^lockfileVersion\s*:", line) for line in lines):
        raise ValueError("not a pnpm-lock.yaml file: lockfileVersion missing")
    section = None
    entry_key = None
    resolution_lines: list[str] = []

    def flush_entry() -> None:
        if entry_key is None:
            return
        resolution = " ".join(resolution_lines)
        if re.search(r"type\s*:\s*'?git'?|\brepo\s*:", resolution):
            source = "git"
        elif re.search(r"\btarball\s*:", resolution):
            source = "url"
        elif re.search(
            r"type\s*:\s*'?directory'?|\blink\s*:|\bdirectory\s*:", resolution
        ):
            source = "local"
        elif re.search(r"\bintegrity\s*:", resolution):
            source = "registry"
        else:
            source = "unknown"
        name = entry_key.rsplit("@", 1)[0].strip("'\"") or entry_key
        if source in ("git", "url"):
            declared.append(
                _declared(manifest, name, entry_key, False, source, "transitive")
            )
            risks.append(
                _risk(
                    "url_dependency",
                    manifest,
                    f"{name}: {entry_key}",
                    "high",
                    True,
                )
            )
        elif source == "local":
            declared.append(
                _declared(manifest, name, entry_key, False, "local", "transitive")
            )
            risks.append(
                _risk(
                    "local_dependency",
                    manifest,
                    f"{name}: {entry_key}",
                    "medium",
                    False,
                )
            )
        elif source == "registry":
            declared.append(
                _declared(manifest, name, entry_key, True, "registry", "transitive")
            )
        else:
            declared.append(
                _declared(manifest, name, entry_key, False, "unknown", "transitive")
            )
            risks.append(
                _risk(
                    "unpinned_dependency",
                    manifest,
                    f"{name}: {entry_key} (no resolution)",
                    "low",
                    False,
                )
            )

    for raw_line in lines:
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if indent == 0:
            flush_entry()
            entry_key = None
            resolution_lines = []
            match = re.match(r"^([A-Za-z][\w-]*):", stripped)
            section = match.group(1) if match else None
            continue
        if section != "packages":
            continue
        if indent == 2 and stripped.endswith(":"):
            flush_entry()
            entry_key = _strip_yaml_quotes(stripped[:-1])
            resolution_lines = []
            continue
        if indent >= 4 and entry_key is not None:
            if stripped.startswith("resolution:"):
                payload = stripped[len("resolution:") :].strip()
                resolution_lines.append(payload)
            elif indent > 4 and resolution_lines:
                # continuation of a block-style resolution mapping
                resolution_lines.append(stripped)
            continue
    flush_entry()


def _parse_cargo_lock(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    data = _toml_loads(text)
    packages = data.get("package")
    if not isinstance(packages, list):
        raise ValueError("Cargo.lock has no [[package]] entries")
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name") if isinstance(pkg.get("name"), str) else ""
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
        source = pkg.get("source") if isinstance(pkg.get("source"), str) else ""
        checksum = pkg.get("checksum") if isinstance(pkg.get("checksum"), str) else ""
        if source.startswith("git+"):
            declared.append(
                _declared(manifest, name, source, False, "git", "transitive")
            )
            risks.append(
                _risk(
                    "url_dependency",
                    manifest,
                    f"{name}: {source}",
                    "high",
                    True,
                )
            )
        elif source.startswith(("registry+", "sparse+")):
            pinned = bool(version) and bool(checksum)
            declared.append(
                _declared(manifest, name, version, pinned, "registry", "transitive")
            )
            if not pinned:
                risks.append(
                    _risk(
                        "unpinned_dependency",
                        manifest,
                        f"{name}: {version or '(no version)'}",
                        "low",
                        False,
                    )
                )
        elif source:
            declared.append(
                _declared(manifest, name, source, False, "url", "transitive")
            )
            risks.append(
                _risk(
                    "url_dependency",
                    manifest,
                    f"{name}: {source}",
                    "high",
                    True,
                )
            )
        else:
            # No source: a workspace member or path dependency.
            declared.append(
                _declared(
                    manifest, name, version or "(workspace)", False, "local", "transitive"
                )
            )
            risks.append(
                _risk(
                    "local_dependency",
                    manifest,
                    f"{name}: workspace member (no source)",
                    "medium",
                    False,
                )
            )


def _parse_go_sum(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        module = parts[0]
        version = parts[1] if len(parts) > 1 else ""
        digest = parts[2] if len(parts) > 2 else ""
        if (
            len(parts) < 3
            or not version.startswith("v")
            or not digest.startswith("h1:")
        ):
            risks.append(
                _risk(
                    "unparsed_lock_entry",
                    manifest,
                    f"cannot parse go.sum line: {line}",
                    "medium",
                    False,
                )
            )
            continue
        declared.append(
            _declared(
                manifest,
                module,
                version.split("/", 1)[0],
                True,
                "registry",
                "transitive",
            )
        )


def _parse_poetry_lock(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    data = _toml_loads(text)
    packages = data.get("package")
    if not isinstance(packages, list):
        raise ValueError("poetry.lock has no [[package]] entries")
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name") if isinstance(pkg.get("name"), str) else ""
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
        repository = (
            pkg.get("repository") if isinstance(pkg.get("repository"), str) else ""
        )
        reference = (
            pkg.get("reference") if isinstance(pkg.get("reference"), str) else ""
        )
        if repository or reference:
            spec = repository or reference
            declared.append(
                _declared(manifest, name, spec, False, "git", "transitive")
            )
            risks.append(
                _risk(
                    "url_dependency",
                    manifest,
                    f"{name}: {spec}",
                    "high",
                    True,
                )
            )
            continue
        pinned = bool(version)
        spec = version or "(no version)"
        declared.append(
            _declared(manifest, name, spec, pinned, "registry", "transitive")
        )
        if not pinned:
            risks.append(
                _risk(
                    "unpinned_dependency",
                    manifest,
                    f"{name}: (no version)",
                    "low",
                    False,
                )
            )


def _parse_uv_lock(
    manifest: str, text: str, declared: list, risks: list
) -> None:
    data = _toml_loads(text)
    packages = data.get("package")
    if not isinstance(packages, list):
        raise ValueError("uv.lock has no [[package]] entries")
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name") if isinstance(pkg.get("name"), str) else ""
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
        source = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
        if "git" in source:
            spec = str(source.get("git"))
            declared.append(
                _declared(manifest, name, spec, False, "git", "transitive")
            )
            risks.append(
                _risk(
                    "url_dependency",
                    manifest,
                    f"{name}: git {spec}",
                    "high",
                    True,
                )
            )
            continue
        if "url" in source:
            spec = str(source.get("url"))
            declared.append(
                _declared(manifest, name, spec, False, "url", "transitive")
            )
            risks.append(
                _risk(
                    "url_dependency",
                    manifest,
                    f"{name}: {spec}",
                    "high",
                    True,
                )
            )
            continue
        if any(key in source for key in ("path", "editable", "virtual")):
            kind = next(key for key in ("path", "editable", "virtual") if key in source)
            spec = str(source.get(kind))
            declared.append(
                _declared(manifest, name, spec, False, "local", "transitive")
            )
            risks.append(
                _risk(
                    "local_dependency",
                    manifest,
                    f"{name}: {kind} {spec}",
                    "medium",
                    False,
                )
            )
            continue
        if "registry" in source:
            sdist = pkg.get("sdist") if isinstance(pkg.get("sdist"), dict) else {}
            wheels = pkg.get("wheels") if isinstance(pkg.get("wheels"), list) else []
            has_hash = bool(sdist.get("hash")) or any(
                isinstance(wheel, dict) and wheel.get("hash") for wheel in wheels
            )
            pinned = bool(version) and has_hash
            spec = version or "(no version)"
            declared.append(
                _declared(manifest, name, spec, pinned, "registry", "transitive")
            )
            if not pinned:
                risks.append(
                    _risk(
                        "unpinned_dependency",
                        manifest,
                        f"{name}: {spec}",
                        "low",
                        False,
                    )
                )
            continue
        risks.append(
            _risk(
                "unparsed_lock_entry",
                manifest,
                f"{name}: unrecognized source {source!r}",
                "medium",
                False,
            )
        )


MANIFEST_PARSERS: dict[str, Callable[..., None]] = {
    "requirements.txt": _parse_requirements_txt,
    "pyproject.toml": _parse_pyproject,
    "package.json": _parse_package_json,
    "go.mod": _parse_go_mod,
    "Cargo.toml": _parse_cargo_toml,
    "Gemfile.lock": _parse_gemfile_lock,
    "package-lock.json": _parse_package_lock,
    "pnpm-lock.yaml": _parse_pnpm_lock,
    "Cargo.lock": _parse_cargo_lock,
    "go.sum": _parse_go_sum,
    "poetry.lock": _parse_poetry_lock,
    "uv.lock": _parse_uv_lock,
}


def review_dependencies(
    root: Path | str, inventory: list, flags: dict
) -> dict:
    """Parses manifests and flags install scripts, hooks and unpinned deps."""
    root_path = Path(root)
    declared: list[dict] = []
    risks: list[dict] = []
    manifests: list[str] = []
    for rel in flags.get("install_scripts") or []:
        risks.append(
            _risk(
                "install_script",
                rel,
                f"install script present: {rel}",
                "high",
                True,
            )
        )
    for rel in flags.get("python_build") or []:
        risks.append(
            _risk(
                "python_setup",
                rel,
                f"python build script present: {rel}",
                "medium",
                False,
            )
        )
    for entry in sorted(
        (item for item in inventory or [] if isinstance(item, dict)),
        key=lambda item: str(item.get("path", "")),
    ):
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel or entry.get("symlink"):
            continue
        name = PurePosixPath(rel).name
        parser = MANIFEST_PARSERS.get(name)
        if parser is None:
            continue
        manifests.append(rel)
        try:
            text = (root_path / rel).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            risks.append(
                _risk(
                    "unparsed_manifest",
                    rel,
                    f"cannot read {rel}: {exc}",
                    "high",
                    True,
                )
            )
            continue
        try:
            parser(rel, text, declared, risks)
        except Exception as exc:
            risks.append(
                _risk(
                    "unparsed_manifest",
                    rel,
                    f"cannot parse {rel}: {type(exc).__name__}: {exc}",
                    "high",
                    True,
                )
            )
    return {"manifests": manifests, "declared": declared, "risks": risks}


# ---------------------------------------------------------------------------
# Phase 6: govulncheck advisory bridge (offline, advisory-only, never blocks)
# ---------------------------------------------------------------------------

# govulncheck v1.11.0 has no dedicated offline flag: the only database knob is
# ``-db url``, which accepts http(s) or file URLs (x/vuln internal/client).
# We therefore only ever run it against a local ``file://`` database and
# degrade to an explicit skip when no local database is available offline.
GOVULNCHECK_TIMEOUT_SECONDS = 120
GOVULNCHECK_MAX_FINDINGS = 100
GOVULNCHECK_MAX_TEXT = 400
# Bounded post-subprocess work: the 120s subprocess timeout bounds the run,
# but parsing the captured stdout must also stay bounded. The budget is raw
# UTF-8 bytes, not decoded characters: a multibyte stream must not slip
# through by character count. The parser never scans beyond this many raw
# bytes and stops as soon as the finding cap is reached; a stream that
# exceeds the byte cap degrades to an explicit skip rather than an unbounded
# scan or a false clean claim.
GOVULNCHECK_MAX_PARSE_BYTES = 8 * 1024 * 1024
# Exit codes from x/vuln internal/scan/errors.go: 0 = no findings, 3 =
# vulnerabilities found, 2 = usage error. Anything else is a failure.
GOVULNCHECK_OK_EXIT_CODES = frozenset({0, 3})
GOVULNCHECK_ALLOWED_FLAGS = frozenset({"-db", "-format", "-C"})
# The only package pattern the bridge ever passes: scan the current module.
GOVULNCHECK_PATTERN = "./..."
# Environment keys carried over from the host (needed for the Go toolchain);
# everything else is dropped, and secret-like keys never survive.
GOVULNCHECK_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "GOPATH",
    "GOMODCACHE",
    "GOROOT",
    "LANG",
    "TMPDIR",
)
# Offline guarantees: never fetch modules, never consult the checksum
# database, never download a toolchain, and disable govulncheck telemetry
# (x/telemetry treats GO_TELEMETRY_CHILD=2 as "do nothing").
GOVULNCHECK_ENV_OVERRIDES = {
    "GOPROXY": "off",
    "GOSUMDB": "off",
    "GOTOOLCHAIN": "local",
    "GO_TELEMETRY_CHILD": "2",
}
# Operator-configured local offline vulnerability database directory (a
# ``file://`` source for govulncheck -db), read from the environment at call
# time. Unset or invalid means no local database: the bridge skips explicitly.
GOVULNCHECK_DB_DIR_ENV = "GOVULNCHECK_DB_DIR"
# Operator-configured absolute path to the govulncheck executable, read from
# the environment at call time. The harness never searches PATH or the home
# directory: unset or invalid means no binary, and the bridge skips explicitly.
GOVULNCHECK_BIN_ENV = "GOVULNCHECK_BIN"
_DB_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")

# ---------------------------------------------------------------------------
# Analyzer-process hardening (A3/S3): scanner processes are attack surface.
#
# Every scanner subprocess the bridge spawns gets, on top of the wall-clock
# timeout: resource limits (CPU, address space, file size) applied by the
# spawn-safe rlaunch launcher in the child's own process before exec
# (A3/S5 — no preexec hook), a dedicated process session so a timeout can
# kill the whole process group, and result provenance (which exact binary
# produced which result). A hung, killed, crashed or malformed scanner is
# always recorded as a failure or absence, never as a clean result.
# ---------------------------------------------------------------------------

SCANNER_CPU_SECONDS = 120
SCANNER_ADDRESS_SPACE_BYTES = 4 * 1024 * 1024 * 1024
SCANNER_FILE_SIZE_BYTES = 64 * 1024 * 1024
# A3/S5 (T11/A3-remainder): the repository root, so the launcher module
# resolves as ``python3 -m harness.deterministic.rlaunch`` regardless of the
# caller's cwd (same mechanism as harness/gate/scanners.py and the sandbox
# child launch).
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
# Bounded capture of the scanner's own self-reported identity (the govulncheck
# ``config`` stream message): at most this many keys, string values clipped.
SCANNER_MAX_CONFIG_KEYS = 8
SCANNER_MAX_CONFIG_KEY_CHARS = 64

# F9/R4-A5: the root identity-gate degradation contract (the evidence string
# and the root-deployment signal) is defined once in the neutral
# harness.evidence_contract module and imported above (S3/R3-S2): the two
# consumer modules cannot import each other at module level, but both can
# import the neutral contract, so the user-visible evidence string cannot
# drift between the gate scanners and the deterministic adapters.


def _write_limit_outcomes(
    outcomes_path: str | os.PathLike | None, outcomes: dict
) -> None:
    """Best-effort write of the preexec outcome map to a parent-owned file."""
    if outcomes_path is None:
        return
    try:
        Path(outcomes_path).write_text(json.dumps(outcomes), encoding="utf-8")
    except OSError:
        pass


def _read_limit_outcomes_file(outcomes_path: Path) -> dict:
    """Validated read of a preexec-written outcomes file; {} when absent."""
    try:
        data = json.loads(outcomes_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return _limit_outcome_map(data)


def _refused_mandatory_limit(outcomes: dict) -> bool:
    """True when a mandatory limit is recorded as not applied (S3)."""
    return any(
        DEFAULT_LIMIT_POLICY.is_mandatory(name)
        and outcome.get("applied") is not True
        for name, outcome in outcomes.items()
        if isinstance(outcome, dict)
    )


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _apply_scanner_limits(
    outcomes_path: str | os.PathLike | None = None,
) -> dict:
    """Apply the scanner limits in-process; record the per-limit outcome map.

    A3/S5 (T11/A3-remainder): the normal launch path applies these limits in
    the rlaunch launcher's own process (spawn-safe, no ``preexec_fn``);
    this in-process applier remains for the platform-degradation path —
    when the ``resource`` module is unavailable there is no limit mechanism
    to delegate, so the degradation is recorded here and the scanner
    launches directly.

    S3 policy (shared ``DEFAULT_LIMIT_POLICY`` from harness/deterministic/
    sandbox.py): ``cpu`` and ``file_size`` are mandatory — a refusal raises
    (the child never execs; the parent recognises the refusal through the
    outcomes file and records a launch failure, never a clean result).
    ``address_space`` is optional — macOS rejects a finite RLIMIT_AS, so the
    refusal is recorded as NOT applied and never blocks; the wall-clock
    timeout and the process-group kill still bound the run. RLIMIT_NPROC is
    deliberately NOT lowered (unlike the sandbox's ``apply_limits``): scanners
    legitimately fork worker processes, and a per-user process cap below the
    host's current process count would make every scanner crash instead of
    run. Runaway behavior stays bounded by the CPU limit, the wall-clock
    timeout and the process-group SIGKILL.

    When ``outcomes_path`` is supplied, the outcome map is written there (a
    parent-owned file outside the child's write scope) so the parent can
    surface it after the child is gone.
    """
    if resource is None:
        outcomes = {
            name: {
                "applied": False,
                "status": "NOT applied",
                "error": "resource module unavailable on this platform",
                "mandatory": DEFAULT_LIMIT_POLICY.is_mandatory(name),
            }
            for name in ("cpu", "address_space", "file_size")
        }
        _write_limit_outcomes(outcomes_path, outcomes)
        return outcomes
    outcomes: dict = {}
    refused_mandatory: list[str] = []
    for name, limit, value in (
        ("cpu", resource.RLIMIT_CPU, SCANNER_CPU_SECONDS),
        ("address_space", resource.RLIMIT_AS, SCANNER_ADDRESS_SPACE_BYTES),
        ("file_size", resource.RLIMIT_FSIZE, SCANNER_FILE_SIZE_BYTES),
    ):
        mandatory = DEFAULT_LIMIT_POLICY.is_mandatory(name)
        try:
            _soft, hard = resource.getrlimit(limit)
            target = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(limit, (target, target))
        except (OSError, ValueError) as exc:
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "value": value,
                "error": f"{type(exc).__name__}: {exc}",
                "mandatory": mandatory,
            }
            if mandatory:
                refused_mandatory.append(name)
            continue
        outcomes[name] = {
            "applied": True,
            "status": "applied",
            "value": target,
            "mandatory": mandatory,
        }
    _write_limit_outcomes(outcomes_path, outcomes)
    if refused_mandatory:
        # Fail closed (S3): the child must not start without its mandatory
        # limits. The exception type does not survive the subprocess error
        # pipe; the parent recognises the refusal via the outcomes file.
        raise OSError(
            "mandatory scanner resource limit(s) refused: "
            + ", ".join(refused_mandatory)
        )
    return outcomes


def _scanner_limits_spec(
    outcomes_path: str, status_path: str, pop_env: list[str]
) -> dict:
    """The rlaunch limits spec for one govulncheck child (S3 policy mirror).

    Each target is capped at the kernel hard limit exactly as the old preexec
    hook capped it; the launcher applies the pair in the child's own process
    before exec. ``mandatory`` mirrors ``DEFAULT_LIMIT_POLICY`` (cpu and
    file_size mandatory; address_space optional).
    """
    limits: dict = {}
    for name, limit, value in (
        ("cpu", resource.RLIMIT_CPU, SCANNER_CPU_SECONDS),
        ("address_space", resource.RLIMIT_AS, SCANNER_ADDRESS_SPACE_BYTES),
        ("file_size", resource.RLIMIT_FSIZE, SCANNER_FILE_SIZE_BYTES),
    ):
        _soft, hard = resource.getrlimit(limit)
        target = value if hard == resource.RLIM_INFINITY else min(value, hard)
        limits[name] = {"soft": target, "hard": target}
    return {
        "limits": limits,
        "mandatory": sorted(
            name for name in limits if DEFAULT_LIMIT_POLICY.is_mandatory(name)
        ),
        "outcomes_path": outcomes_path,
        "status_path": status_path,
        "pop_env": pop_env,
    }


def _launcher_env(env: Mapping[str, str]) -> tuple[dict[str, str], list[str]]:
    """Environment for the rlaunch launcher: the scrubbed scanner env plus
    the variables the launcher needs for its own import.

    ``PYTHONPATH`` points at the repository root so ``python3 -m
    harness.deterministic.rlaunch`` resolves the harness package; the spec's
    ``pop_env`` lists it (plus ``PYTHONDONTWRITEBYTECODE`` when this function
    had to add it) so the launcher removes them before exec: the scanner sees
    exactly ``env``.
    """
    launcher_env = dict(env)
    pop_env = ["PYTHONPATH"]
    launcher_env["PYTHONPATH"] = _REPO_ROOT
    if "PYTHONDONTWRITEBYTECODE" not in launcher_env:
        launcher_env["PYTHONDONTWRITEBYTECODE"] = "1"
        pop_env.append("PYTHONDONTWRITEBYTECODE")
    return launcher_env, pop_env


def _read_launcher_status(status_path: Path) -> dict | None:
    """Validated read of the launcher protocol status file; None when absent.

    The status file is the launcher's own report (``launched`` / ``refused`` /
    ``exec_failed`` / ``usage_error``); it lets the parent tell "the scanner
    ran and exited with code N" from "the launcher itself failed before the
    scanner started" — a scanner's own exit code is never confused with a
    launcher failure.
    """
    try:
        data = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("state"), str):
        return None
    return data


def _raise_govulncheck_launcher_failure(
    outcomes_path: Path, status_path: Path
) -> None:
    """Fail closed on positive evidence that the launcher did not reach the scanner.

    A3/S5 (T11/A3-remainder): a refused MANDATORY limit (recognised through
    the outcomes file, the same contract the preexec hook had, with the
    launcher status as a belt-and-braces check) or a positive launcher-side
    failure state (usage error, exec failure) is raised as an OSError
    carrying the limit evidence, which callers record as a failure, never as
    a clean result. A ``launched`` status — or a missing status, when the
    launcher died before reporting — means the scanner's exit code, stdout
    and stderr flow through unchanged.
    """
    outcomes = _read_limit_outcomes_file(outcomes_path)
    status = _read_launcher_status(status_path)
    state = status.get("state") if status is not None else None
    if _refused_mandatory_limit(outcomes) or state == STATE_REFUSED:
        refusal = OSError(
            "mandatory scanner resource limit refused before launch"
        )
        refusal.limit_outcomes = outcomes
        raise refusal
    if state in (STATE_USAGE_ERROR, STATE_EXEC_FAILED):
        detail = (status or {}).get("error") or state
        raise OSError(f"scanner launcher failed before launch: {detail}")


def govulncheck_binary_identity(binary: Path | str) -> dict:
    """Provenance identity of the scanner binary that produced a result.

    Records the resolved absolute path and the SHA-256 of the executable
    file itself, so evidence can state which exact binary produced which
    result. Returns ``sha256: None`` with an error when the file cannot be
    hashed; callers treat that as "no provenance, no execution".
    """
    path = Path(binary).resolve()
    try:
        digest = _sha256_file(path)
    except OSError as exc:
        return {
            "path": str(path),
            "sha256": None,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {"path": str(path), "sha256": digest}


def _bounded_scanner_config(message: Any) -> dict:
    """Bounded copy of a scanner message's ``config`` self-reported identity."""
    config = message.get("config")
    if not isinstance(config, dict):
        return {}
    bounded: dict = {}
    for key, value in config.items():
        if len(bounded) >= SCANNER_MAX_CONFIG_KEYS:
            break
        name = str(key)[:SCANNER_MAX_CONFIG_KEY_CHARS]
        if isinstance(value, str):
            bounded[name] = _clip_govulncheck_text(value)
        elif isinstance(value, bool):
            bounded[name] = value
        elif isinstance(value, (int, float)):
            bounded[name] = value
    return bounded


def validate_govulncheck_db_dir(value: Any) -> Path:
    """Strictly validates an operator-provided offline DB directory.

    The value must be a plain local path: it must exist and be a directory,
    and it must never carry a URL/network scheme (``http://``, ``file://``,
    ``git+ssh://``, ...), a module specification (``module@version``, which
    could be resolved as a module to download or execute), a leading dash
    (flag injection) or control characters. Returns the resolved directory;
    raises ValueError with an operator-readable reason otherwise.
    """
    if not isinstance(value, str):
        raise ValueError("db dir must be a string path")
    text = value.strip()
    if not text:
        raise ValueError("db dir is empty")
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ValueError("db dir contains control characters")
    if text.startswith("-"):
        raise ValueError("db dir must not start with '-' (flag injection)")
    if _DB_SCHEME_RE.match(text) or "://" in text:
        raise ValueError("db dir must be a local path, not a URL or network scheme")
    if "@" in text:
        raise ValueError("db dir must be a local path, not a module specification")
    path = Path(text)
    if not path.exists():
        raise ValueError(f"db dir does not exist: {text}")
    resolved = path.resolve()
    if not resolved.is_dir():
        raise ValueError(f"db dir is not a directory: {text}")
    return resolved


def resolve_govulncheck_db_dir(
    env: Mapping[str, str] | None = None,
) -> tuple[Path | None, str | None]:
    """Reads GOVULNCHECK_DB_DIR at call time and validates it strictly.

    Returns ``(resolved_path, None)`` for a valid local directory,
    ``(None, None)`` when unset or empty, and ``(None, error)`` when the
    configured value fails strict validation.
    """
    source = os.environ if env is None else env
    raw = source.get(GOVULNCHECK_DB_DIR_ENV)
    if raw is None or not raw.strip():
        return None, None
    try:
        return validate_govulncheck_db_dir(raw), None
    except ValueError as exc:
        return None, str(exc)


def validate_govulncheck_bin(value: Any) -> Path:
    """Strictly validates an operator-provided govulncheck executable path.

    The value must be an absolute path to an existing regular executable file.
    It must never carry a URL/network scheme (``http://``, ``file://``,
    ``git+ssh://``, ...), a leading dash (flag injection) or control
    characters. Returns the resolved path; raises ValueError with an
    operator-readable reason otherwise.
    """
    if not isinstance(value, str):
        raise ValueError("govulncheck binary must be a string path")
    text = value.strip()
    if not text:
        raise ValueError("govulncheck binary path is empty")
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ValueError("govulncheck binary path contains control characters")
    if text.startswith("-"):
        raise ValueError(
            "govulncheck binary path must not start with '-' (flag injection)"
        )
    if _DB_SCHEME_RE.match(text) or "://" in text:
        raise ValueError(
            "govulncheck binary path must be a local path, not a URL or network scheme"
        )
    if not os.path.isabs(text):
        raise ValueError("govulncheck binary path must be absolute")
    path = Path(text)
    if not path.exists():
        raise ValueError(f"govulncheck binary does not exist: {text}")
    if not path.is_file():
        raise ValueError(f"govulncheck binary is not a regular file: {text}")
    if not os.access(path, os.X_OK):
        raise ValueError(f"govulncheck binary is not executable: {text}")
    return path.resolve()


def resolve_govulncheck_bin(
    env: Mapping[str, str] | None = None,
) -> tuple[Path | None, str | None]:
    """Reads GOVULNCHECK_BIN at call time and validates it strictly.

    Returns ``(resolved_path, None)`` for a valid executable, ``(None, None)``
    only when the variable is truly unset (explicit skip: the harness never
    searches PATH or the home directory), and ``(None, error)`` when the
    configured value fails strict validation. A set-but-empty or
    whitespace-only value is an operator misconfiguration and is reported as
    an explicit invalid-config error, never collapsed into "unset".
    """
    source = os.environ if env is None else env
    if GOVULNCHECK_BIN_ENV not in source:
        return None, None
    try:
        return validate_govulncheck_bin(source[GOVULNCHECK_BIN_ENV]), None
    except ValueError as exc:
        return None, str(exc)


def govulncheck_env() -> dict[str, str]:
    """Scrubbed environment: allowlisted host keys plus offline overrides."""
    env: dict[str, str] = {}
    for key in GOVULNCHECK_ENV_ALLOWLIST:
        value = os.environ.get(key)
        if value:
            env[key] = value
    env.update(GOVULNCHECK_ENV_OVERRIDES)
    # Defense in depth: no secret-like key ever reaches the child.
    return {key: value for key, value in env.items() if not SECRET_ENV_RE.search(key)}


def build_govulncheck_argv(binary: str, db_dir: Path | str, root: Path | str) -> list[str]:
    """Builds the only argv the bridge will ever execute (strict allowlist)."""
    db_uri = Path(db_dir).resolve().as_uri()
    return [
        str(binary),
        "-db",
        db_uri,
        "-format",
        "json",
        "-C",
        str(root),
        GOVULNCHECK_PATTERN,
    ]


def govulncheck_argv_allowed(argv: Any) -> bool:
    """Strict allowlist: an argv list of an executable binary and fixed flags."""
    if not isinstance(argv, list) or not argv or not isinstance(argv[0], str):
        return False
    binary = argv[0]
    if not os.path.isabs(binary):
        return False
    if not (Path(binary).is_file() and os.access(binary, os.X_OK)):
        return False
    # Every token between the binary and the fixed trailing package pattern
    # must be a validated flag/value pair, including the last pair: a flag
    # with no value before the pattern is rejected, never trusted.
    pattern_index = len(argv) - 1
    index = 1
    saw_db = False
    while index < pattern_index:
        token = argv[index]
        if not isinstance(token, str) or token not in GOVULNCHECK_ALLOWED_FLAGS:
            return False
        if index + 1 >= pattern_index:
            # Trailing flag with no value before the fixed package pattern.
            return False
        value = argv[index + 1]
        if not isinstance(value, str):
            return False
        if token == "-db":
            if not value.startswith("file://"):
                return False
            saw_db = True
        if token == "-format" and value != "json":
            return False
        if token == "-C" and not os.path.isabs(value):
            return False
        index += 2
    # A local file:// database is mandatory (never the remote default), and the
    # final token must be the fixed package pattern, never arbitrary input.
    return saw_db and argv[-1] == GOVULNCHECK_PATTERN


def _clip_govulncheck_text(value: Any, limit: int = GOVULNCHECK_MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    return value[:limit]


def _govulncheck_finding_summary(finding: Any) -> dict | None:
    if not isinstance(finding, dict):
        return None
    trace = finding.get("trace")
    first = (
        trace[0]
        if isinstance(trace, list) and trace and isinstance(trace[0], dict)
        else {}
    )
    summary = {
        "osv": _clip_govulncheck_text(finding.get("osv")),
        "fixed_version": _clip_govulncheck_text(finding.get("fixed_version")),
    }
    for key in ("module", "version", "package", "function"):
        value = first.get(key)
        if isinstance(value, str) and value:
            summary[key] = _clip_govulncheck_text(value)
    return summary


def _utf8_byte_cost(code_point: int) -> int:
    """Raw UTF-8 encoding width of a single code point (lone surrogates as 3)."""
    if code_point < 0x80:
        return 1
    if code_point < 0x800:
        return 2
    if code_point < 0x10000:
        return 3
    return 4


def _utf8_prefix_within(text: str, limit: int) -> tuple[str, bool]:
    """Longest prefix of ``text`` whose raw UTF-8 encoding fits in ``limit`` bytes.

    Returns ``(prefix, exceeded)``: ``exceeded`` is True when the full text
    needs more than ``limit`` raw UTF-8 bytes. The scan stops at the limit,
    so the work stays bounded even for huge streams; ASCII runs are accounted
    at C speed via ``str.isascii()``.
    """
    if limit <= 0:
        return ("", bool(text))
    if text.isascii():
        return (text[:limit], len(text) > limit)
    consumed = 0
    index = 0
    length = len(text)
    while index < length:
        cost = _utf8_byte_cost(ord(text[index]))
        if consumed + cost > limit:
            return text[:index], True
        consumed += cost
        index += 1
    return text, False


def _parse_govulncheck_stream(stdout: Any) -> tuple[list[dict] | None, dict | None]:
    """Parses govulncheck's JSON message stream.

    govulncheck emits a sequence of JSON message objects (config, SBOM,
    progress, osv, finding), pretty-printed with indentation, so we decode a
    stream of JSON values rather than lines. Returns ``(findings, config)``:
    bounded advisory finding summaries plus the scanner's self-reported
    ``config`` identity message (provenance), or ``(None, ...)`` when the
    output is not a parseable stream (an empty or garbage stream never claims
    clean).

    Post-subprocess work is bounded by GOVULNCHECK_MAX_PARSE_BYTES raw UTF-8
    bytes (never decoded characters): decoding stops as soon as the finding
    cap is reached, and a stream exceeding the byte cap is treated as
    unparseable (explicit skip) even when the finding cap was reached first,
    so it can never silently claim completeness.
    """
    text, exceeded = _utf8_prefix_within(
        str(stdout or ""), GOVULNCHECK_MAX_PARSE_BYTES
    )
    if exceeded:
        # The raw stream exceeds the documented byte budget: never claim
        # completeness, even if the finding cap was reached first.
        return None, None
    decoder = json.JSONDecoder()
    findings: list[dict] = []
    saw_message = False
    config: dict | None = None
    index = 0
    scan_end = len(text)
    while index < scan_end:
        if len(findings) >= GOVULNCHECK_MAX_FINDINGS:
            break
        while index < scan_end and text[index] in " \t\r\n":
            index += 1
        if index >= scan_end:
            break
        try:
            message, end = decoder.raw_decode(text, index)
        except (json.JSONDecodeError, ValueError):
            return None, None
        index = end
        if not isinstance(message, dict):
            return None, None
        saw_message = True
        if config is None and isinstance(message.get("config"), dict):
            config = _bounded_scanner_config(message)
        finding = message.get("finding")
        if finding is not None:
            summary = _govulncheck_finding_summary(finding)
            if summary is not None:
                findings.append(summary)
    if not saw_message:
        return None, None
    return findings, config


def _kill_scanner_process_group(process: subprocess.Popen) -> None:
    """Kill the scanner's whole process group; fall back to the direct child.

    The scanner runs in its own session (``start_new_session=True``), so a
    hung scanner that spawned children cannot outlive the timeout: the group
    takes SIGKILL together with the direct child.
    """
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        return
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        process.kill()
    except OSError:
        pass


def _bounded_reap(process: subprocess.Popen, timeout: float = 2.0) -> bool:
    """Bounded wait/reap of a killed scanner child; True when reaped.

    F2/R4-A2: after the process-group SIGKILL and the grace-period
    communicate, a scanner stuck in uninterruptible sleep can remain
    unreaped (zombie). Polls the child with a bounded deadline instead of
    blocking forever; the caller records the outcome honestly in the
    failure evidence, never silently.
    """
    deadline = time.monotonic() + timeout
    while process.poll() is None:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def _run_govulncheck_subprocess(
    argv: list[str], *, env: dict[str, str], cwd: str, timeout: float
) -> CommandResult:
    """Default runner: shell=False, scrubbed env, bounded timeout, no network.

    Analyzer-process hardening (A3/S3): the child also gets resource limits
    and runs in its own process session, so a wall-clock timeout kills the
    whole process group. A hung or runaway scanner is reaped and reported as
    ``timed_out`` — a failure, never a clean result.

    A3/S5 (T11/A3-remainder, spawn-safe launch): the resource limits are
    applied by the ``harness.deterministic.rlaunch`` launcher in the child's
    own process before it execs the scanner — no ``preexec_fn`` is used
    anywhere, so the launch is safe from threads. The launcher writes its
    per-limit outcome map to a parent-owned temp file and a protocol status
    to a second one; the map is attached to the returned ``CommandResult`` as
    ``limit_outcomes``. A refused MANDATORY limit means the child never
    started: the refusal is re-raised as an OSError carrying the evidence,
    which the advisory bridge records as a failure, never a clean result.

    Platform degradation (F4): when the ``resource`` module is unavailable
    there is no limit mechanism to delegate — every limit is recorded as NOT
    applied (exactly as the preexec hook recorded it) and the scanner
    launches directly, without the launcher.
    """
    outcomes_fd, outcomes_name = tempfile.mkstemp(
        prefix="gandalf-scanner-limit-outcomes-", suffix=".json"
    )
    os.close(outcomes_fd)
    os.chmod(outcomes_name, 0o600)
    outcomes_path = Path(outcomes_name)
    status_fd, status_name = tempfile.mkstemp(
        prefix="gandalf-scanner-launcher-status-", suffix=".json"
    )
    os.close(status_fd)
    os.chmod(status_name, 0o600)
    status_path = Path(status_name)
    try:
        if resource is None:
            # Platform without the resource module (F4): record the
            # degradation exactly as the preexec hook did (every limit NOT
            # applied, never a refusal) and launch the scanner directly —
            # there are no limits to delegate.
            _apply_scanner_limits(outcomes_path=str(outcomes_path))
            launch_argv = list(argv)
            launch_env = dict(env)
        else:
            launcher_env, pop_env = _launcher_env(env)
            spec = _scanner_limits_spec(
                outcomes_path=str(outcomes_path),
                status_path=str(status_path),
                pop_env=pop_env,
            )
            launch_argv = [
                sys.executable,
                "-m",
                "harness.deterministic.rlaunch",
                json.dumps(spec),
                "--",
                *argv,
            ]
            launch_env = launcher_env
        try:
            process = subprocess.Popen(
                launch_argv,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=launch_env,
                cwd=cwd,
                start_new_session=True,
            )
        except Exception as error:
            # A launch failure means the child never exec'd. When the
            # outcomes file records a refused mandatory limit (the launcher
            # wrote it before exiting), surface the S3 fail-closed refusal
            # as an OSError with the evidence attached.
            outcomes = _read_limit_outcomes_file(outcomes_path)
            if _refused_mandatory_limit(outcomes):
                refusal = OSError(
                    "mandatory scanner resource limit refused before launch"
                )
                refusal.limit_outcomes = outcomes
                raise refusal from error
            raise
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_scanner_process_group(process)
            reaped = False
            try:
                stdout, stderr = process.communicate(timeout=5)
                reaped = True
            except subprocess.TimeoutExpired:
                # F2/R4-A2: the grace period expired — bounded reap instead of
                # leaving a zombie silently behind.
                stdout, stderr = "", ""
                reaped = _bounded_reap(process)
            outcome = CommandResult(
                argv=list(argv),
                exit_code=None,
                stdout=stdout or "",
                stderr=stderr or "",
                timed_out=True,
                limit_outcomes=_read_limit_outcomes_file(outcomes_path),
            )
            # Record the reap outcome honestly (additive attribute; the failure
            # dict built by govulncheck_advisory carries it into evidence).
            outcome.reaped = reaped
            return outcome
        except BaseException:
            # S5 (R4-ORPHANED-CHILD-ON-INTERRUPT): an interruption (a
            # KeyboardInterrupt or ANY other BaseException) during the
            # wait/communicate must not leave the scanner's process group
            # alive — the child was launched with ``start_new_session=True``,
            # so the whole group takes SIGKILL together with the direct
            # child (the same helper the timeout path uses), the direct
            # child is reaped with a bounded deadline, the pipes are closed
            # and the interruption is re-raised unchanged. Fail closed: an
            # orphan child never survives and the interrupt is never
            # swallowed; the timeout contract above stays untouched.
            _kill_scanner_process_group(process)
            _bounded_reap(process)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            raise
        # A3/S5: fail closed on positive evidence that the launcher did not
        # reach the scanner (mandatory-limit refusal, exec failure, usage
        # error); a ``launched`` status (or a missing one) means the child
        # ran and its exit code/stdout/stderr flow through unchanged.
        _raise_govulncheck_launcher_failure(outcomes_path, status_path)
        return CommandResult(
            argv=list(argv),
            exit_code=process.returncode,
            stdout=stdout or "",
            stderr=stderr or "",
            timed_out=False,
            limit_outcomes=_read_limit_outcomes_file(outcomes_path),
        )
    finally:
        _unlink_quietly(outcomes_path)
        _unlink_quietly(status_path)


def govulncheck_advisory(
    root: Path | str,
    *,
    runner: Callable[..., CommandResult] | None = None,
    db_dir: Path | str | None = None,
    binary: str | None = None,
    timeout: float = GOVULNCHECK_TIMEOUT_SECONDS,
) -> dict:
    """Advisory govulncheck bridge for phase 6 (Go repositories only).

    Never blocks the gate and never claims clean: a missing binary, a missing
    offline database, a failed run or unparseable output all degrade to an
    explicit skip. Findings are advisory metadata only and never enter the
    risk/verdict computation.
    """
    root_path = Path(root)
    base = {
        "tool": "govulncheck",
        "advisory_only": True,
        "executed": False,
    }
    # F9/R4-A5 + S6/R3-W3: the deployment-shape degradation signal rides on
    # the result only when non-empty, so a root CI shape keeps it visible
    # while a normal (non-root) deployment stays byte-identical to the
    # baseline evidence (no empty "degradations" key), matching the
    # _scan_summary convention.
    base_degradations = _identity_gate_degradations()
    if base_degradations:
        base["degradations"] = base_degradations
    if not (root_path / "go.mod").is_file():
        return {**base, "status": "skipped", "reason": "not a go module: go.mod absent"}
    if binary is None:
        # Operator control: the binary comes from GOVULNCHECK_BIN only, read
        # at call time. The harness never searches PATH or the home directory.
        binary, bin_error = resolve_govulncheck_bin()
        if bin_error is not None:
            return {
                **base,
                "status": "skipped",
                "reason": f"{GOVULNCHECK_BIN_ENV} rejected by strict validation: {bin_error}",
            }
    if not binary:
        return {
            **base,
            "status": "skipped",
            "reason": (
                "govulncheck binary not configured "
                f"({GOVULNCHECK_BIN_ENV} unset; the harness never searches "
                "PATH or the home directory)"
            ),
        }
    if db_dir is None:
        return {
            **base,
            "status": "skipped",
            "reason": "no local vulnerability DB available offline (GOVULNCHECK_DB_DIR not set)",
        }
    if isinstance(db_dir, str):
        # Defense in depth: validate the configured directory strictly here
        # too, so a URL or module value can never reach the argv builder.
        try:
            db_path = validate_govulncheck_db_dir(db_dir)
        except ValueError as exc:
            return {
                **base,
                "status": "skipped",
                "reason": f"no local vulnerability DB available offline: {exc}",
            }
    else:
        db_path = Path(db_dir)
        if not db_path.is_dir():
            return {
                **base,
                "status": "skipped",
                "reason": f"no local vulnerability DB available offline: {db_dir} is not a directory",
            }
    argv = build_govulncheck_argv(binary, db_path, root_path)
    if not govulncheck_argv_allowed(argv):
        return {
            **base,
            "status": "skipped",
            "reason": "govulncheck argv rejected by the strict allowlist",
        }
    env = govulncheck_env()
    if secret_env_keys(env):
        return {
            **base,
            "status": "skipped",
            "reason": "scrubbed environment still contains secret-like keys",
        }
    # Result provenance (A3/S3): every result must record which exact scanner
    # binary produced it. A binary whose identity cannot be established is
    # never executed: no provenance, no result.
    identity = govulncheck_binary_identity(binary)
    if identity.get("sha256") is None:
        return {
            **base,
            "status": "skipped",
            "reason": (
                "scanner binary identity could not be established: "
                f"{identity.get('error')}"
            ),
        }
    provenance = {
        "tool": "govulncheck",
        "binary": identity["path"],
        "binary_sha256": identity["sha256"],
    }
    runner = runner or _run_govulncheck_subprocess
    try:
        outcome = runner(argv, env=env, cwd=str(root_path), timeout=timeout)
    except Exception as exc:
        return {
            **base,
            "status": "skipped",
            "reason": f"govulncheck could not run: {type(exc).__name__}: {exc}",
            "provenance": provenance,
            "failure": {
                "kind": "runner_error",
                "detail": f"{type(exc).__name__}: {exc}",
            },
            "limit_outcomes": _limit_outcome_map(
                getattr(exc, "limit_outcomes", {})
            ),
        }
    exit_code = getattr(outcome, "exit_code", None)
    timed_out = bool(getattr(outcome, "timed_out", False))
    stdout = getattr(outcome, "stdout", "") or ""
    stderr = getattr(outcome, "stderr", "") or ""
    if timed_out or exit_code not in GOVULNCHECK_OK_EXIT_CODES:
        detail = _tail(stderr) or _tail(stdout)
        # Failure-mode behavior (A3/S3): a hung, killed or crashed scanner is
        # a recorded failure, never a clean result.
        if timed_out:
            failure = {
                "kind": "timeout",
                "timeout_seconds": timeout,
                "reaped": bool(getattr(outcome, "reaped", False)),
            }
        elif isinstance(exit_code, int) and exit_code < 0:
            failure = {"kind": "killed", "signal": -exit_code}
        else:
            failure = {"kind": "crash", "exit_code": exit_code}
        return {
            **base,
            "status": "skipped",
            "reason": (
                f"govulncheck unavailable or failed (exit={exit_code}, "
                f"timed_out={timed_out}): {detail}"
            ),
            "provenance": provenance,
            "failure": failure,
            "limit_outcomes": _limit_outcome_map(
                getattr(outcome, "limit_outcomes", {})
            ),
        }
    findings, scanner_config = _parse_govulncheck_stream(stdout)
    if findings is None:
        return {
            **base,
            "status": "skipped",
            "reason": "govulncheck output was not a parseable JSON stream",
            "provenance": provenance,
            "failure": {"kind": "malformed_output"},
            "limit_outcomes": _limit_outcome_map(
                getattr(outcome, "limit_outcomes", {})
            ),
        }
    provenance["scanner_reported"] = scanner_config
    return {
        **base,
        "status": "advisory",
        "executed": True,
        "offline": True,
        "exit_code": exit_code,
        "finding_count": len(findings),
        "findings": findings,
        "argv": argv,
        "db": str(db_path),
        "provenance": provenance,
        "limit_outcomes": _limit_outcome_map(
            getattr(outcome, "limit_outcomes", {})
        ),
    }


def adapter_dependency_review(
    ctx: PipelineContext,
    *,
    runner: Callable[..., CommandResult] | None = None,
    timeout: float = GOVULNCHECK_TIMEOUT_SECONDS,
) -> PhaseResult:
    root_value = (ctx.evidence.get("download") or {}).get("root") or (
        ctx.evidence.get("inspect") or {}
    ).get("root")
    inspect_evidence = ctx.evidence.get("inspect") or {}
    empty = {
        "manifests": [],
        "declared": [],
        "risks": [],
        "blocking": [],
        "assessed": False,
    }
    if not root_value:
        return _result(
            6,
            False,
            {**empty, "error": "no inspected root available for dependency review"},
        )
    root = Path(root_value)
    inventory = inspect_evidence.get("inventory")
    if inventory is None:
        try:
            inventory = build_inventory(root)["inventory"]
        except InventoryError as exc:
            return _result(6, False, {**empty, "error": str(exc)})
    facts = review_dependencies(root, inventory, inspect_evidence.get("flags") or {})
    risks = facts["risks"]
    blocking = [risk for risk in risks if risk["blocking"]]
    assessed = not any(risk["kind"] == "unparsed_manifest" for risk in risks)
    # Advisory metadata only: never feeds passed/blocking/assessed above.
    # The DB directory and the binary are read from the environment at call
    # time and strictly validated; an invalid value degrades to an explicit
    # skip. The runner and timeout are injectable so the executed path is
    # testable and cannot hang.
    db_dir, db_error = resolve_govulncheck_db_dir()
    binary, bin_error = resolve_govulncheck_bin()
    # Report every invalid configuration together, in a stable order (DB dir
    # first, then binary), so one skip names every problem at once instead of
    # letting the DB error shadow the binary error.
    config_problems: list[str] = []
    if db_error is not None:
        config_problems.append(
            f"{GOVULNCHECK_DB_DIR_ENV} rejected by strict validation: {db_error}"
        )
    if bin_error is not None:
        config_problems.append(
            f"{GOVULNCHECK_BIN_ENV} rejected by strict validation: {bin_error}"
        )
    if config_problems:
        govulncheck = {
            "tool": "govulncheck",
            "advisory_only": True,
            "executed": False,
            "status": "skipped",
            "reason": "; ".join(config_problems),
        }
        # S6/R3-W3: same convention as govulncheck_advisory — the key is
        # present only when the signal is non-empty, keeping the
        # normal-deployment evidence byte-identical.
        config_degradations = _identity_gate_degradations()
        if config_degradations:
            govulncheck["degradations"] = config_degradations
    else:
        govulncheck = govulncheck_advisory(
            root, db_dir=db_dir, binary=binary, runner=runner, timeout=timeout
        )
    evidence = {
        "manifests": facts["manifests"],
        "declared": facts["declared"],
        "risks": risks,
        "blocking": blocking,
        "assessed": assessed,
        "govulncheck": govulncheck,
    }
    passed = assessed and not blocking
    if not passed:
        kinds = sorted({risk["kind"] for risk in blocking})
        evidence["error"] = "blocking dependency risks: " + (
            ", ".join(kinds) if kinds else "assessment incomplete"
        )
    return _result(6, passed, evidence)


# ---------------------------------------------------------------------------
# Phase 7: build the unprivileged sandbox
# ---------------------------------------------------------------------------


def adapter_build_sandbox(ctx: PipelineContext) -> PhaseResult:
    root_value = (ctx.evidence.get("download") or {}).get("root") or (
        ctx.evidence.get("inspect") or {}
    ).get("root")
    if not root_value:
        return _result(
            7,
            False,
            {
                "error": "no inspected root available for sandbox",
                "unprivileged": False,
            },
        )
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    if uid == 0:
        return _result(
            7,
            False,
            {
                "error": "refusing to build sandbox as root (privileged)",
                "uid": uid,
                "unprivileged": False,
            },
        )
    try:
        sandbox = Sandbox(Path(root_value))
    except SandboxError as exc:
        return _result(
            7,
            False,
            {
                "error": f"sandbox setup failed: {exc}",
                "uid": uid,
                "unprivileged": False,
            },
        )
    workdir = Path(ctx.workdir).resolve()
    scratch = sandbox.scratch
    if scratch == workdir or workdir in scratch.parents:
        sandbox.destroy()
        return _result(
            7,
            False,
            {
                "error": "sandbox scratch must live outside the workdir",
                "uid": uid,
                "unprivileged": False,
            },
        )
    if "network" in sandbox.profile_text.lower():
        sandbox.destroy()
        return _result(
            7,
            False,
            {
                "error": "sandbox profile must deny network",
                "uid": uid,
                "unprivileged": False,
            },
        )
    sandbox_exec_available = Path(sandbox.sandbox_exec).exists()
    evidence = {
        "sandbox": sandbox,
        "scratch": str(scratch),
        "root": str(sandbox.root),
        "work": str(sandbox.work),
        "profile_path": str(sandbox.profile_path),
        "sandbox_exec": sandbox.sandbox_exec,
        "sandbox_exec_available": sandbox_exec_available,
        "limits": sandbox.limits.to_dict(),
        "uid": uid,
        "unprivileged": True,
        "network": "denied",
        "writes": "scratch-only",
        "read_only_copy": True,
    }
    if not sandbox_exec_available:
        evidence["error"] = (
            f"sandbox-exec binary not found: {sandbox.sandbox_exec}"
        )
    return _result(7, sandbox_exec_available, evidence)


# ---------------------------------------------------------------------------
# Phase 8: trusted allowlisted test execution inside the sandbox
# ---------------------------------------------------------------------------


def build_test_commands(inventory: list, root: Path | str) -> list[dict]:
    """Builds unittest discover commands only from our own inspection inventory.

    Only ``test_*.py`` files are eligible; install scripts, build scripts, package
    manager hooks and symlinks are never turned into commands.
    """
    root_path = Path(root)
    commands: list[dict] = []
    for entry in inventory or []:
        if not isinstance(entry, dict):
            continue
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel:
            continue
        posix_path = PurePosixPath(rel)
        if posix_path.is_absolute() or any(
            part == ".." for part in posix_path.parts
        ):
            continue
        if entry.get("symlink"):
            continue
        name = posix_path.name
        if not (name.startswith("test_") and name.endswith(".py")):
            continue
        if any(part in EXCLUDED_TEST_DIRS for part in posix_path.parts[:-1]):
            continue
        parent_rel = posix_path.parent
        if str(parent_rel) in (".", ""):
            parent_dir = root_path
        else:
            parent_dir = root_path / Path(*parent_rel.parts)
        argv = [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(parent_dir),
            "-p",
            name,
        ]
        commands.append(
            {
                "path": rel,
                "pattern": name,
                "directory": str(parent_dir),
                "cwd": str(root_path),
                "argv": argv,
            }
        )
    commands.sort(key=lambda command: command["path"])
    return commands[:MAX_TEST_COMMANDS]


def secret_env_keys(env: dict) -> list[str]:
    return sorted(
        str(key) for key in env if SECRET_ENV_RE.search(str(key))
    )


def _tail(text: Any, limit: int = 4000) -> str:
    value = text if isinstance(text, str) else str(text or "")
    return value[-limit:]


def _limit_outcome_map(value: Any) -> dict[str, dict]:
    """Normalizes limit outcomes and marks every non-applied limit NOT applied."""
    if not isinstance(value, dict):
        return {}
    normalized: dict[str, dict] = {}
    for name, outcome in value.items():
        if not isinstance(outcome, dict):
            normalized[str(name)] = {
                "applied": False,
                "status": "NOT applied",
                "error": "unrecognised limit outcome",
            }
            continue
        applied = outcome.get("applied") is True
        entry = dict(outcome)
        entry["applied"] = applied
        entry["status"] = "applied" if applied else "NOT applied"
        normalized[str(name)] = entry
    return normalized


def adapter_run_tests(ctx: PipelineContext) -> PhaseResult:
    sandbox = (ctx.evidence.get("build_sandbox") or {}).get("sandbox")
    if sandbox is None:
        return _result(
            8,
            False,
            {
                "error": "sandbox was not built",
                "no_secrets": False,
                "commands": [],
                "results": [],
                "test_outcome": TEST_OUTCOME_NOT_EXECUTED,
            },
        )
    try:
        env = dict(sandbox.env())
    except Exception as exc:
        return _result(
            8,
            False,
            {
                "error": f"cannot read sandbox environment: {type(exc).__name__}: {exc}",
                "no_secrets": False,
                "commands": [],
                "results": [],
                "test_outcome": TEST_OUTCOME_NOT_EXECUTED,
            },
        )
    leaked = secret_env_keys(env)
    if leaked:
        return _result(
            8,
            False,
            {
                "error": "secret-like environment keys present in sandbox environment",
                "secret_env_keys": leaked,
                "no_secrets": False,
                "commands": [],
                "results": [],
                "test_outcome": TEST_OUTCOME_NOT_EXECUTED,
            },
        )
    inventory = (ctx.evidence.get("inspect") or {}).get("inventory") or []
    commands = build_test_commands(inventory, Path(sandbox.root))
    results: list[dict] = []
    aggregate_limit_outcomes: dict[str, dict] = {}
    for command in commands:
        try:
            outcome = sandbox.run(
                command["argv"],
                timeout=TEST_TIMEOUT_SECONDS,
                cwd=command.get("cwd"),
            )
        except Exception as exc:
            results.append(
                {
                    "argv": [str(part) for part in command["argv"]],
                    "path": command["path"],
                    "exit_code": None,
                    "timed_out": False,
                    "stdout": "",
                    "stderr": f"sandbox error: {type(exc).__name__}: {exc}",
                    "error": True,
                    "limit_outcomes": {},
                }
            )
            continue
        limit_outcomes = _limit_outcome_map(
            getattr(outcome, "limit_outcomes", None)
        )
        results.append(
            {
                "argv": [
                    str(part)
                    for part in getattr(outcome, "argv", command["argv"])
                ],
                "path": command["path"],
                "exit_code": getattr(outcome, "exit_code", None),
                "timed_out": bool(getattr(outcome, "timed_out", False)),
                "stdout": _tail(getattr(outcome, "stdout", "")),
                "stderr": _tail(getattr(outcome, "stderr", "")),
                "limit_outcomes": limit_outcomes,
            }
        )
        for name, entry in limit_outcomes.items():
            existing = aggregate_limit_outcomes.get(name)
            if existing is None or existing.get("applied") is True:
                aggregate_limit_outcomes[name] = entry
    if not commands:
        # S5: a repository without tests is explicitly NOT APPLICABLE. The
        # audit accepts that some repositories have no tests, so the phase
        # completes; but the evidence never claims test verification:
        # passed_tests stays null, no error is recorded, and phase 9
        # refuses to present this as a successful test execution.
        test_outcome = TEST_OUTCOME_NOT_APPLICABLE
        passed_tests: bool | None = None
        phase_passed = True
    else:

        def _completed(result: dict) -> bool:
            return (
                result["exit_code"] == 0
                and not result["timed_out"]
                and not result.get("error")
            )

        if results and all(_completed(result) for result in results):
            test_outcome = TEST_OUTCOME_PASSED
            passed_tests = True
            phase_passed = True
        elif any(
            result["exit_code"] is not None
            and not result["timed_out"]
            and not result.get("error")
            for result in results
        ):
            # At least one command ran to completion; some did not pass.
            test_outcome = TEST_OUTCOME_FAILED
            passed_tests = False
            phase_passed = False
        else:
            # No command completed: every attempt errored, timed out or was
            # refused by the sandbox — tests were not executed.
            test_outcome = TEST_OUTCOME_NOT_EXECUTED
            passed_tests = False
            phase_passed = False
    evidence = {
        "commands": commands,
        "results": results,
        "limit_outcomes": aggregate_limit_outcomes,
        "env_keys": sorted(env),
        "no_secrets": True,
        "test_outcome": test_outcome,
        "passed_tests": passed_tests,
        "trusted_runner": [sys.executable, "-m", "unittest", "discover"],
        "timeout_seconds": TEST_TIMEOUT_SECONDS,
    }
    if test_outcome == TEST_OUTCOME_NOT_EXECUTED:
        evidence["error"] = (
            "tests were not executed: no allowlisted test command completed "
            "(errors, timeouts or sandbox failures)"
        )
    elif test_outcome == TEST_OUTCOME_FAILED:
        evidence["error"] = "one or more allowlisted test commands failed"
    return _result(8, phase_passed, evidence)


# ---------------------------------------------------------------------------
# Phase 9: verify all evidence and return the final verdict
# ---------------------------------------------------------------------------

# W2/T2.2: phase-9 provenance verification is opt-in per evaluation. The
# structured record always carries one of these statuses; only
# ``verified`` may let phase 9 pass, so a denied or unavailable check is
# never presented as a clean skip.
PROVENANCE_STATUS_VERIFIED = "verified"
PROVENANCE_STATUS_DENIED = "denied"
PROVENANCE_STATUS_UNAVAILABLE = "unavailable"


def _phase9_provenance(config: Any, ctx: PipelineContext) -> dict[str, Any]:
    """Fail-closed phase-9 provenance verification (W2/T2.2).

    Verifies the acquired tree against the Saruman SBOM manifest through
    ``istari.saruman.provenance``. The istari import is function-local
    (the deterministic harness never imports istari at module level) AND
    inside the fail-closed try (the established lazy-import pattern of
    ``capability_governance`` and ``Pipeline._capability_governance``): a
    missing or broken istari package degrades to an explicit
    ``unavailable`` record, never an unhandled exception and never a pass.

    ``config`` is a mapping carrying ``manifest_path`` (required),
    optional ``root`` (defaults to the recorded download root),
    ``attestation_path``, ``expected_sha256``, ``grants`` and
    ``verifier_deadline_seconds``. With only a manifest the offline
    ``verify_digests`` check runs; with an attestation path or verifier
    grants the full deny-only ``verify_provenance`` composition runs, and
    its record claims (``signature_verified``, ``slsa_level``) are
    operator assertions carried by the config that default to the deny
    side, so an unclaimed config is denied, never silently passed.
    External verifiers execute only when the operator supplied
    ``VerifierGrant`` objects in the config; this layer never installs,
    downloads or auto-runs anything.

    The returned record is JSON-safe and carries no secrets: only
    statuses, reasons, mismatch paths and check results are recorded.
    """
    record: dict[str, Any] = {
        "status": PROVENANCE_STATUS_UNAVAILABLE,
        "reason": "provenance verification was not attempted",
        "reasons": [],
        "checks": {},
    }
    try:
        from istari.saruman import provenance as _provenance
    except ImportError as exc:
        # The istari package is unavailable: clean fail-closed record.
        record["reason"] = (
            "istari.saruman.provenance is unavailable: "
            f"{type(exc).__name__}: {exc}"
        )
        return record
    except Exception as exc:  # noqa: BLE001 - a broken istari package
        record["reason"] = (
            "istari.saruman.provenance import failed: "
            f"{type(exc).__name__}: {exc}"
        )
        return record

    download = ctx.evidence.get("download") or {}
    try:
        if not isinstance(config, Mapping):
            raise ValueError("provenance config must be a mapping")
        manifest_path = config.get("manifest_path")
        if not isinstance(manifest_path, (str, Path)) or not str(
            manifest_path
        ).strip():
            raise ValueError(
                "provenance config requires a non-empty manifest_path"
            )
        root = config.get("root")
        if root is None:
            root = download.get("root")
        if root is None:
            raise ValueError(
                "provenance root is missing: supply config['root'] or a "
                "download evidence root"
            )
        expected_sha256 = config.get("expected_sha256")
        attestation_path = config.get("attestation_path")
        grants = config.get("grants") or ()
        verifier_deadline_seconds = config.get("verifier_deadline_seconds")
    except Exception as exc:  # malformed config: denied, never skipped
        record["status"] = PROVENANCE_STATUS_DENIED
        record["reason"] = (
            f"provenance config invalid: {type(exc).__name__}: {exc}"
        )
        return record

    try:
        if attestation_path is not None or grants:
            # Full deny-only composition through verify_provenance. The
            # record claims default to the deny side (signature
            # unverified, SLSA level 0), so a config without explicit
            # operator claims is denied, never silently passed.
            artifact_sha256 = str(
                expected_sha256
                or download.get("tarball_sha256")
                or ""
            ).lower()
            if not SHA256_RE.fullmatch(artifact_sha256):
                raise ValueError(
                    "expected_sha256 (or the recorded download "
                    "tarball_sha256) must be exactly 64 lowercase hex "
                    "characters for the provenance record"
                )
            provenance_record = _provenance.ProvenanceRecord(
                artifact=_provenance.Artifact(
                    name=str(ctx.candidate.repo),
                    sha256=artifact_sha256,
                    source=f"{ctx.candidate.owner}/{ctx.candidate.repo}",
                ),
                sbom_present=True,
                signature_verified=config.get("signature_verified") is True,
                slsa_level=config.get("slsa_level", 0),
            )
            result = _provenance.verify_provenance(
                provenance_record,
                root=root,
                manifest_path=manifest_path,
                attestation_path=attestation_path,
                grants=grants,
                verifier_deadline_seconds=verifier_deadline_seconds,
            )
        else:
            # Offline digest verification only: the standard-library
            # path, no external tool of any kind.
            digest_result = _provenance.verify_digests(root, manifest_path)
            result = {
                "allowed": digest_result["allowed"],
                "reasons": digest_result["reasons"],
                "checks": {"digests": digest_result},
            }
    except Exception as exc:  # noqa: BLE001 - verification never crashes phase 9
        record["status"] = PROVENANCE_STATUS_DENIED
        record["reason"] = (
            f"provenance verification failed: {type(exc).__name__}: {exc}"
        )
        return record

    reasons = [str(reason) for reason in (result.get("reasons") or [])]
    allowed = result.get("allowed") is True and not reasons
    record["status"] = (
        PROVENANCE_STATUS_VERIFIED if allowed else PROVENANCE_STATUS_DENIED
    )
    record["reasons"] = reasons
    record["checks"] = result.get("checks") or {}
    record["reason"] = (
        "; ".join(reasons)
        if reasons
        else "all configured provenance checks passed"
    )
    return record


def adapter_verify_outputs(
    ctx: PipelineContext, provenance: Mapping | None = None
) -> PhaseResult:
    evidence = ctx.evidence
    download = evidence.get("download") or {}
    inspect_evidence = evidence.get("inspect") or {}
    scan = evidence.get("scan") or {}
    dependency = evidence.get("dependency_review") or {}
    sandbox_evidence = evidence.get("build_sandbox") or {}
    run_tests = evidence.get("run_tests") or {}
    phase_conditions = list(evidence.get("phase_conditions") or [])
    checks: list[dict] = []

    expected_specs = PHASES[:8]
    recorded_conditions = [entry.get("condition") for entry in phase_conditions]
    recorded_numbers = [entry.get("number") for entry in phase_conditions]
    conditions_ok = (
        recorded_conditions == [spec.condition_to_advance for spec in expected_specs]
        and recorded_numbers == [spec.number for spec in expected_specs]
        and all(entry.get("passed") is True for entry in phase_conditions)
    )
    checks.append(
        {
            "name": "phase_conditions",
            "ok": bool(conditions_ok),
            "detail": f"{len(phase_conditions)} of 8 earlier conditions recorded and passed",
        }
    )

    candidate_commit = (
        ctx.candidate.commit.lower()
        if isinstance(ctx.candidate.commit, str)
        else ""
    )
    commit = str(download.get("commit") or "")
    commit_ok = is_pinned_commit(commit) and commit == candidate_commit
    checks.append(
        {
            "name": "commit_pinned",
            "ok": commit_ok,
            "detail": f"commit {commit or 'missing'} pinned at candidate commit",
        }
    )

    recorded_sha = str(download.get("tarball_sha256") or "")
    tarball_path_value = download.get("tarball_path")
    integrity_ok = False
    integrity_detail = "tarball sha256 missing"
    if SHA256_RE.fullmatch(recorded_sha) and tarball_path_value:
        try:
            actual = hashlib.sha256(
                Path(str(tarball_path_value)).read_bytes()
            ).hexdigest()
        except OSError as exc:
            integrity_detail = f"cannot read tarball: {exc}"
        else:
            integrity_ok = actual == recorded_sha
            integrity_detail = (
                "sha256 matches downloaded tarball"
                if integrity_ok
                else f"sha256 mismatch: {actual} != {recorded_sha}"
            )
    checks.append(
        {
            "name": "tarball_integrity",
            "ok": integrity_ok,
            "detail": integrity_detail,
        }
    )

    checks.append(
        {
            "name": "inspection_no_execution",
            "ok": inspect_evidence.get("no_execution") is True,
            "detail": "inspection performed without executing repository code",
        }
    )

    gate = scan.get("gate") or {}
    scanners = scan.get("scanners")
    gate_ok = (
        gate.get("allow") is True
        and scan.get("analysis_completed") is True
        and isinstance(scanners, list)
    )
    checks.append(
        {
            "name": "gate_decision",
            "ok": gate_ok,
            "detail": f"gate allow={gate.get('allow')!r}",
        }
    )

    blocking = dependency.get("blocking") or []
    dependency_ok = dependency.get("assessed") is True and blocking == []
    checks.append(
        {
            "name": "dependency_review",
            "ok": dependency_ok,
            "detail": f"assessed={dependency.get('assessed')!r}, blocking={len(blocking)}",
        }
    )

    sandbox_ok = (
        sandbox_evidence.get("unprivileged") is True
        and sandbox_evidence.get("network") == "denied"
    )
    checks.append(
        {
            "name": "sandbox_unprivileged",
            "ok": sandbox_ok,
            "detail": "unprivileged sandbox with network denied",
        }
    )

    test_results = run_tests.get("results") or []
    # S5 (parent decision): the tests check only passes on positive proof
    # that tests were executed and passed. An explicit NOT APPLICABLE
    # outcome (repository without tests) completes phase 8 but is never
    # presented here as a successful test execution, and evidence without
    # an explicit outcome fails closed.
    test_outcome = run_tests.get("test_outcome")
    tests_passed = (
        run_tests.get("no_secrets") is True
        and test_outcome == TEST_OUTCOME_PASSED
        and bool(test_results)
        and all(
            result.get("exit_code") == 0 and not result.get("timed_out")
            for result in test_results
        )
    )
    if test_outcome == TEST_OUTCOME_NOT_APPLICABLE:
        tests_detail = (
            "NOT APPLICABLE: repository has no allowlisted tests; "
            "test execution not verified"
        )
    else:
        tests_detail = (
            f"{len(test_results)} allowlisted test commands, "
            f"outcome={test_outcome or '(none)'}, all passed={tests_passed}"
        )
    checks.append(
        {
            "name": "tests",
            "ok": bool(tests_passed),
            "detail": tests_detail,
        }
    )

    # W2/T2.2: opt-in provenance verification. With no provenance config
    # the phase stays byte-identical to the pre-provenance behavior; when
    # configured, a denied or unavailable provenance check fails phase 9
    # closed (skip is never clean).
    provenance_record = None
    if provenance is not None:
        provenance_record = _phase9_provenance(provenance, ctx)
        checks.append(
            {
                "name": "provenance",
                "ok": provenance_record["status"]
                == PROVENANCE_STATUS_VERIFIED,
                "detail": provenance_record["reason"],
            }
        )

    all_ok = all(check["ok"] for check in checks)
    verdict_label = "Evidence verified" if all_ok else "Evidence not verified"
    recorded_by_number = {
        entry.get("number"): entry for entry in phase_conditions
    }
    conditions = []
    for spec in PHASES:
        if spec.number == 9:
            ok = all_ok
        else:
            entry = recorded_by_number.get(spec.number)
            ok = (
                entry is not None
                and entry.get("passed") is True
                and entry.get("condition") == spec.condition_to_advance
            )
        conditions.append(
            {
                "number": spec.number,
                "name": spec.name,
                "condition": spec.condition_to_advance,
                "ok": bool(ok),
            }
        )
    verdict = {
        "verdict": verdict_label,
        "ok": all_ok,
        "checks": checks,
        "checks_failed": [check["name"] for check in checks if not check["ok"]],
        "conditions": conditions,
        "commit": commit,
        "tarball_sha256": recorded_sha,
    }
    if provenance_record is not None:
        verdict["provenance"] = provenance_record
    return _result(9, all_ok, verdict)


# ---------------------------------------------------------------------------
# Adapter bundle
# ---------------------------------------------------------------------------


@dataclass
class ProvenancePhaseAdapters(PhaseAdapters):
    """PhaseAdapters plus the optional phase-9 provenance config (W2/T2.2).

    ``provenance`` is a mapping carrying ``manifest_path`` (required) and
    optional ``root``, ``attestation_path``, ``expected_sha256``,
    ``grants`` and ``verifier_deadline_seconds`` (plus, for the full
    ``verify_provenance`` composition, the operator-asserted
    ``signature_verified`` / ``slsa_level`` record claims). ``None`` — the
    default — keeps phase 9 exactly as before: provenance verification is
    opt-in per evaluation and every existing PhaseAdapters/Pipeline
    behavior stays byte-identical when no provenance evidence is supplied.
    """

    provenance: Mapping | None = None


def _bundle_verify_outputs(
    bundle: ProvenancePhaseAdapters, ctx: PipelineContext
) -> PhaseResult:
    """Phase-9 entry point of a bundle: threads the bundle's provenance
    field (read at call time, not a captured copy) into the real adapter."""
    return adapter_verify_outputs(ctx, provenance=bundle.provenance)


def default_adapters(
    gate_profile: str = DEFAULT_GATE_PROFILE,
    provenance: Mapping | None = None,
) -> PhaseAdapters:
    """Builds the real adapter bundle with the selected gate profile (S4).

    ``gate_profile`` binds the phase-5 security gate profile; security-result
    evaluations use ``strict`` by default so an incomplete scan set can never
    be presented as a successful security validation. The gate library
    default (``evaluate_gate`` -> ``normal``) is unchanged.

    ``provenance`` (W2/T2.2) is the optional phase-9 provenance
    configuration threaded into :func:`adapter_verify_outputs` through the
    bundle's ``provenance`` field; ``None`` keeps phase 9 unchanged.
    """
    profile = validate_gate_profile(gate_profile)
    bundle = ProvenancePhaseAdapters(
        search=adapter_search,
        verify=adapter_verify,
        download=adapter_download,
        inspect=adapter_inspect,
        static_scan=functools.partial(
            adapter_static_scan, gate_profile=profile
        ),
        dependency_review=adapter_dependency_review,
        build_sandbox=adapter_build_sandbox,
        run_tests=adapter_run_tests,
        verify_outputs=adapter_verify_outputs,
        provenance=provenance,
    )
    bundle.verify_outputs = functools.partial(_bundle_verify_outputs, bundle)
    return bundle
