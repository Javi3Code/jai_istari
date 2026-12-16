"""Scanner wrappers for the first priority suite: Semgrep, Gitleaks and Trivy.

Each wrapper invokes its scanner as a list-argument subprocess with ``shell=False``
and a scrubbed minimal environment. Missing binaries and a missing offline Trivy
database are graceful skips (``available=False, ok=True`` with a reason in
``summary``), never crashes. Scanner output is untrusted data: it is parsed into
bounded finding dictionaries and never interpreted as instructions.

All three scanners are offline in this configuration: Semgrep uses the local ruleset
in ``harness/gate/rules/semgrep-local.yaml`` (never ``p/ci`` or ``--config auto``),
Gitleaks uses the vetted local ruleset in ``harness/gate/rules/gitleaks.toml`` — which
extends (``[extend] useDefault = true``) rather than replaces gitleaks' embedded default
rules — and scans the directory without git, and Trivy runs with ``--skip-db-update``
and ``--offline-scan``.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

MAX_FINDINGS_PER_SCANNER = 200
MAX_MESSAGE_CHARS = 200
MAX_PREVIEW_ITEMS = 5

# The only keys a finding may ever carry into serialized gate evidence.
FINDING_KEYS = ("severity", "category", "where", "message")
# Raw scanner report fields that must never survive into findings.
RAW_SECRET_FIELDS = ("Secret", "Match")
REDACTED_PLACEHOLDER = "[REDACTED]"

RULES_PATH = Path(__file__).resolve().parent / "rules" / "semgrep-local.yaml"
GITLEAKS_RULES_PATH = Path(__file__).resolve().parent / "rules" / "gitleaks.toml"
DEFAULT_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

_TRIVY_MISSING_DB_MARKERS = (
    "skip-db-update cannot be specified on the first run",
    "db error",
    "vulnerability db",
    "trivy.db",
)


@dataclass(frozen=True)
class ScanResult:
    """Outcome of one scanner invocation."""

    name: str
    available: bool
    ok: bool
    findings: list[dict]
    summary: str


def _build_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the minimal scrubbed environment for scanner subprocesses.

    An explicit ``env`` override is used verbatim (tests). Otherwise only PATH,
    HOME, locale, TMPDIR and local cache pointers are kept; tokens, proxy settings
    and any other ambient variables are dropped.
    """
    if env is not None:
        return dict(env)
    source = os.environ
    scrubbed = {
        "PATH": source.get("PATH") or DEFAULT_PATH,
        "HOME": source.get("HOME") or tempfile.gettempdir(),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    for key in ("TMPDIR", "XDG_CACHE_HOME", "TRIVY_CACHE_DIR"):
        value = source.get(key)
        if value:
            scrubbed[key] = value
    return scrubbed


def _which(name: str, env: Mapping[str, str]) -> str | None:
    return shutil.which(name, path=env.get("PATH", ""))


def _tail(text: str, limit: int = 200) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return "..." + collapsed[-limit:]


def _relative(path: str, root: str | os.PathLike[str]) -> str:
    if not path:
        return "?"
    try:
        candidate = Path(path)
        if candidate.is_absolute():
            try:
                return candidate.resolve().relative_to(Path(root).resolve()).as_posix()
            except (ValueError, OSError):
                return candidate.as_posix()
        return candidate.as_posix()
    except OSError:
        return str(path)


def _clip(text: object, limit: int = MAX_MESSAGE_CHARS) -> str:
    value = " ".join(str(text).split())
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _cap(findings: list[dict]) -> list[dict]:
    return findings[:MAX_FINDINGS_PER_SCANNER]


def redact_finding(finding: Mapping) -> dict:
    """Structurally drop every raw scanner field from a finding.

    Only the bounded keys in :data:`FINDING_KEYS` survive, so raw report
    fields such as ``Secret`` or ``Match`` can never reach serialized gate
    evidence — independent of any scanner binary being installed.
    """
    return {key: finding[key] for key in FINDING_KEYS if key in finding}


def _scrub_raw_secret_values(finding: dict, raw: Mapping) -> dict:
    """Ensure raw ``Secret``/``Match`` values never appear in a bounded finding.

    A crafted report can echo a secret value inside ``Description`` or
    ``Title``; any occurrence is replaced with a redaction placeholder.
    """
    message = finding.get("message", "")
    for field in RAW_SECRET_FIELDS:
        value = raw.get(field)
        if isinstance(value, str) and value and value in message:
            message = message.replace(value, REDACTED_PLACEHOLDER)
    finding["message"] = message
    return finding


def _run(
    argv: list[str], env: Mapping[str, str], timeout: int
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - list args, shell=False, no untrusted shell
        argv,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        env=dict(env),
        shell=False,
        check=False,
    )


def _summary_for(findings: list[dict]) -> str:
    count = len(findings)
    if count == 0:
        return "no findings"
    if count >= MAX_FINDINGS_PER_SCANNER:
        return f"{count} finding(s) (list capped at {MAX_FINDINGS_PER_SCANNER})"
    return f"{count} finding(s)"


def parse_semgrep_output(payload: Mapping, root: str | os.PathLike[str]) -> list[dict]:
    """Parse Semgrep JSON output into bounded finding dictionaries."""
    findings: list[dict] = []
    results = payload.get("results") or []
    if not isinstance(results, list):
        return findings
    for entry in results:
        if not isinstance(entry, Mapping):
            continue
        extra = entry.get("extra") or {}
        start = entry.get("start") or {}
        check_id = str(entry.get("check_id") or "unknown")
        message = _clip(extra.get("message") or "")
        findings.append(
            _scrub_raw_secret_values(
                {
                    "severity": str(extra.get("severity") or "INFO").strip().lower(),
                    "category": "sast",
                    "where": f"{_relative(str(entry.get('path') or ''), root)}"
                    f":{start.get('line', 0) if isinstance(start, Mapping) else 0}",
                    "message": f"{check_id}: {message}" if message else check_id,
                },
                entry,
            )
        )
    return _cap([redact_finding(finding) for finding in findings])


def parse_gitleaks_report(payload: object, root: str | os.PathLike[str]) -> list[dict]:
    """Parse a Gitleaks JSON report into bounded finding dictionaries.

    Secret values and raw matches are deliberately discarded, never returned.
    """
    findings: list[dict] = []
    if not isinstance(payload, list):
        return findings
    for entry in payload:
        if not isinstance(entry, Mapping):
            continue
        rule_id = str(entry.get("RuleID") or "unknown")
        description = _clip(entry.get("Description") or rule_id)
        line = entry.get("StartLine") or 0
        findings.append(
            _scrub_raw_secret_values(
                {
                    "severity": "high",
                    "category": "secret",
                    "where": f"{_relative(str(entry.get('File') or ''), root)}:{line}",
                    "message": f"{rule_id}: {description}",
                },
                entry,
            )
        )
    return _cap([redact_finding(finding) for finding in findings])


def parse_trivy_output(payload: Mapping, root: str | os.PathLike[str]) -> list[dict]:
    """Parse Trivy JSON output into bounded finding dictionaries.

    Secret matches are discarded, never returned.
    """
    findings: list[dict] = []
    results = payload.get("Results") or []
    if not isinstance(results, list):
        return findings
    for result in results:
        if not isinstance(result, Mapping):
            continue
        target = _relative(str(result.get("Target") or ""), root)
        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, Mapping):
                continue
            findings.append(
                {
                    "severity": str(vulnerability.get("Severity") or "UNKNOWN")
                    .strip()
                    .lower(),
                    "category": "vuln",
                    "where": target,
                    "message": (
                        f"{vulnerability.get('VulnerabilityID', 'unknown')} "
                        f"({vulnerability.get('PkgName', 'unknown')}): "
                        f"{_clip(vulnerability.get('Title') or '')}"
                    ),
                }
            )
        for secret in result.get("Secrets") or []:
            if not isinstance(secret, Mapping):
                continue
            findings.append(
                _scrub_raw_secret_values(
                    {
                        "severity": str(secret.get("Severity") or "HIGH").strip().lower(),
                        "category": "secret",
                        "where": f"{target}:{secret.get('StartLine', 0)}",
                        "message": (
                            f"{secret.get('RuleID', 'unknown')}: "
                            f"{_clip(secret.get('Title') or '')}"
                        ),
                    },
                    secret,
                )
            )
        for misconfiguration in result.get("Misconfigurations") or []:
            if not isinstance(misconfiguration, Mapping):
                continue
            findings.append(
                {
                    "severity": str(misconfiguration.get("Severity") or "UNKNOWN")
                    .strip()
                    .lower(),
                    "category": "misconfig",
                    "where": target,
                    "message": (
                        f"{misconfiguration.get('ID', 'unknown')}: "
                        f"{_clip(misconfiguration.get('Title') or '')}"
                    ),
                }
            )
    return _cap([redact_finding(finding) for finding in findings])


def run_semgrep(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> ScanResult:
    """Run Semgrep offline with the local ruleset."""
    base_env = _build_env(env)
    executable = _which("semgrep", base_env)
    if executable is None:
        return ScanResult(
            "semgrep", False, True, [], "skipped: semgrep binary not found on PATH"
        )
    with tempfile.TemporaryDirectory() as scratch:
        harness_env = dict(base_env)
        harness_env["HOME"] = scratch
        harness_env["TMPDIR"] = scratch
        argv = [
            executable,
            "scan",
            "--config",
            str(RULES_PATH),
            "--metrics=off",
            "--disable-version-check",
            "--json",
            "--quiet",
            str(root),
        ]
        try:
            completed = _run(argv, harness_env, timeout)
        except subprocess.TimeoutExpired:
            return ScanResult(
                "semgrep", True, False, [], f"timed out after {timeout}s"
            )
        except OSError as error:
            return ScanResult(
                "semgrep", True, False, [], f"failed to launch: {_tail(str(error))}"
            )
    if completed.returncode not in (0, 1):
        return ScanResult(
            "semgrep",
            True,
            False,
            [],
            f"semgrep exited {completed.returncode}: {_tail(completed.stderr)}",
        )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return ScanResult(
            "semgrep",
            True,
            False,
            [],
            f"unparseable semgrep JSON output (exit {completed.returncode})",
        )
    if not isinstance(payload, Mapping):
        return ScanResult("semgrep", True, False, [], "unexpected semgrep JSON shape")
    findings = parse_semgrep_output(payload, root)
    return ScanResult("semgrep", True, True, findings, _summary_for(findings))


def run_gitleaks(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> ScanResult:
    """Run Gitleaks on a plain directory (no git history) with the local ruleset."""
    base_env = _build_env(env)
    executable = _which("gitleaks", base_env)
    if executable is None:
        return ScanResult(
            "gitleaks", False, True, [], "skipped: gitleaks binary not found on PATH"
        )
    with tempfile.TemporaryDirectory() as scratch:
        harness_env = dict(base_env)
        harness_env["HOME"] = scratch
        harness_env["TMPDIR"] = scratch
        report_path = Path(scratch) / "gitleaks-report.json"
        argv = [
            executable,
            "detect",
            "--no-git",
            "--source",
            str(root),
            "--no-banner",
            "--config",
            str(GITLEAKS_RULES_PATH),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
        ]
        try:
            completed = _run(argv, harness_env, timeout)
        except subprocess.TimeoutExpired:
            return ScanResult(
                "gitleaks", True, False, [], f"timed out after {timeout}s"
            )
        except OSError as error:
            return ScanResult(
                "gitleaks", True, False, [], f"failed to launch: {_tail(str(error))}"
            )
        if completed.returncode != 0:
            return ScanResult(
                "gitleaks",
                True,
                False,
                [],
                f"gitleaks exited {completed.returncode}: {_tail(completed.stderr)}",
            )
        if not report_path.is_file():
            return ScanResult(
                "gitleaks", True, False, [], "gitleaks produced no report file"
            )
        try:
            raw_report = report_path.read_text(encoding="utf-8", errors="replace")
            payload = json.loads(raw_report) if raw_report.strip() else []
        except (OSError, json.JSONDecodeError):
            return ScanResult(
                "gitleaks", True, False, [], "unparseable gitleaks JSON report"
            )
    findings = parse_gitleaks_report(payload, root)
    return ScanResult("gitleaks", True, True, findings, _summary_for(findings))


def _looks_like_missing_database(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _TRIVY_MISSING_DB_MARKERS)


def run_trivy(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> ScanResult:
    """Run Trivy filesystem scan offline; a missing local DB is a graceful skip."""
    base_env = _build_env(env)
    executable = _which("trivy", base_env)
    if executable is None:
        return ScanResult(
            "trivy", False, True, [], "skipped: trivy binary not found on PATH"
        )
    argv = [
        executable,
        "fs",
        "--scanners",
        "vuln,secret,misconfig",
        "--skip-db-update",
        "--offline-scan",
        "--format",
        "json",
        "--quiet",
        str(root),
    ]
    try:
        completed = _run(argv, base_env, timeout)
    except subprocess.TimeoutExpired:
        return ScanResult("trivy", True, False, [], f"timed out after {timeout}s")
    except OSError as error:
        return ScanResult(
            "trivy", True, False, [], f"failed to launch: {_tail(str(error))}"
        )
    if completed.returncode != 0:
        combined = f"{completed.stdout}\n{completed.stderr}"
        if _looks_like_missing_database(combined):
            return ScanResult(
                "trivy",
                False,
                True,
                [],
                "skipped: trivy vulnerability database not available offline",
            )
        return ScanResult(
            "trivy",
            True,
            False,
            [],
            f"trivy exited {completed.returncode}: {_tail(completed.stderr)}",
        )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return ScanResult(
            "trivy", True, False, [], "unparseable trivy JSON output"
        )
    if not isinstance(payload, Mapping):
        return ScanResult("trivy", True, False, [], "unexpected trivy JSON shape")
    findings = parse_trivy_output(payload, root)
    return ScanResult("trivy", True, True, findings, _summary_for(findings))


def run_all_scanners(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> list[ScanResult]:
    """Run the first priority suite in fixed order: Semgrep, Gitleaks, Trivy."""
    base_env = _build_env(env)
    return [
        run_semgrep(root, timeout=timeout, env=base_env),
        run_gitleaks(root, timeout=timeout, env=base_env),
        run_trivy(root, timeout=timeout, env=base_env),
    ]
