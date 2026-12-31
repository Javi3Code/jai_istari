"""Standalone report-normalization flow: merge already-produced scanner JSON.

Accepts paths to already-produced Semgrep, Gitleaks and Trivy JSON reports
(paths only — nothing is fetched, no URLs are resolved, no network access) and
merges them into one stable normalized evidence document (JSON or Markdown)
using the installed ``jq`` and ``yq`` binaries through an injectable runner.

Process boundary (same rules as the deterministic layer):

- ``shell=False`` everywhere; every subprocess is a list-argument argv.
- Strict argv allowlist: the runner only ever receives the exact argv shapes
  built by this module (``jq -c <one of the fixed filters>`` — the three
  per-scanner extraction filters plus the merge filter generated from
  ``SCANNER_NAMES`` — and ``yq -o=json .``); anything else is rejected with
  ``ValueError`` before the runner is called.
- Scrubbed minimal environment (PATH, HOME, locale, TMPDIR only): tokens,
  proxies and any other ambient variables are dropped.
- No file writes outside an explicit ``--output`` path, and that write is
  guarded: ``--output`` may not collide with any input path, an existing
  output file is never overwritten silently (``--force`` opts in), and the
  write itself is atomic — a sibling temp file plus rename inside the output
  directory — so an interrupted write can never leave a truncated evidence
  artifact and no temp file survives the run.
- Graceful explicit skip: a missing binary, a missing input file, an empty
  file, an input over the documented size ceiling or malformed input produces
  an explicit ``skipped``/``not-provided`` entry with a reason — never a
  clean claim. ``coverage_complete`` is true only when every scanner in the
  authoritative ``SCANNER_NAMES`` list was provided and parsed OK; the jq
  merge filter and the Python mirror both derive the expected count from
  that one list, so the two paths cannot drift.

Gitleaks secret values are redacted: the jq extraction returns raw ``Secret``
values separately, Python scrubs them out of every carried finding field of
every scanner (not only the gitleaks ``description``) and out of any
stderr-derived skip reason, replacing them with ``[REDACTED]``, and discards
them; they never reach the document.

This is a Level-1 (Research) flow: it only reads and normalizes data. It
never executes downloaded code, never fetches and never changes any gate
decision or verdict.

CLI:
    python3 -m harness.flows.normalize_report \
        [--semgrep PATH] [--gitleaks PATH] [--trivy PATH] \
        [--title TITLE] [--generated-at ISO8601] \
        [--format json|markdown] [--output PATH] [--force]

Direct file invocation (``python3 harness/flows/normalize_report.py``) also
works from a fresh checkout without the repository root on ``sys.path``:
the module bootstraps the repository root onto ``sys.path`` when the
repository package is not importable, so ``SCANNER_NAMES`` keeps deriving
from ``harness.gate.scanner_registry`` in every execution mode.

The normalized document is written to ``--output`` when given (the only file
this flow ever writes; atomic via sibling temp file plus rename, refused when
it collides with an input path or would silently overwrite an existing file
unless ``--force`` is given), otherwise to stdout. Exit code is always 0 for
a successful run, including runs with explicit skips.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping

try:
    from harness.gate.scanner_registry import SCANNERS
except ModuleNotFoundError:
    # R3-001: direct file invocation (``python3 harness/flows/normalize_report.py``)
    # from a fresh checkout puts only this file's directory on ``sys.path``,
    # so the repository package is not importable and the CLI used to fail
    # during import. Put the repository root (two levels above this file)
    # on ``sys.path`` and retry, so direct invocation works again while
    # ``SCANNER_NAMES`` still derives from the single registry — no literal
    # scanner list. Normal package invocation
    # (``python3 -m harness.flows.normalize_report``) never reaches this
    # fallback: the package import succeeds there, so the behavior is
    # identical in both modes. The registry is dependency-free (stdlib
    # only), so this import cannot fail for any other reason.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from harness.gate.scanner_registry import SCANNERS

# S4: the scanner list derives from the single declarative registry
# (harness/gate/scanner_registry.py) — no duplicated scanner list. The value
# and type are unchanged: a tuple of the three names in fixed order, so the
# module attribute stays patchable by consumers that override it.
SCANNER_NAMES = tuple(spec.name for spec in SCANNERS)
SCHEMA = "gandalf.normalized-evidence.v1"
REDACTED_PLACEHOLDER = "[REDACTED]"
MAX_FINDINGS_PER_SCANNER = 200
# Documented input ceiling: any single report larger than this is an explicit
# skip, never a clean claim (guards against unbounded reads of hostile input).
MAX_INPUT_BYTES = 10 * 1024 * 1024  # 10 MiB
TIMEOUT_SECONDS = 30
DEFAULT_TITLE = "Normalized scanner evidence"
# Homebrew first on purpose (macOS host); system paths stay as fallback.
DEFAULT_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

# ---------------------------------------------------------------------------
# Fixed jq filters (the only jq argv the allowlist accepts)
# ---------------------------------------------------------------------------

SEMGREP_FILTER = (
    '(if (type == "object" and (.results | type) == "array") then .results '
    'else error("unexpected semgrep JSON shape") end) '
    '| map(select(type == "object")) '
    '| map({severity: ((.extra.severity // "INFO") | tostring | ascii_downcase), '
    'rule: ((.check_id // "unknown") | tostring), '
    'path: ((.path // "") | tostring), '
    'line: ((.start.line // 0) | if type == "number" then . else 0 end), '
    'message: ((.extra.message // "") | tostring)})'
)

GITLEAKS_FILTER = (
    '(if type == "array" then . else error("unexpected gitleaks JSON shape") end) '
    '| map(select(type == "object")) as $all '
    '| {findings: ($all | map({severity: "high", '
    'rule: ((.RuleID // "unknown") | tostring), '
    'file: ((.File // "") | tostring), '
    'line: ((.StartLine // 0) | if type == "number" then . else 0 end), '
    'description: ((.Description // "") | tostring)})), '
    'secrets: ($all | map(.Secret // empty | select(type == "string")))}'
)

TRIVY_FILTER = (
    '(if (type == "object" and (.Results | type) == "array") then .Results '
    'else error("unexpected trivy JSON shape") end) '
    '| map(select(type == "object")) '
    '| map(. as $r | (($r.Target // "") | tostring) as $t | '
    '(((( $r.Vulnerabilities // []) | if type == "array" then . else [] end) '
    '| map(select(type == "object")) '
    '| map({severity: ((.Severity // "UNKNOWN") | tostring | ascii_downcase), '
    'category: "vuln", target: $t, '
    'id: ((.VulnerabilityID // "unknown") | tostring), '
    'package: ((.PkgName // "unknown") | tostring), '
    'title: ((.Title // "") | tostring)})) + '
    '((($r.Secrets // []) | if type == "array" then . else [] end) '
    '| map(select(type == "object")) '
    '| map({severity: ((.Severity // "HIGH") | tostring | ascii_downcase), '
    'category: "secret", target: $t, '
    'id: ((.RuleID // "unknown") | tostring), package: "", '
    'title: ((.Title // "") | tostring)})) + '
    '((($r.Misconfigurations // []) | if type == "array" then . else [] end) '
    '| map(select(type == "object")) '
    '| map({severity: ((.Severity // "UNKNOWN") | tostring | ascii_downcase), '
    'category: "misconfig", target: $t, '
    'id: ((.ID // "unknown") | tostring), package: "", '
    'title: ((.Title // "") | tostring)})))) '
    '| add // []'
)

def build_merge_filter() -> str:
    """Build the jq merge filter from the authoritative scanner list.

    ``coverage_complete`` compares the number of ``ok`` inputs against
    ``len(SCANNER_NAMES)`` — the same single source of truth the Python
    mirror ``assemble_document`` uses — so the jq and Python paths cannot
    drift when a scanner is added or renamed. The schema literal is taken
    from ``SCHEMA`` for the same reason.
    """
    return (
        '{schema: "' + SCHEMA + '", generated_at: .generated_at, '
        'title: .title, tooling: .tooling, inputs: .inputs, findings: .findings, '
        'counts: ((.findings | to_entries | map({(.key): (.value | length)}) '
        '| add // {}) + {total: ([.findings[] | length] | add // 0)}), '
        'skips: [.inputs | to_entries[] | select(.value.status != "ok") '
        '| {scanner: .key, status: .value.status, reason: .value.reason}], '
        'coverage_complete: (([.inputs[] | select(.status == "ok")] | length) == '
        + str(len(SCANNER_NAMES)) +
        '), notes: (.notes // [])}'
    )


EXTRACTION_FILTERS = {
    "semgrep": SEMGREP_FILTER,
    "gitleaks": GITLEAKS_FILTER,
    "trivy": TRIVY_FILTER,
}


def allowed_jq_filters() -> frozenset:
    """The exact jq filter strings the argv allowlist accepts.

    Derived from the current authoritative scanner list so the allowlist
    always matches the filter ``normalize_report`` builds at run time; a
    stale hardcoded-count filter is rejected once ``SCANNER_NAMES`` changes.
    """
    return frozenset(EXTRACTION_FILTERS.values()) | {build_merge_filter()}


# ---------------------------------------------------------------------------
# Process boundary: runner, environment, argv allowlist
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RunnerResult:
    """Outcome of one tool invocation (mirrors subprocess.CompletedProcess)."""

    returncode: int
    stdout: str
    stderr: str


def build_scrubbed_env() -> dict[str, str]:
    """Return the minimal scrubbed environment for tool subprocesses.

    Only PATH, HOME, locale and TMPDIR survive; tokens, proxy settings and any
    other ambient variables are dropped.
    """
    source = os.environ
    env = {
        "PATH": source.get("PATH") or DEFAULT_PATH,
        "HOME": source.get("HOME") or tempfile.gettempdir(),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    tmpdir = source.get("TMPDIR")
    if tmpdir:
        env["TMPDIR"] = tmpdir
    return env


def default_runner(
    argv: list[str], *, env: Mapping[str, str], input_text: str, timeout: int
) -> RunnerResult:
    """Run one allowlisted argv with ``shell=False`` and a scrubbed environment."""
    completed = subprocess.run(  # noqa: S603 - list args, shell=False, no untrusted shell
        argv,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        env=dict(env),
        shell=False,
        check=False,
        input=input_text,
    )
    return RunnerResult(completed.returncode, completed.stdout, completed.stderr)


def default_which(name: str, env: Mapping[str, str]) -> str | None:
    return shutil.which(name, path=env.get("PATH", ""))


def is_allowlisted_argv(argv, *, jq_path: str | None, yq_path: str | None) -> bool:
    """Structural allowlist check against the exact argv shapes this module builds.

    Accepted shapes (positional, no substring scan):

        [<jq>, "-c", <one of the fixed filters>]
        [<yq>, "-o=json", "."]

    The accepted jq filters are the three per-scanner extraction filters
    plus the merge filter derived from the current ``SCANNER_NAMES`` list
    (``allowed_jq_filters()``), so the allowlist can never drift from the
    filter ``normalize_report`` builds at run time.

    Anything else (``sh -c``, arbitrary filters, extra arguments, a different
    binary) is rejected.
    """
    if not isinstance(argv, list) or not argv:
        return False
    head = argv[0]
    if jq_path is not None and head == jq_path:
        return len(argv) == 3 and argv[1] == "-c" and argv[2] in allowed_jq_filters()
    if yq_path is not None and head == yq_path:
        return argv == [yq_path, "-o=json", "."]
    return False


def _run_tool(
    runner: Callable,
    argv: list[str],
    *,
    env: Mapping[str, str],
    input_text: str,
    timeout: int,
    jq_path: str | None,
    yq_path: str | None,
) -> RunnerResult:
    """Validate argv against the strict allowlist, then invoke the runner."""
    if not is_allowlisted_argv(argv, jq_path=jq_path, yq_path=yq_path):
        raise ValueError(f"argv is not on the strict allowlist: {argv!r}")
    return runner(argv, env=env, input_text=input_text, timeout=timeout)


def _tail(text: str, limit: int = 200) -> str:
    collapsed = " ".join(str(text or "").split())
    if len(collapsed) <= limit:
        return collapsed
    return "..." + collapsed[-limit:]


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


def assemble_document(
    *,
    generated_at: str,
    title: str,
    tooling: dict,
    inputs: dict,
    findings: dict,
    notes: list,
) -> dict:
    """Assemble the normalized document (Python mirror of the jq merge filter).

    Used as the explicit fallback when jq is unavailable or its merge step
    fails, so the document shape stays stable on every path. ``coverage_complete``
    is derived from ``SCANNER_NAMES`` — the same single authoritative scanner
    list ``build_merge_filter`` uses for the jq path — so the two paths can
    never disagree on coverage.
    """
    counts = {name: len(findings.get(name) or []) for name in SCANNER_NAMES}
    counts["total"] = sum(counts.values())
    skips = [
        {
            "scanner": name,
            "status": inputs[name]["status"],
            "reason": inputs[name]["reason"],
        }
        for name in SCANNER_NAMES
        if inputs[name]["status"] != "ok"
    ]
    return {
        "schema": SCHEMA,
        "generated_at": generated_at,
        "title": title,
        "tooling": tooling,
        "inputs": inputs,
        "findings": findings,
        "counts": counts,
        "skips": skips,
        "coverage_complete": all(
            inputs[name]["status"] == "ok" for name in SCANNER_NAMES
        ),
        "notes": list(notes),
    }


def _scrub_text(text: str, secret_values: list) -> str:
    """Replace every known raw secret value inside one string."""
    for secret in secret_values:
        if secret in text:
            text = text.replace(secret, REDACTED_PLACEHOLDER)
    return text


def scrub_secret_values(findings: list, secrets: list) -> list:
    """Replace every raw secret value inside every carried finding field.

    Every string field of every finding dict is scrubbed (not only the
    gitleaks ``description``), so a secret value can never survive in a
    path, message, title, target or any other carried field. The secret
    values themselves are never returned or stored: only the
    ``[REDACTED]`` placeholder survives.
    """
    secret_values = [s for s in secrets if isinstance(s, str) and s]
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        for key, value in finding.items():
            if isinstance(value, str):
                finding[key] = _scrub_text(value, secret_values)
    return findings


def _cap_findings(findings: list) -> tuple[list, bool]:
    if len(findings) <= MAX_FINDINGS_PER_SCANNER:
        return findings, False
    return findings[:MAX_FINDINGS_PER_SCANNER], True


def _read_input(path: str) -> tuple[str | None, str | None]:
    """Read one already-produced input file; returns ``(text, None)`` or ``(None, reason)``.

    Inputs larger than ``MAX_INPUT_BYTES`` are an explicit skip, never a
    clean claim: the ceiling bounds the read before any parsing happens.
    """
    candidate = Path(path)
    if not candidate.is_file():
        return None, f"input file not found: {candidate}"
    try:
        size = candidate.stat().st_size
    except OSError as exc:
        return None, f"input file unreadable: {type(exc).__name__}: {exc}"
    if size > MAX_INPUT_BYTES:
        return None, (
            f"input file exceeds the {MAX_INPUT_BYTES}-byte input ceiling "
            f"({size} bytes); explicit skip, never a clean claim"
        )
    try:
        with candidate.open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        return None, f"input file unreadable: {type(exc).__name__}: {exc}"
    if len(raw) > MAX_INPUT_BYTES:
        return None, (
            f"input file exceeds the {MAX_INPUT_BYTES}-byte input ceiling; "
            "explicit skip, never a clean claim"
        )
    text = raw.decode("utf-8", errors="replace")
    if not text.strip():
        return None, "input file is empty (no JSON content)"
    return text, None


def _extract(
    scanner: str,
    raw_text: str,
    *,
    runner: Callable,
    env: Mapping[str, str],
    jq_path: str,
    timeout: int,
) -> tuple[object, str | None]:
    """Run one fixed jq extraction filter; returns ``(payload, None)`` or ``(None, reason)``."""
    argv = [jq_path, "-c", EXTRACTION_FILTERS[scanner]]
    try:
        result = _run_tool(
            runner,
            argv,
            env=env,
            input_text=raw_text,
            timeout=timeout,
            jq_path=jq_path,
            yq_path=None,
        )
    except subprocess.TimeoutExpired:
        return None, f"jq extraction timed out after {timeout}s"
    except OSError as exc:
        return None, f"jq failed to launch: {type(exc).__name__}: {exc}"
    if result.returncode != 0:
        return None, f"jq extraction failed (exit {result.returncode}): {_tail(result.stderr)}"
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None, "jq extraction produced unparseable JSON"
    if scanner == "gitleaks":
        if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
            return None, "unexpected gitleaks extraction shape"
    elif not isinstance(payload, list):
        return None, f"unexpected {scanner} extraction shape"
    return payload, None


def normalize_report(
    sources: Mapping[str, str | None],
    *,
    runner: Callable | None = None,
    which: Callable[[str, Mapping[str, str]], str | None] | None = None,
    env: Mapping[str, str] | None = None,
    generated_at: str | None = None,
    title: str | None = None,
) -> dict:
    """Normalize already-produced scanner JSON paths into one stable document.

    ``sources`` maps each scanner name to an input path or ``None``. The
    runner (subprocess by default) and the binary resolver are injectable for
    tests. Every failure mode is an explicit skip with a reason; the document
    never claims a scanner is clean when it was not parsed.
    """
    if title is not None and not title.strip():
        raise ValueError(
            "title must not be empty or whitespace-only; pass None to use "
            "the derived default title"
        )
    runner = runner if runner is not None else default_runner
    which = which if which is not None else default_which
    env = env if env is not None else build_scrubbed_env()
    timestamp = generated_at or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    heading = " ".join(str(title).split()) if title is not None else DEFAULT_TITLE

    jq_path = which("jq", env)
    yq_path = which("yq", env)
    tooling = {"jq": jq_path or "unavailable", "yq": yq_path or "unavailable"}
    notes: list[str] = []
    inputs: dict = {}
    findings: dict = {name: [] for name in SCANNER_NAMES}
    known_secrets: list[str] = []

    for name in SCANNER_NAMES:
        path = sources.get(name)
        if path is None:
            inputs[name] = {"path": None, "status": "not-provided", "reason": None}
            continue
        text, reason = _read_input(path)
        if reason is not None:
            inputs[name] = {"path": str(path), "status": "skipped", "reason": reason}
            continue
        if jq_path is None:
            inputs[name] = {
                "path": str(path),
                "status": "skipped",
                "reason": "jq binary not found on PATH; extraction skipped "
                          "(explicit skip, never a clean claim)",
            }
            continue
        payload, reason = _extract(
            name, text, runner=runner, env=env, jq_path=jq_path, timeout=TIMEOUT_SECONDS
        )
        if reason is not None:
            inputs[name] = {"path": str(path), "status": "skipped", "reason": reason}
            continue
        if name == "gitleaks":
            scanner_findings = payload.get("findings") or []
            known_secrets = [
                s for s in (payload.get("secrets") or [])
                if isinstance(s, str) and s
            ]
            scrub_secret_values(scanner_findings, known_secrets)
        else:
            scanner_findings = payload
        scanner_findings, capped = _cap_findings(scanner_findings)
        if capped:
            notes.append(f"{name} findings capped at {MAX_FINDINGS_PER_SCANNER}")
        findings[name] = scanner_findings
        inputs[name] = {"path": str(path), "status": "ok", "reason": None}

    # Redaction is a final pass over everything carried: every finding field
    # of every scanner and every stderr-derived skip reason/notes, so a secret
    # value seen in one scanner can never survive in another scanner's text.
    if known_secrets:
        for name in SCANNER_NAMES:
            scrub_secret_values(findings[name], known_secrets)
            entry = inputs[name]
            if isinstance(entry.get("reason"), str):
                entry["reason"] = _scrub_text(entry["reason"], known_secrets)
        notes[:] = [_scrub_text(note, known_secrets) for note in notes]

    merge_input = {
        "generated_at": timestamp,
        "title": heading,
        "tooling": tooling,
        "inputs": inputs,
        "findings": findings,
        "notes": notes,
    }
    merged = None
    if jq_path is not None:
        try:
            result = _run_tool(
                runner,
                [jq_path, "-c", build_merge_filter()],
                env=env,
                input_text=json.dumps(merge_input),
                timeout=TIMEOUT_SECONDS,
                jq_path=jq_path,
                yq_path=yq_path,
            )
        except subprocess.TimeoutExpired:
            result = None
            notes.append("jq merge timed out; Python stdlib fallback used")
        except OSError as exc:
            result = None
            notes.append(f"jq merge failed to launch ({type(exc).__name__}); Python stdlib fallback used")
        if result is not None and result.returncode == 0:
            try:
                candidate = json.loads(result.stdout)
            except json.JSONDecodeError:
                candidate = None
            if isinstance(candidate, dict):
                merged = candidate
            else:
                notes.append("jq merge produced an unexpected shape; Python stdlib fallback used")
        elif result is not None:
            notes.append(
                f"jq merge failed (exit {result.returncode}): {_tail(result.stderr)}; "
                "Python stdlib fallback used"
            )
    if merged is None:
        if jq_path is None:
            notes.append(
                "jq unavailable: merged with the Python stdlib fallback "
                "(explicit, never a clean claim)"
            )
        merged = assemble_document(
            generated_at=timestamp,
            title=heading,
            tooling=tooling,
            inputs=inputs,
            findings=findings,
            notes=notes,
        )

    document = merged
    if yq_path is not None:
        try:
            result = _run_tool(
                runner,
                [yq_path, "-o=json", "."],
                env=env,
                input_text=json.dumps(document),
                timeout=TIMEOUT_SECONDS,
                jq_path=jq_path,
                yq_path=yq_path,
            )
        except subprocess.TimeoutExpired:
            result = None
        except OSError:
            result = None
        if result is not None and result.returncode == 0:
            try:
                candidate = json.loads(result.stdout)
            except json.JSONDecodeError:
                candidate = None
            if isinstance(candidate, dict):
                document = candidate
            else:
                notes.append("yq normalization produced an unexpected shape; Python stdlib fallback used")
        else:
            detail = f" (exit {result.returncode})" if result is not None else ""
            notes.append(
                f"yq normalization failed{detail}; Python stdlib json fallback used"
            )
    else:
        notes.append(
            "yq unavailable: normalized with the Python stdlib json fallback (explicit)"
        )
    # Notes recorded after the merge (yq fallbacks) must still reach the
    # document: the notes list is the single source of truth.
    if isinstance(document, dict):
        document["notes"] = list(notes)
    return document


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def _short(value, limit: int = 200) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text.replace("|", "\\|")


def render_markdown(document: dict) -> str:
    """Render the normalized document as Markdown evidence."""
    inputs = document.get("inputs") or {}
    findings = document.get("findings") or {}
    tooling = document.get("tooling") or {}
    lines: list[str] = []
    lines.append(f"# Normalized scanner evidence — {document.get('title') or DEFAULT_TITLE}")
    lines.append("")
    lines.append(f"- Generated (UTC): {document.get('generated_at')}")
    lines.append(f"- Schema: `{SCHEMA}`")
    lines.append(
        f"- Coverage complete: `{document.get('coverage_complete')}` "
        "(all three scanners must be provided and parse OK)"
    )
    lines.append(f"- Tooling: jq=`{_short(tooling.get('jq'))}`, yq=`{_short(tooling.get('yq'))}`")
    lines.append(
        "- Inputs: already-produced scanner JSON paths only; no fetching, no "
        "network; jq/yq run with `shell=False`, a strict argv allowlist and a "
        "scrubbed environment; no file writes outside an explicit `--output` path"
    )
    lines.append("")
    lines.append("## Coverage and explicit skips")
    lines.append("")
    lines.append("| Scanner | Input path | Status | Reason | Findings |")
    lines.append("|---------|------------|--------|--------|----------|")
    for name in SCANNER_NAMES:
        entry = inputs.get(name) or {}
        count = len(findings.get(name) or [])
        lines.append(
            f"| {name} | {_short(entry.get('path') or '(not provided)')} | "
            f"{entry.get('status')} | {_short(entry.get('reason') or '(none)', 160)} | "
            f"{count} |"
        )
    lines.append("")
    skips = document.get("skips") or []
    if skips:
        lines.append("Explicit skips (never a clean claim):")
        lines.append("")
        for item in skips:
            lines.append(
                f"- {item.get('scanner')}: status=`{item.get('status')}` "
                f"reason=`{_short(item.get('reason') or '(none)')}`"
            )
    else:
        lines.append("No skips: every provided input parsed OK.")
    lines.append("")
    lines.append("## Findings")
    lines.append("")

    semgrep = findings.get("semgrep") or []
    lines.append(f"### Semgrep ({len(semgrep)})")
    lines.append("")
    if semgrep:
        lines.append("| Severity | Rule | Location | Message |")
        lines.append("|----------|------|----------|---------|")
        for item in semgrep:
            lines.append(
                f"| {_short(item.get('severity'))} | {_short(item.get('rule'))} | "
                f"{_short(str(item.get('path')) + ':' + str(item.get('line')))} | "
                f"{_short(item.get('message'))} |"
            )
    else:
        lines.append("_No semgrep findings recorded (see coverage above)._")
    lines.append("")

    gitleaks = findings.get("gitleaks") or []
    lines.append(f"### Gitleaks ({len(gitleaks)})")
    lines.append("")
    if gitleaks:
        lines.append("| Severity | Rule | Location | Description |")
        lines.append("|----------|------|----------|-------------|")
        for item in gitleaks:
            lines.append(
                f"| {_short(item.get('severity'))} | {_short(item.get('rule'))} | "
                f"{_short(str(item.get('file')) + ':' + str(item.get('line')))} | "
                f"{_short(item.get('description'))} |"
            )
    else:
        lines.append("_No gitleaks findings recorded (see coverage above)._")
    lines.append("")

    trivy = findings.get("trivy") or []
    lines.append(f"### Trivy ({len(trivy)})")
    lines.append("")
    if trivy:
        lines.append("| Severity | Category | Target | ID | Package | Title |")
        lines.append("|----------|----------|--------|----|---------|-------|")
        for item in trivy:
            lines.append(
                f"| {_short(item.get('severity'))} | {_short(item.get('category'))} | "
                f"{_short(item.get('target'))} | {_short(item.get('id'))} | "
                f"{_short(item.get('package'))} | {_short(item.get('title'))} |"
            )
    else:
        lines.append("_No trivy findings recorded (see coverage above)._")
    lines.append("")

    notes = document.get("notes") or []
    lines.append("## Notes")
    lines.append("")
    if notes:
        for note in notes:
            lines.append(f"- {_short(note)}")
    else:
        lines.append("- (none)")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="harness.flows.normalize_report",
        description=(
            "Merge already-produced Semgrep, Gitleaks and Trivy JSON reports "
            "(paths only, never fetched) into one stable normalized evidence "
            "document using the installed jq and yq binaries. No network, no "
            "installs, no file writes outside an explicit --output path."
        ),
    )
    parser.add_argument(
        "--semgrep", default=None,
        help="Path to an already-produced Semgrep JSON report (never fetched)",
    )
    parser.add_argument(
        "--gitleaks", default=None,
        help="Path to an already-produced Gitleaks JSON report (never fetched)",
    )
    parser.add_argument(
        "--trivy", default=None,
        help="Path to an already-produced Trivy JSON report (never fetched)",
    )
    parser.add_argument(
        "--title", default=None,
        help=(
            "Optional Markdown evidence title (defaults to a neutral title; "
            "must not be empty or whitespace-only)"
        ),
    )
    parser.add_argument(
        "--generated-at", default=None,
        help="Optional ISO-8601 UTC timestamp (defaults to now)",
    )
    parser.add_argument(
        "--format", choices=("json", "markdown"), default="json",
        help="Output document format (default: json)",
    )
    parser.add_argument(
        "--output", default=None,
        help=(
            "Optional path to write the normalized document (defaults to "
            "stdout). This is the only file the flow ever writes; the write "
            "is atomic (sibling temp file plus rename). Refused when it "
            "collides with an input path, or when it would silently "
            "overwrite an existing file (use --force to overwrite)."
        ),
    )
    parser.add_argument(
        "--force", action="store_true",
        help=(
            "Allow overwriting an existing --output file (by default an "
            "existing output file is never overwritten silently)"
        ),
    )
    return parser


def _write_atomic(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` atomically: sibling temp file plus rename.

    The temp file lives inside the output directory (a sibling of the
    target), is flushed and fsynced, then renamed over the target. An
    interrupted write therefore can never leave a truncated evidence
    artifact: either the old content or the complete new content is on disk,
    and the temp file is removed on any failure.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _resolve_path(path: str) -> str:
    return os.path.realpath(os.path.abspath(path))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.title is not None and not args.title.strip():
        parser.error(
            "--title must not be empty or whitespace-only; omit it to use the "
            "derived default title"
        )
    sources = {"semgrep": args.semgrep, "gitleaks": args.gitleaks, "trivy": args.trivy}
    if args.output:
        output_resolved = _resolve_path(args.output)
        for name in SCANNER_NAMES:
            input_path = sources.get(name)
            if input_path and _resolve_path(input_path) == output_resolved:
                parser.error(
                    f"--output must not collide with the {name} input path: "
                    f"{args.output}"
                )
        if os.path.exists(output_resolved) and not args.force:
            parser.error(
                f"--output already exists: {args.output}; refusing to "
                "overwrite silently (pass --force to overwrite)"
            )
    document = normalize_report(
        sources, generated_at=args.generated_at, title=args.title
    )
    if args.format == "markdown":
        text = render_markdown(document)
    else:
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if args.output:
        _write_atomic(Path(args.output), text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())