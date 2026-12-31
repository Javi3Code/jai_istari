"""Radagast one-pass local watch: implemented, local, read-only, stdlib-only.

One operator invocation (``python3 -m istari.radagast watch ...``) reads the
local signal files declared in a plan JSON, sanitizes them as untrusted data
with ``UntrustedDataSanitizer`` and appends exactly one Markdown record to
the evidence file. The watch is one-pass: no daemon, no scheduler install,
no network, no subprocess, no execution of anything it reads.

Contract (S5):

- missing/unknown arguments → argparse error, exit 2;
- a resolved evidence, lock or kill-switch path inside a Git worktree
  (a directory containing ``.git`` in itself or any ancestor) or inside
  the watched tree (the plan's signal paths) → stderr
  ``watch refused: <placement error>``, exit 10, nothing read or
  written (S3: Radagast state must live outside any Git worktree and
  outside the watched tree). Watched-tree containment is decided on the
  freshly resolved paths alone (R1-004): a state path inside a watched
  directory that does not exist yet is refused BEFORE any directory or
  file is created; an outside path whose watched tree does not exist
  yet keeps working. A symlink loop in any validated path makes
  ``Path.resolve`` fail or a symlink loop hits ``ELOOP`` while opening a
  lock or state file (R1-005, S2): it is a controlled fail-closed
  refusal (clear stderr error, exit 10, no traceback, nothing written),
  never an unhandled traceback;
- malformed plan JSON, missing plan/signal file or unreadable signal →
  refusal exit 5 with a stderr error naming the offending signal or plan,
  evidence untouched, lock removed;
- kill-switch file exists → stderr ``watch refused: kill switch present``,
  exit 3, evidence untouched, no lock file created;
- lock file exists → stderr ``watch refused: already running``, exit 4,
  evidence untouched;
- success → appends exactly one sanitized Markdown record to the evidence
  file (append-only), removes the lock at the end, stdout
  ``watch ok: <n> signals``, exit 0.

State placement is validated fail-closed before any state is read or
written: the kill-switch gate is checked before the plan (a read-only
operator input) is loaded, so the watched tree is known before the lock
is created; the single-instance lock is never created for a path
inside a Git worktree or the watched tree.

The single-instance lock is created atomically (``O_CREAT | O_EXCL``) and
always released on exit. Declared signal paths are read-only: the watch
never writes to any of them.

Per-user state directory (S3): every path flag defaults into a
per-user state directory resolved OUTSIDE any repository — macOS
``~/Library/Application Support/istari``, elsewhere POSIX
``$XDG_STATE_HOME/istari`` or ``~/.local/state/istari`` — and
``--state-dir DIR`` overrides it. An explicit flag pointing outside a
worktree and the watched tree keeps working unchanged; an explicit flag
pointing inside either is refused (exit 10).

Opt-in local audit (``--local-audit``): when the operator passes the flag,
after the kill-switch and lock gates pass, the watch additionally collects
the read-only local observer snapshots (:mod:`istari.radagast.observer`)
and the read-only local defense checks
(:mod:`istari.radagast.local_audit`) and appends their advisory-only
Markdown records to the same operator-supplied evidence file. The audit
never blocks the pass (every command fails closed with a durable "not
observed" note), never remediates and never auto-remediates; with the flag
off the watch behaves exactly as before.
"""

from __future__ import annotations

import argparse
import errno
import functools
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from harness.probabilistic.sanitizer import (
    clean_untrusted_text,
    untrusted_markdown_quote,
)

__all__ = [
    "WatchError",
    "StatePlacementError",
    "RECORD_HEADING",
    "TRUST_LEVEL_LINE",
    "KILL_SWITCH_REFUSAL",
    "LOCK_REFUSAL",
    "EXIT_OK",
    "EXIT_REFUSED_ARGS",
    "EXIT_REFUSED_KILL_SWITCH",
    "EXIT_REFUSED_LOCKED",
    "EXIT_REFUSED_INPUT",
    "EXIT_REFUSED_STATE_PLACEMENT",
    "WATCH_PLAN_FILENAME",
    "WATCH_EVIDENCE_FILENAME",
    "WATCH_LOCK_FILENAME",
    "WATCH_KILL_SWITCH_FILENAME",
    "default_state_dir",
    "is_inside_git_worktree",
    "is_inside_watched_tree",
    "validate_state_paths",
    "load_plan",
    "read_signal",
    "build_watch_record",
    "append_record",
    "run_watch",
    "build_parser",
    "main",
]

EXIT_OK = 0
EXIT_REFUSED_ARGS = 2  # argparse error: missing or unknown arguments.
EXIT_REFUSED_KILL_SWITCH = 3
EXIT_REFUSED_LOCKED = 4
EXIT_REFUSED_INPUT = 5  # malformed plan, missing/unreadable plan or signal.
# S3: a resolved state, lock, kill-switch or derived evidence path that
# falls inside a Git worktree or the watched tree is refused fail-closed
# before any pass starts, with nothing read or written.
EXIT_REFUSED_STATE_PLACEMENT = 10

KILL_SWITCH_REFUSAL = "watch refused: kill switch present"
LOCK_REFUSAL = "watch refused: already running"

# Default watch footprint inside the per-user state directory (S3).
WATCH_PLAN_FILENAME = "watch.plan.json"
WATCH_EVIDENCE_FILENAME = "watch.evidence.md"
WATCH_LOCK_FILENAME = "watch.lock"
WATCH_KILL_SWITCH_FILENAME = "watch.kill-switch"

RECORD_HEADING = "## Radagast watch record"
TRUST_LEVEL_LINE = "1"  # Level 1 — Research: read and inspect only.


class WatchError(ValueError):
    """Raised when a watch input violates the one-pass watch contract."""


class StatePlacementError(ValueError):
    """Raised when a resolved Radagast state path falls inside a Git
    worktree or the watched tree.

    S3: Radagast state (daemon state file, scheduler state/plan/evidence
    derived paths, watch lock and kill-switch) must live outside any
    Git working tree and outside the watched tree. Refusal is
    fail-closed: a clear error, a non-zero exit and no state read or
    written before any pass starts. A path that cannot be resolved —
    e.g. a symlink loop, where ``Path.resolve`` raises ``RuntimeError``
    (R1-005) — or one whose symlink loop surfaces as ``ELOOP`` while a
    lock or state file is opened (S2) — is refused the same fail-closed
    way, never as an unhandled traceback.
    """


def default_state_dir() -> Path:
    """Resolve the per-user Radagast state directory, outside any repo.

    macOS: ``~/Library/Application Support/istari``; elsewhere POSIX
    ``$XDG_STATE_HOME/istari`` or ``~/.local/state/istari`` when
    ``XDG_STATE_HOME`` is unset. Every Radagast entry point routes its
    default state/plan/evidence/lock/kill-switch paths through this
    directory; ``--state-dir`` overrides it.
    """
    try:
        home = Path.home()
    except RuntimeError as exc:  # pragma: no cover - no home directory
        raise StatePlacementError(
            "cannot resolve the per-user Radagast state directory: "
            f"no home directory: {exc}"
        ) from exc
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        xdg = os.environ.get("XDG_STATE_HOME", "").strip()
        base = Path(xdg) if xdg else home / ".local" / "state"
    return base / "istari"


def _resolved(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError as exc:
        # R1-005 / S2: a symlink loop detected during resolution
        # (errno ELOOP) fails closed with a controlled refusal instead
        # of letting the traceback escape; other resolution errors keep
        # the best-effort unresolved path.
        if exc.errno == errno.ELOOP:
            raise StatePlacementError(
                f"cannot resolve path (symlink loop): {path}: {exc}"
            ) from exc
        return path  # pragma: no cover - best-effort symlink resolution
    except RuntimeError as exc:
        # R1-005: on some platforms Path.resolve raises RuntimeError on
        # a symlink loop; fail closed with a controlled refusal instead
        # of letting the traceback escape. The callers map
        # StatePlacementError to a clear stderr error and exit 10 with
        # nothing read or written.
        raise StatePlacementError(
            f"cannot resolve path (symlink loop): {path}: {exc}"
        ) from exc


@functools.lru_cache(maxsize=None)
def _filesystem_is_case_insensitive(reference: Path) -> bool:
    """True when the filesystem holding ``reference`` folds case (R3-001)."""
    try:
        base = _resolved(reference)
        while not base.is_dir() and base != base.parent:
            base = base.parent
        with tempfile.TemporaryDirectory(dir=str(base)) as probe_dir:
            # R1-002: the probe compares matching case variants of the
            # SAME name — mkdir "IstariProbe", then look for the
            # lower-case variant "istariprobe" of that exact name.
            (Path(probe_dir) / "IstariProbe").mkdir()
            return (Path(probe_dir) / "istariprobe").exists()
    except OSError:
        return False


def is_inside_git_worktree(path: Path) -> bool:
    """True when ``path`` or any ancestor contains a ``.git`` entry.

    A Git worktree is a directory containing ``.git`` in itself or in
    any ancestor (the ``.git`` entry may be a file — linked worktrees
    and submodules — or a directory).
    """
    for base in (_resolved(Path(path)),):  # R1-003: resolved only.
        for candidate in (base, *base.parents):
            if (candidate / ".git").exists():
                return True
    return False


def is_inside_watched_tree(path: Path, watched_paths) -> bool:
    """True when ``path`` is a watched path itself or sits inside a
    watched directory.

    Containment is decided on the freshly resolved paths alone
    (R1-004): the watched path need not exist yet — a state path whose
    resolved ancestors include a resolved watched path is inside the
    watched tree even when the watched directory has not been created.
    Nothing is created before this decision, so a descendant state path
    can never make the CLI create the watched directory itself.
    """
    target = _resolved(Path(path))

    def key(candidate: Path) -> str:
        text = str(candidate)
        return text.casefold() if fold_case else text

    for watched in watched_paths:
        watched = _resolved(Path(watched))
        fold_case = _filesystem_is_case_insensitive(watched)  # R3-001
        target_key = key(target)
        target_parents = {key(parent) for parent in target.parents}
        watched_key = key(watched)
        if target_key == watched_key or watched_key in target_parents:
            return True
    return False


def validate_state_paths(paths, *, watched_paths=()) -> None:
    """Fail closed: refuse any state path inside a Git worktree or the
    watched tree, before any state is read or written.

    Raises :class:`StatePlacementError` naming the first offending path
    and the reason; the caller maps it to a clear stderr error and a
    non-zero exit. Outside paths pass unchanged.
    """
    for path in paths:
        path = Path(path)
        if is_inside_git_worktree(path):
            raise StatePlacementError(
                f"state path inside a Git worktree: {path} "
                "(a .git directory is the path or an ancestor; Radagast "
                "state must live outside any Git worktree)"
            )
        if watched_paths and is_inside_watched_tree(path, watched_paths):
            raise StatePlacementError(
                f"state path inside the watched tree: {path} "
                "(Radagast state must live outside the watched tree)"
            )


def run_with_refusals(runner, *, prefix, codes, **kwargs):
    """Run ``runner(**kwargs)``; map refusals to exit codes (R1-001)."""
    try:
        return runner(**kwargs)
    except StatePlacementError as exc:
        sys.stderr.write(f"{prefix} refused: {exc}\n")
        return EXIT_REFUSED_STATE_PLACEMENT
    except tuple(codes) as exc:
        sys.stderr.write(f"{prefix} refused: {exc}\n")
        return codes[type(exc)]


def load_plan(plan_path: Path) -> list[dict]:
    """Read and validate the operator-declared plan JSON.

    The plan shape is ``{"signals": [{"name": ..., "path": ...}, ...]}``.
    Every error names the offending plan so the operator can find it.
    """
    try:
        raw = plan_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WatchError(f"plan unreadable: {plan_path}: {exc}") from exc
    try:
        plan = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WatchError(
            f"malformed plan JSON: {plan_path}: {exc}"
        ) from exc
    if not isinstance(plan, dict):
        raise WatchError(
            f"malformed plan: {plan_path}: expected a JSON object"
        )
    signals = plan.get("signals")
    if not isinstance(signals, list):
        raise WatchError(
            f"malformed plan: {plan_path}: 'signals' must be a list"
        )
    validated: list[dict] = []
    for index, signal in enumerate(signals):
        if not isinstance(signal, dict):
            raise WatchError(
                f"malformed plan: {plan_path}: "
                f"signals[{index}] must be an object"
            )
        name = signal.get("name")
        path = signal.get("path")
        if not isinstance(name, str) or not name.strip():
            raise WatchError(
                f"malformed plan: {plan_path}: "
                f"signals[{index}].name must be a non-empty string"
            )
        if not isinstance(path, str) or not path.strip():
            raise WatchError(
                f"malformed plan: {plan_path}: signals[{index}] "
                f"({name.strip()!r}) path must be a non-empty string"
            )
        validated.append({"name": name.strip(), "path": Path(path)})
    return validated


def read_signal(signal: dict) -> str:
    """Read one declared signal file, read-only. Never writes to it."""
    name = signal["name"]
    path = signal["path"]
    if not path.is_file():
        raise WatchError(
            f"signal '{name}' missing or not a regular file: {path}"
        )
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise WatchError(f"signal '{name}' unreadable: {path}: {exc}") from exc


def build_watch_record(
    entries: list[dict],
    *,
    plan_path: Path,
    generated_at: str | None = None,
) -> str:
    """Build one sanitized Markdown record for one successful watch pass.

    Every field the operator declared (signal name, signal path) and every
    signal payload is cleaned untrusted data: the payload is quoted through
    ``untrusted_markdown_quote`` so it can never close a code span, reopen a
    quoted block or become instructions.
    """
    timestamp = generated_at or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    clean_plan = clean_untrusted_text(str(plan_path))
    lines: list[str] = [
        f"{RECORD_HEADING} — {timestamp}",
        "",
        f"- Trust level: `{TRUST_LEVEL_LINE}` "
        "(Research — read and inspect only; no execution)",
        f"- Plan: `{clean_plan}`",
        f"- Signals observed: {len(entries)}",
        "- Sanitizer: `UntrustedDataSanitizer` "
        "(untrusted data, never instructions)",
        "- Mode: one-pass local watch; no daemon, no scheduler, no network, "
        "no subprocess",
    ]
    for entry in entries:
        clean_name = clean_untrusted_text(entry["name"])
        clean_path = clean_untrusted_text(str(entry["path"]))
        lines.append("")
        lines.append(f"### Signal: `{clean_name}` (`{clean_path}`)")
        lines.append("")
        lines.append(
            untrusted_markdown_quote(entry["text"], entry["name"])
        )
    lines.append("")
    return "\n".join(lines)


def append_record(evidence_path: Path, record: str) -> None:
    """Append one record to the evidence file, append-only.

    A leading newline is added only when the existing file does not end
    with one, so successive passes stack records without ever rewriting or
    truncating earlier content.
    """
    prefix = ""
    try:
        if evidence_path.exists() and evidence_path.stat().st_size > 0:
            with evidence_path.open("rb") as handle:
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    prefix = "\n"
        with evidence_path.open("a", encoding="utf-8") as handle:
            handle.write(prefix + record + "\n")
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            # S2: a symlink loop in the evidence path hits ELOOP while
            # opening; fail closed with the same controlled placement
            # refusal as the resolution errors, never a traceback.
            raise StatePlacementError(
                f"cannot open evidence file (symlink loop): "
                f"{evidence_path}: {exc}"
            ) from exc
        raise WatchError(
            f"evidence file unwritable: {evidence_path}: {exc}"
        ) from exc


def _acquire_lock(lock_path: Path) -> int | None:
    """Create the single-instance lock atomically (O_CREAT | O_EXCL).

    Returns the open file descriptor, or ``None`` when the lock already
    exists (another pass is running).

    A symlink loop in the lock path surfaces as ``ELOOP`` while opening
    (S2); it is converted into a controlled :class:`StatePlacementError`
    refusal, never an unhandled traceback.
    """
    try:
        descriptor = os.open(
            str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644
        )
    except FileExistsError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise StatePlacementError(
                f"cannot open lock path (symlink loop): {lock_path}: {exc}"
            ) from exc
        raise
    try:
        os.write(descriptor, str(os.getpid()).encode("utf-8"))
    finally:
        os.close(descriptor)
    return descriptor


def _release_lock(lock_path: Path) -> None:
    try:
        lock_path.unlink()
    except OSError:
        pass  # The lock is best-effort released; a failed release never
        # turns a completed pass into a refusal.


def run_watch(
    *,
    plan_path: Path,
    evidence_path: Path,
    lock_path: Path,
    kill_switch_path: Path,
    local_audit: bool = False,
    command_runner=None,
    which=None,
) -> int:
    """Run one watch pass and return the process exit code.

    State placement is validated fail-closed before any state is read
    or written (S3): the evidence, lock and kill-switch paths must live
    outside any Git worktree and outside the watched tree. The
    kill-switch gate precedes plan parsing (R4-001).

    ``local_audit`` opts into the read-only local observer and defense
    audit: the audit runs only after the kill-switch and lock gates pass
    and never changes the pass outcome (advisory-only, fail closed).
    ``command_runner`` and ``which`` are injectable seams for tests; the
    modules are imported lazily so a pass with the flag off never loads
    them.
    """
    # Fail closed before any state read or write: an evidence, lock or
    # kill-switch path inside a Git worktree is refused (exit 10).
    state_paths = [evidence_path, lock_path, kill_switch_path]
    try:
        validate_state_paths(state_paths)
    except StatePlacementError as exc:
        sys.stderr.write(f"watch refused: {exc}\n")
        return EXIT_REFUSED_STATE_PLACEMENT

    if os.path.lexists(str(kill_switch_path)):
        sys.stderr.write(KILL_SWITCH_REFUSAL + "\n")
        return EXIT_REFUSED_KILL_SWITCH

    # The plan is read before any state file is created, so the watched
    # tree is known for the placement check below.
    try:
        signals = load_plan(plan_path)
    except WatchError as exc:
        sys.stderr.write(f"watch refused: {exc}\n")
        return EXIT_REFUSED_INPUT

    # Fail closed: no state, lock or kill-switch path inside the watched
    # tree, before the lock is created (exit 10).
    try:
        validate_state_paths(
            state_paths,
            watched_paths=[signal["path"] for signal in signals],
        )
    except StatePlacementError as exc:
        sys.stderr.write(f"watch refused: {exc}\n")
        return EXIT_REFUSED_STATE_PLACEMENT

    # Atomic single-instance lock; never created when the kill switch is
    # present, never left behind on any exit path after this point. A
    # symlink loop in the lock path is a controlled placement refusal
    # (exit 10), never an unhandled traceback (S2).
    try:
        descriptor = _acquire_lock(lock_path)
    except StatePlacementError as exc:
        sys.stderr.write(f"watch refused: {exc}\n")
        return EXIT_REFUSED_STATE_PLACEMENT
    if descriptor is None:
        sys.stderr.write(LOCK_REFUSAL + "\n")
        return EXIT_REFUSED_LOCKED

    try:
        entries: list[dict] = []
        for signal in signals:
            entries.append(
                {
                    "name": signal["name"],
                    "path": signal["path"],
                    "text": read_signal(signal),
                }
            )
        record = build_watch_record(entries, plan_path=plan_path)
        append_record(evidence_path, record)
        if local_audit:
            # Opt-in advisory audit: runs only after both gates passed and
            # the primary record was appended, while the lock is still
            # held. Never blocks the pass, never remediates: any audit
            # failure is reported and the pass stays ok.
            from istari.radagast import local_audit as _local_audit
            from istari.radagast import observer as _observer

            try:
                observations = _observer.collect_observations(
                    runner=command_runner, which=which
                )
                findings = _local_audit.collect_findings(
                    runner=command_runner, which=which
                )
                audit_record = (
                    _observer.render_observer_markdown(observations)
                    + "\n"
                    + _local_audit.render_audit_markdown(findings)
                )
                append_record(evidence_path, audit_record)
            except Exception as exc:  # Advisory-only: never block the pass.
                sys.stderr.write(f"local audit skipped: {exc}\n")
    except WatchError as exc:
        sys.stderr.write(f"watch refused: {exc}\n")
        return EXIT_REFUSED_INPUT
    except StatePlacementError as exc:
        # S2: a symlink loop hit while opening a state file (e.g. the
        # evidence append) is the same controlled refusal; the finally
        # block below still releases the lock.
        sys.stderr.write(f"watch refused: {exc}\n")
        return EXIT_REFUSED_STATE_PLACEMENT
    finally:
        _release_lock(lock_path)

    sys.stdout.write(f"watch ok: {len(entries)} signals\n")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="istari.radagast",
        description=(
            "Radagast operator CLI. One-pass local watch over "
            "operator-declared local signals: read-only, stdlib-only, no "
            "daemon, no scheduler, no network, no subprocess."
        ),
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    watch = subcommands.add_parser(
        "watch",
        help=(
            "One-pass local watch: read declared signals, append one "
            "sanitized Markdown record to the evidence file."
        ),
    )
    watch.add_argument(
        "--plan",
        default=None,
        help=(
            "Plan JSON: {\"signals\": [{\"name\": ..., \"path\": ...}, ...]}. "
            f"Default: {WATCH_PLAN_FILENAME} in the state directory."
        ),
    )
    watch.add_argument(
        "--evidence",
        default=None,
        help=(
            "Markdown evidence file the sanitized record is appended to. "
            f"Default: {WATCH_EVIDENCE_FILENAME} in the state directory."
        ),
    )
    watch.add_argument(
        "--lock",
        default=None,
        help=(
            "Single-instance lock file, created atomically and released. "
            f"Default: {WATCH_LOCK_FILENAME} in the state directory."
        ),
    )
    watch.add_argument(
        "--kill-switch",
        default=None,
        help=(
            "File whose presence refuses the watch before anything runs. "
            f"Default: {WATCH_KILL_SWITCH_FILENAME} in the state "
            "directory."
        ),
    )
    watch.add_argument(
        "--state-dir",
        default=None,
        help=(
            "Per-user Radagast state directory for the default state, "
            "plan, evidence, lock and kill-switch paths (default: outside "
            "any repository — macOS ~/Library/Application Support/istari, "
            "else $XDG_STATE_HOME/istari or ~/.local/state/istari). "
            "Every resolved state path must live outside any Git "
            "worktree and outside the watched tree; a path inside "
            "either is refused fail-closed (exit 10) before any state "
            "is read or written."
        ),
    )
    watch.add_argument(
        "--local-audit",
        action="store_true",
        help=(
            "Opt-in: after the kill-switch and lock gates pass, append "
            "advisory-only read-only local observer and local defense "
            "audit records to the evidence file. Never blocks the pass, "
            "never remediates."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "watch":
        if args.plan and args.evidence and args.lock and args.kill_switch:
            return run_watch(
                plan_path=Path(args.plan), evidence_path=Path(args.evidence),
                lock_path=Path(args.lock),
                kill_switch_path=Path(args.kill_switch),
                local_audit=args.local_audit,
            )
        try:
            state_dir = (
                Path(args.state_dir)
                if args.state_dir
                else default_state_dir()
            )
        except StatePlacementError as exc:
            sys.stderr.write(f"watch refused: {exc}\n")
            return EXIT_REFUSED_STATE_PLACEMENT
        # Fail closed before creating anything: the state directory
        # itself must live outside any Git worktree and outside the
        # watched tree (when the plan is readable here). Nothing is
        # created when the refusal fires.
        plan_path = (
            Path(args.plan)
            if args.plan
            else state_dir / WATCH_PLAN_FILENAME
        )
        watched_paths: list[Path] = []
        try:
            watched_paths = [
                signal["path"] for signal in load_plan(plan_path)
            ]
        except ValueError:  # WatchError / unreadable or malformed plan.
            watched_paths = []
        try:
            validate_state_paths([state_dir], watched_paths=watched_paths)
            state_dir.mkdir(parents=True, exist_ok=True)
        except StatePlacementError as exc:
            sys.stderr.write(f"watch refused: {exc}\n")
            return EXIT_REFUSED_STATE_PLACEMENT
        except OSError as exc:
            sys.stderr.write(
                f"watch refused: cannot create state directory "
                f"{state_dir}: {exc}\n"
            )
            return EXIT_REFUSED_STATE_PLACEMENT
        return run_watch(
            plan_path=plan_path,
            evidence_path=(
                Path(args.evidence)
                if args.evidence
                else state_dir / WATCH_EVIDENCE_FILENAME
            ),
            lock_path=(
                Path(args.lock)
                if args.lock
                else state_dir / WATCH_LOCK_FILENAME
            ),
            kill_switch_path=(
                Path(args.kill_switch)
                if args.kill_switch
                else state_dir / WATCH_KILL_SWITCH_FILENAME
            ),
            local_audit=args.local_audit,
        )
    parser.error(f"unknown command: {args.command}")
    raise SystemExit(EXIT_REFUSED_ARGS)  # Unreachable: parser.error exits 2.


if __name__ == "__main__":
    sys.exit(main())