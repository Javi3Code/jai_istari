"""Spawn-safe resource-limit launcher for analyzer and sandbox children.

Audit A3 / S5: the scanner bridges (``harness/gate/scanners.py``) and the
sandbox child launch (``harness/deterministic/sandbox.py``) used to apply
resource limits through a ``preexec_fn`` hook. Per the Python subprocess
documentation that hook is not safe in multithreaded contexts — the fork can
deadlock in the child between fork and exec — so it forced a single-threaded
pipeline. This module replaces it with a spawn-safe mechanism: the parent
launches THIS module with a plain ``subprocess.Popen``/``subprocess.run``
(no ``preexec_fn`` anywhere), and the launcher applies the resource limits in
its OWN process — single-threaded, before any exec — and then ``os.execv``s
the target argv. The launch is therefore safe from threads today; the
single-thread restriction may be lifted only on this guarantee.

Entry point::

    python3 -m harness.deterministic.rlaunch <limits-json> -- <argv...>

The limits spec is a compact JSON object::

    {
      "limits": {
        "<rlimit name>": {"soft": <int>, "hard": <int>} | null,
        ...
      },
      "mandatory": ["<rlimit name>", ...],
      "outcomes_path": "<parent-owned file>",
      "status_path": "<parent-owned file>",
      "pop_env": ["<env var>", ...]
    }

- ``limits`` maps each rlimit name to its desired ``{"soft", "hard"}`` pair,
  or ``null`` to skip it (recorded as NOT applied, never silently). The
  parent computes the capped pair (``value`` capped at the kernel hard limit)
  exactly as the preexec hook used to.
- ``mandatory`` names the limits that must apply: a mandatory refusal fails
  closed — the launcher records the refusal and exits WITHOUT exec'ing the
  target (the parent recognises the refusal through the outcomes file, the
  same contract the preexec hook had). An optional refusal (macOS rejects a
  finite ``RLIMIT_AS``) is recorded as NOT applied and never blocks.
- ``outcomes_path`` receives the per-limit outcome map (the same evidence
  shape the preexec hook wrote): ``{"applied", "status", "value"|"error",
  "mandatory"}`` per limit.
- ``status_path`` receives the launcher protocol status
  (``launched`` / ``refused`` / ``exec_failed`` / ``usage_error``) so the
  parent can tell "the target ran and exited with code N" from "the launcher
  itself failed before the target started" — a target's own exit code is
  never swallowed or confused with a launcher failure. The final ``launched``
  write is MANDATORY (R4-outcomes-is-not-post-exec-proof): the outcomes file
  is written BEFORE exec and proves nothing about exec, so a launcher that
  cannot land the ``launched`` status (after one retry) does not exec —
  the parents fail closed on any non-final state with a non-zero exit.
- ``pop_env`` lists environment variables the parent added only so this
  module could import (e.g. ``PYTHONPATH`` pointing at the repository root);
  the launcher removes them before ``execv`` so the target sees exactly the
  environment the parent computed. The launcher also removes the variables
  its own runtime injects at interpreter startup (macOS CoreFoundation's
  ``__CF_USER_TEXT_ENCODING``), for the same contract.

Empty argv elements are baseline-legal: ``execv`` passes them through
unchanged, so the launcher never rejects them (R4-EMPTY-ARG-REFUSAL). The
rest of the argv validation (the ``--`` separator, a non-empty target argv)
is kept.

Protocol marker (R3-launcher-death-surfaced-as-child-exit): the launcher
writes a startup marker (``{"state": "startup"}``) to the status path FIRST,
before parsing the spec, so a launcher that dies mid-protocol leaves a
non-final protocol state the parents fail closed on. The final state
(``launched`` / ``refused`` / ``exec_failed`` / ``usage_error``) overwrites
the marker.

Exit codes (reserved so they cannot be confused with a target's own exit
code unless the outcomes/status evidence says otherwise):

- ``64``  usage error or a malformed limits spec (the target never started).
- ``97``  a mandatory limit was refused: the target never exec'd (fail closed).
- ``78``  a mandatory limit was refused AND the refusal status could not be
  written after one retry (R4-STATUS-WRITE-BEST-EFFORT): the parents
  classify this as launch-refusal-unverifiable and fail closed — the
  refusal is never a bare non-zero exit.
- ``79``  the mandatory ``launched`` status write could not land (after one
  retry): the target never exec'd — the parents fail closed.
- ``73``  ``os.execv`` failed: the target never started.

Any other exit code is the target's own: ``execv`` replaces this process, so
the target's exit code, stdout and stderr flow through unchanged.
"""

from __future__ import annotations

import json
import os
import sys

try:  # The Unix-only resource module is optional; without it every limit is
    # recorded as NOT applied and the launch degrades gracefully (no refusal:
    # the platform has no limit mechanism at all), exactly as the preexec
    # hook degraded.
    import resource
except ImportError:  # pragma: no cover - platform-dependent
    resource = None  # type: ignore[assignment]

# Reserved launcher exit codes (see the module docstring).
USAGE_EXIT_CODE = 64
REFUSAL_EXIT_CODE = 97
# R4-STATUS-WRITE-BEST-EFFORT: a mandatory-limit refusal whose status write
# could not land (after one retry). The parents classify this distinct
# reserved code as launch-refusal-unverifiable and fail closed.
REFUSAL_UNVERIFIABLE_EXIT_CODE = 78
# R4-outcomes-is-not-post-exec-proof: the mandatory "launched" write could
# not land; the launcher does NOT exec (fail closed).
LAUNCH_STATUS_UNVERIFIABLE_EXIT_CODE = 79
EXEC_FAILURE_EXIT_CODE = 73

# Launcher protocol states written to the status file.
STATE_STARTUP = "startup"
STATE_LAUNCHED = "launched"
STATE_REFUSED = "refused"
STATE_EXEC_FAILED = "exec_failed"
STATE_USAGE_ERROR = "usage_error"

# Environment variables the macOS Python runtime injects at interpreter
# startup (CoreFoundation). The launcher's contract is that the target sees
# exactly the environment the parent computed, so these runtime-injected
# variables are removed before exec alongside the parent's ``pop_env`` list.
_RUNTIME_INJECTED_ENV = ("__CF_USER_TEXT_ENCODING",)

# The rlimit names the parents may request, mapped to their resource constants.
LIMIT_CONSTANTS = {
    "cpu": "RLIMIT_CPU",
    "address_space": "RLIMIT_AS",
    "file_size": "RLIMIT_FSIZE",
    "nproc": "RLIMIT_NPROC",
}


class SpecError(ValueError):
    """The limits spec is malformed; the launcher refuses to start the target."""


def _limit_constant(name: str):
    """The ``resource`` constant for a limit name; ``None`` when unknown."""
    if resource is None:
        return None
    attr = LIMIT_CONSTANTS.get(name)
    if attr is None:
        return None
    return getattr(resource, attr, None)


def parse_spec(raw: str) -> dict:
    """Parse and validate the compact limits spec; raises ``SpecError``.

    Validation is fail-closed: a spec the launcher cannot apply exactly as
    written is a usage error, never a silent degradation.
    """
    try:
        spec = json.loads(raw)
    except ValueError as exc:
        raise SpecError(f"limits spec is not valid JSON: {exc}") from exc
    if not isinstance(spec, dict):
        raise SpecError("limits spec must be a JSON object")
    limits = spec.get("limits")
    if not isinstance(limits, dict):
        raise SpecError("'limits' must be an object")
    for name, value in limits.items():
        if not isinstance(name, str) or not name:
            raise SpecError(f"invalid rlimit name: {name!r}")
        if value is None:
            continue
        if not isinstance(value, dict):
            raise SpecError(f"limit {name!r} must be an object or null")
        for key in ("soft", "hard"):
            item = value.get(key)
            if isinstance(item, bool) or not isinstance(item, int):
                raise SpecError(
                    f"limit {name!r} '{key}' must be an integer, got {item!r}"
                )
            # Negative values are NOT rejected here as a spec error: they
            # reach apply_limits, which refuses them deterministically
            # BEFORE setrlimit (a mandatory negative value fails the launch
            # closed with the refusal recorded in the evidence). The refusal
            # must not depend on the interpreter: CPython only rejects
            # negative rlimit values at the API level from 3.13 on, and
            # earlier versions pass them to the kernel, which on macOS
            # accepts them (effectively no limit) — CI run 50930525829.
    mandatory = spec.get("mandatory")
    if not isinstance(mandatory, list) or any(
        not isinstance(item, str) for item in mandatory
    ):
        raise SpecError("'mandatory' must be a list of strings")
    for key in ("outcomes_path", "status_path"):
        value = spec.get(key)
        if not isinstance(value, str) or not value:
            raise SpecError(f"'{key}' must be a non-empty string")
    pop_env = spec.get("pop_env", [])
    if not isinstance(pop_env, list) or any(
        not isinstance(item, str) for item in pop_env
    ):
        raise SpecError("'pop_env' must be a list of strings")
    return spec


def apply_limits(spec: dict) -> tuple[dict, list[str]]:
    """Apply the spec's limits in THIS process; return ``(outcomes, refused)``.

    Mirrors the mandatory/optional policy the preexec hooks enforced: a
    mandatory refusal is collected in ``refused`` (the caller must NOT exec
    the target — fail closed); an optional refusal is recorded as NOT applied
    and never blocks. A ``null`` limit spec is recorded as NOT applied
    (never silently skipped). When the platform has no ``resource`` module,
    every limit is recorded as NOT applied with the platform reason and
    nothing is refused (the platform has no limit mechanism at all).
    """
    limits: dict = spec["limits"]
    mandatory = set(spec["mandatory"])
    outcomes: dict = {}
    refused: list[str] = []
    if resource is None:
        for name in limits:
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "error": "resource module unavailable on this platform",
                "mandatory": name in mandatory,
            }
        return outcomes, refused
    for name, value in limits.items():
        is_mandatory = name in mandatory
        if value is None:
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "error": "null limit spec (limit not requested)",
                "mandatory": is_mandatory,
            }
            continue
        constant = _limit_constant(name)
        if constant is None:
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "value": value["soft"],
                "error": f"unknown rlimit name: {name}",
                "mandatory": is_mandatory,
            }
            if is_mandatory:
                refused.append(name)
            continue
        soft, hard = value["soft"], value["hard"]
        try:
            if soft < 0 or hard < 0:
                # A negative rlimit value is not a valid limit. Refuse it
                # HERE, deterministically, before setrlimit: CPython only
                # rejects negative values at the API level from 3.13 on
                # (ValueError "Cannot convert negative int"); earlier
                # versions pass them to the kernel, which on macOS accepts
                # them (effectively no limit) — a fail-open gap for a
                # mandatory limit (CI run 50930525829). The refusal keeps
                # the same evidence shape as a kernel refusal, so the
                # parents classify it identically on every Python version.
                raise ValueError(
                    f"negative limit value ({soft}, {hard}): rlimit values "
                    "must be non-negative"
                )
            resource.setrlimit(constant, (soft, hard))
        except (OSError, ValueError) as exc:
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "value": soft,
                "error": f"{type(exc).__name__}: {exc}",
                "mandatory": is_mandatory,
            }
            if is_mandatory:
                refused.append(name)
            continue
        outcomes[name] = {
            "applied": True,
            "status": "applied",
            "value": soft,
            "mandatory": is_mandatory,
        }
    return outcomes, refused


def _write_json(path: str, payload: dict) -> bool:
    """Best-effort write of a protocol file; True when it landed.

    The parent reads the file afterwards. A refusal whose status write fails
    is NOT silent: the caller retries and then falls back to the distinct
    reserved exit code (R4-STATUS-WRITE-BEST-EFFORT).
    """
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        return True
    except OSError:
        return False


def _status_path_of(raw: str) -> str | None:
    """Best-effort extraction of the status path from a (possibly invalid) spec."""
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    if isinstance(parsed, dict):
        value = parsed.get("status_path")
        if isinstance(value, str) and value:
            return value
    return None


def main(argv: list[str] | None = None) -> int:
    """Launcher entry point; returns the process exit code."""
    argv = list(sys.argv[1:] if argv is None else argv)
    # R4-EMPTY-ARG-REFUSAL: empty argv elements are baseline-legal — execv
    # passes them through unchanged — so they are NOT rejected here; the
    # rest of the argv validation (the separator, a non-empty target argv)
    # is kept.
    if len(argv) < 3 or argv[1] != "--":
        print(
            "rlaunch: usage: python3 -m harness.deterministic.rlaunch "
            "<limits-json> -- <argv...>",
            file=sys.stderr,
        )
        return USAGE_EXIT_CODE
    # R3-launcher-death-surfaced-as-child-exit: write the startup marker
    # FIRST (best effort), before parsing the spec, so a launcher that dies
    # mid-protocol leaves a non-final protocol state the parents fail closed
    # on. The final state overwrites the marker below.
    marker_path = _status_path_of(argv[0])
    if marker_path is not None:
        _write_json(marker_path, {"state": STATE_STARTUP})
    try:
        spec = parse_spec(argv[0])
    except SpecError as exc:
        status_path = _status_path_of(argv[0])
        if status_path is not None:
            _write_json(
                status_path,
                {"state": STATE_USAGE_ERROR, "error": f"invalid limits spec: {exc}"},
            )
        print(f"rlaunch: invalid limits spec: {exc}", file=sys.stderr)
        return USAGE_EXIT_CODE
    outcomes, refused = apply_limits(spec)
    _write_json(spec["outcomes_path"], outcomes)
    if refused:
        # Fail closed: the target must not start without its mandatory limits.
        # The parent recognises the refusal through the outcomes file (the
        # same contract the preexec hook had).
        #
        # R4-STATUS-WRITE-BEST-EFFORT: the refusal must be verifiable by the
        # parent. If the status write fails, retry once; if it still cannot
        # land, mark the outcomes file and exit with the distinct reserved
        # code the parents classify as launch-refusal-unverifiable (fail
        # closed) — the refusal is never a bare non-zero exit.
        refusal_status = {
            "state": STATE_REFUSED,
            "refused": refused,
            "error": (
                "mandatory resource limit(s) refused: " + ", ".join(refused)
            ),
        }
        if not _write_json(spec["status_path"], refusal_status):
            if not _write_json(spec["status_path"], refusal_status):
                for outcome in outcomes.values():
                    if isinstance(outcome, dict):
                        outcome["refusal_unverifiable"] = True
                _write_json(spec["outcomes_path"], outcomes)
                print(
                    "rlaunch: mandatory resource limit(s) refused and the "
                    "refusal status could not be written: "
                    + ", ".join(refused),
                    file=sys.stderr,
                )
                return REFUSAL_UNVERIFIABLE_EXIT_CODE
        print(
            "rlaunch: mandatory resource limit(s) refused: "
            + ", ".join(refused),
            file=sys.stderr,
        )
        return REFUSAL_EXIT_CODE
    # Remove the variables the parent added only for this module's own import
    # (e.g. PYTHONPATH at the repository root), plus the variables this
    # interpreter's own runtime injected at startup, so the target sees
    # exactly the environment the parent computed.
    for key in spec.get("pop_env", []):
        os.environ.pop(key, None)
    for key in _RUNTIME_INJECTED_ENV:
        os.environ.pop(key, None)
    target = argv[2:]
    # R4-outcomes-is-not-post-exec-proof: the final "launched" write is the
    # verifiable proof the launcher reached the exec stage (the outcomes
    # file, written earlier, proves nothing about exec). Mandatory: if it
    # cannot land (after one retry) the launcher does NOT exec — fail closed.
    launch_status = {"state": STATE_LAUNCHED}
    if not _write_json(spec["status_path"], launch_status) and not (
        _write_json(spec["status_path"], launch_status)
    ):
        print(
            "rlaunch: the launched status could not be written; refusing "
            "to exec",
            file=sys.stderr,
        )
        return LAUNCH_STATUS_UNVERIFIABLE_EXIT_CODE
    try:
        os.execv(target[0], target)
    except OSError as exc:
        # The target never started: record the exec failure so the parent
        # classifies it as a launch failure, never as the target's exit code.
        _write_json(
            spec["status_path"],
            {
                "state": STATE_EXEC_FAILED,
                "error": f"{type(exc).__name__}: {exc}",
            },
        )
        print(f"rlaunch: exec failed: {exc}", file=sys.stderr)
        return EXEC_FAILURE_EXIT_CODE
    # Unreachable: execv replaces this process. The target's exit code,
    # stdout and stderr flow through unchanged.


if __name__ == "__main__":
    sys.exit(main())