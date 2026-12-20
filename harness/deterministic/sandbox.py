"""Disposable macOS Seatbelt sandbox for untrusted test execution.

Scratch lives in the system temp directory, outside the worktree and outside the
inspected root. The inspected tree is copied read-only; the Seatbelt profile denies
everything by default, denies network entirely, denies writes except under the
disposable scratch, and the child gets CPU/RAM/file-size/process limits and a
scrubbed environment with no credentials.
"""

from __future__ import annotations

import functools
import json
import os
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
DEFAULT_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
NPROC_LIMIT = 256


class SandboxError(RuntimeError):
    """Raised when a sandbox cannot be built or a command cannot be launched."""


def _require_darwin() -> None:
    """Seatbelt (sandbox-exec) exists only on macOS; fail closed elsewhere."""
    if sys.platform != "darwin":
        raise SandboxError(
            "Seatbelt sandbox requires macOS (darwin); "
            f"unsupported platform: {sys.platform}"
        )


@dataclass(frozen=True)
class SandboxLimits:
    cpu_seconds: int = 30
    address_space_bytes: int = 4 * 1024 * 1024 * 1024
    file_size_bytes: int = 64 * 1024 * 1024
    wall_seconds: int = 30

    def to_dict(self) -> dict:
        return {
            "cpu_seconds": self.cpu_seconds,
            "address_space_bytes": self.address_space_bytes,
            "file_size_bytes": self.file_size_bytes,
            "wall_seconds": self.wall_seconds,
        }


@dataclass
class CommandResult:
    argv: list
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    limit_outcomes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "argv": [str(part) for part in self.argv],
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "limit_outcomes": self.limit_outcomes,
        }


def minimal_env(writable_scratch: Path) -> dict[str, str]:
    """A scrubbed environment: no host, credential or token variables."""
    scratch = str(writable_scratch)
    return {
        "PATH": DEFAULT_PATH,
        "HOME": scratch,
        "LANG": "C.UTF-8",
        "TMPDIR": scratch,
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def apply_limits(
    limits: SandboxLimits,
    *,
    strict: bool = False,
    outcomes_path: str | os.PathLike | None = None,
) -> dict:
    """Apply resource limits; used as the child's preexec_fn.

    Returns a per-limit outcome map. When ``strict`` is False, a limit the host
    kernel refuses to lower (macOS rejects a finite RLIMIT_AS) is reported as not
    applied instead of aborting the child. When ``outcomes_path`` is supplied,
    the same map is written there (a parent-owned file outside the sandbox
    scratch) so the parent can surface it after the preexec child is gone.
    """
    targets = (
        ("cpu", resource.RLIMIT_CPU, int(limits.cpu_seconds)),
        ("address_space", resource.RLIMIT_AS, int(limits.address_space_bytes)),
        ("file_size", resource.RLIMIT_FSIZE, int(limits.file_size_bytes)),
        ("nproc", resource.RLIMIT_NPROC, int(NPROC_LIMIT)),
    )
    outcomes: dict[str, dict] = {}
    for name, limit, value in targets:
        try:
            _soft, hard = resource.getrlimit(limit)
            target = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(limit, (target, target))
        except (OSError, ValueError) as exc:
            if strict:
                raise SandboxError(
                    f"cannot set resource limit {name}: {exc}"
                ) from exc
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "value": value,
                "error": f"{type(exc).__name__}: {exc}",
            }
            continue
        outcomes[name] = {
            "applied": True,
            "status": "applied",
            "value": target,
        }
    if outcomes_path is not None:
        try:
            Path(outcomes_path).write_text(
                json.dumps(outcomes), encoding="utf-8"
            )
        except OSError:
            pass
    return outcomes


def build_profile_text(scratch: Path) -> str:
    """Seatbelt profile: deny default, no network rule, writes only to scratch."""
    escaped = str(scratch).replace("\\", "\\\\").replace('"', '\\"')
    lines = [
        "(version 1)",
        "(deny default)",
        "(allow file-read*)",
        "(deny file-write*)",
        f'(allow file-write* (subpath "{escaped}"))',
        '(allow file-write* (literal "/dev/null"))',
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow sysctl-read)",
        "(allow signal (target self))",
    ]
    return "\n".join(lines) + "\n"


def _is_within(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _find_symlinks(root: Path) -> list[Path]:
    found: list[Path] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in sorted(dirnames) + sorted(filenames):
            candidate = current_path / name
            if candidate.is_symlink():
                found.append(candidate)
    return found


def _make_read_only(root: Path) -> None:
    for current, _dirnames, filenames in os.walk(root, topdown=False):
        current_path = Path(current)
        for name in filenames:
            file_path = current_path / name
            if file_path.is_symlink():
                continue
            mode = stat.S_IMODE(file_path.stat().st_mode)
            os.chmod(file_path, mode & ~0o222)
        dir_mode = stat.S_IMODE(current_path.stat().st_mode)
        os.chmod(current_path, dir_mode & ~0o222)


def _force_remove(path: Path) -> None:
    if not path.exists():
        return
    for current, _dirnames, filenames in os.walk(path, topdown=False):
        current_path = Path(current)
        for name in filenames:
            try:
                os.chmod(current_path / name, 0o600)
            except OSError:
                pass
        try:
            os.chmod(current_path, 0o700)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=False)


def _decode(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


class Sandbox:
    """A disposable scratch area with a read-only copy of the inspected tree."""

    def __init__(
        self,
        source_root: Path | str,
        limits: SandboxLimits | None = None,
        sandbox_exec: str = SANDBOX_EXEC,
    ) -> None:
        _require_darwin()
        self.source_root = Path(source_root).resolve()
        if not self.source_root.is_dir():
            raise SandboxError(f"source root is not a directory: {self.source_root}")
        self.limits = limits or SandboxLimits()
        self.sandbox_exec = sandbox_exec
        self._destroyed = False
        scratch = Path(tempfile.mkdtemp(prefix="gandalf-sandbox-")).resolve()
        self.scratch = scratch
        try:
            if _is_within(scratch, self.source_root):
                raise SandboxError("sandbox scratch must live outside the inspected root")
            symlinks = _find_symlinks(self.source_root)
            if symlinks:
                raise SandboxError(f"symlink in inspected root: {symlinks[0]}")
            self.work = scratch / "work"
            self.work.mkdir(parents=True)
            self.root = scratch / "repo"
            shutil.copytree(self.source_root, self.root, symlinks=True)
            _make_read_only(self.root)
            self.profile_path = scratch / "sandbox.sb"
            self.profile_text = build_profile_text(scratch)
            self.profile_path.write_text(self.profile_text, encoding="utf-8")
            os.chmod(self.profile_path, 0o444)
        except BaseException:
            _force_remove(scratch)
            raise

    def env(self) -> dict[str, str]:
        """Environment handed to sandboxed commands (HOME/TMPDIR in writable scratch)."""
        return minimal_env(self.work)

    def build_command(self, command) -> list[str]:
        _require_darwin()
        if isinstance(command, (str, bytes)) or not isinstance(command, (list, tuple)):
            raise SandboxError(
                "command must be a non-empty argv sequence, never a shell string"
            )
        argv = [str(part) for part in command]
        if not argv or any(part == "" for part in argv):
            raise SandboxError("command must contain non-empty arguments")
        return [self.sandbox_exec, "-f", str(self.profile_path), *argv]

    def run(
        self,
        command,
        timeout: float | None = 30,
        cwd: Path | str | None = None,
    ) -> CommandResult:
        argv = self.build_command(command)
        wall = timeout if timeout is not None else self.limits.wall_seconds
        cwd_path = (self.work if cwd is None else Path(cwd)).resolve()
        if not _is_within(cwd_path, self.scratch):
            raise SandboxError(
                f"cwd must live inside the disposable scratch: {cwd_path}"
            )
        # The profile file lives inside the writable scratch, so a previous
        # command could have chmod'd or overwritten it. Restore the canonical
        # text before every launch: a poisoned profile must never weaken a
        # later run. Fail closed if the restore itself is impossible.
        try:
            _unlink_quietly(self.profile_path)
            self.profile_path.write_text(self.profile_text, encoding="utf-8")
            os.chmod(self.profile_path, 0o444)
        except OSError as exc:
            raise SandboxError(f"cannot restore sandbox profile: {exc}") from exc
        # The old scratch location is writable by the untrusted command; never
        # read it, and remove any file found there.
        legacy_outcomes = self.scratch / "limit-outcomes.json"
        _unlink_quietly(legacy_outcomes)
        outcomes_fd, outcomes_name = tempfile.mkstemp(
            prefix="gandalf-limit-outcomes-", suffix=".json"
        )
        os.close(outcomes_fd)
        os.chmod(outcomes_name, 0o600)
        outcomes_path = Path(outcomes_name)
        try:
            try:
                completed = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=wall,
                    env=self.env(),
                    cwd=str(cwd_path),
                    preexec_fn=functools.partial(
                        apply_limits,
                        self.limits,
                        outcomes_path=str(outcomes_path),
                    ),
                    shell=False,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                return CommandResult(
                    argv=argv,
                    exit_code=None,
                    stdout=_decode(exc.stdout),
                    stderr=_decode(exc.stderr),
                    timed_out=True,
                    limit_outcomes=self._read_limit_outcomes(outcomes_path),
                )
            except OSError as exc:
                raise SandboxError(f"failed to launch sandbox: {exc}") from exc
            return CommandResult(
                argv=argv,
                exit_code=completed.returncode,
                stdout=completed.stdout or "",
                stderr=completed.stderr or "",
                timed_out=False,
                limit_outcomes=self._read_limit_outcomes(outcomes_path),
            )
        finally:
            _unlink_quietly(outcomes_path)
            _unlink_quietly(legacy_outcomes)

    @staticmethod
    def _read_limit_outcomes(outcomes_path: Path) -> dict:
        try:
            data = json.loads(outcomes_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        validated: dict[str, dict] = {}
        for name, outcome in data.items():
            if not isinstance(name, str) or not isinstance(outcome, dict):
                continue
            applied = outcome.get("applied") is True
            entry = dict(outcome)
            entry["applied"] = applied
            entry["status"] = "applied" if applied else "NOT applied"
            validated[name] = entry
        return validated

    def to_dict(self) -> dict:
        return {
            "scratch": str(self.scratch),
            "root": str(self.root),
            "work": str(self.work),
            "profile_path": str(self.profile_path),
            "sandbox_exec": self.sandbox_exec,
            "limits": self.limits.to_dict(),
        }

    def destroy(self) -> None:
        if self._destroyed:
            return
        _force_remove(self.scratch)
        self._destroyed = True
