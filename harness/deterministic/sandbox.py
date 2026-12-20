"""Disposable macOS Seatbelt sandbox for untrusted test execution.

Scratch lives in the system temp directory, outside the worktree and outside the
inspected root. The inspected tree is copied read-only; the Seatbelt profile denies
everything by default, denies network entirely, denies writes except under the
disposable scratch, and the child gets CPU/RAM/file-size/process limits and a
scrubbed environment with no credentials.

Profile-poison invariant (F1): every launch uses a fresh, unique profile file
created exclusively (O_EXCL) at mode 0444, so a poisoned stale file can never
affect this or any later launch. The profile file the launch actually used is
hash-verified before launch and re-verified during and after execution; any
mismatch fails closed with SandboxError and is never a silent allow.

Residual same-user boundary: the sandboxed child runs as the same user and
Seatbelt grants it write access to the scratch directory, so it can
unlink/replace the per-launch profile file during the creation window (between
file creation and sandbox-exec reading it). That race cannot be prevented
inside the same-user model; the integrity verification detects the
modification and fails the launch closed, so a raced launch is never silently
allowed, but in the narrowest window a poisoned profile could take effect
before detection.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import uuid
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


def _profile_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _profile_file_matches(path: Path, expected_digest: str) -> bool:
    """True only when ``path`` exists and hashes to the canonical digest."""
    try:
        data = path.read_bytes()
    except OSError:
        return False
    return hashlib.sha256(data).hexdigest() == expected_digest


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
            self.profile_text = build_profile_text(scratch)
            self._profile_digest = _profile_digest(self.profile_text)
            self.profile_path = scratch / "sandbox.sb"
            self._write_profile_file(self.profile_path)
        except BaseException:
            _force_remove(scratch)
            raise

    def _write_profile_file(self, path: Path) -> None:
        """Create ``path`` exclusively (O_EXCL) with the canonical text, 0444.

        O_EXCL guarantees a stale or poisoned file at this path is never
        silently reused: creation fails if anything already placed a file
        there. The explicit chmod keeps the mode exact regardless of umask.
        """
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        try:
            os.write(fd, self.profile_text.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(path, 0o444)

    def _create_launch_profile(self) -> Path:
        """A unique per-launch profile file: O_EXCL creation, canonical text."""
        for _ in range(64):
            candidate = self.scratch / f"sandbox-{uuid.uuid4().hex}.sb"
            try:
                self._write_profile_file(candidate)
            except FileExistsError:
                continue
            return candidate
        raise SandboxError("cannot create a unique per-launch profile file")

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
        wall = timeout if timeout is not None else self.limits.wall_seconds
        cwd_path = (self.work if cwd is None else Path(cwd)).resolve()
        if not _is_within(cwd_path, self.scratch):
            raise SandboxError(
                f"cwd must live inside the disposable scratch: {cwd_path}"
            )
        # F1 profile-poison invariant: never reuse or mutate one canonical
        # profile path. Each launch gets a fresh unique file (O_EXCL, 0444),
        # so a poisoned stale file cannot affect this or any later launch.
        # ``profile_path`` tracks the profile file the most recent launch used.
        try:
            launch_profile = self._create_launch_profile()
        except OSError as exc:
            raise SandboxError(f"cannot create per-launch profile: {exc}") from exc
        self.profile_path = launch_profile
        if not _profile_file_matches(launch_profile, self._profile_digest):
            raise SandboxError(
                "sandbox profile integrity check failed before launch: "
                f"{launch_profile} does not match the canonical profile; "
                "refusing to launch"
            )
        # Build argv only after the per-launch profile is in place, so the
        # launch always points at the file that was just verified.
        argv = self.build_command(command)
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
        # Integrity verification during execution: a background watcher
        # re-hashes the launch profile while the child runs, so a poison that
        # lands mid-execution is caught even if the file is later restored.
        stop_watch = threading.Event()
        poisoned_during_run = threading.Event()

        def _watch_profile() -> None:
            while not stop_watch.wait(0.01):
                if not _profile_file_matches(launch_profile, self._profile_digest):
                    poisoned_during_run.set()
                    return

        watcher = threading.Thread(
            target=_watch_profile, name="profile-integrity", daemon=True
        )
        watcher.start()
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
                result = CommandResult(
                    argv=argv,
                    exit_code=None,
                    stdout=_decode(exc.stdout),
                    stderr=_decode(exc.stderr),
                    timed_out=True,
                    limit_outcomes=self._read_limit_outcomes(outcomes_path),
                )
            except OSError as exc:
                raise SandboxError(f"failed to launch sandbox: {exc}") from exc
            else:
                result = CommandResult(
                    argv=argv,
                    exit_code=completed.returncode,
                    stdout=completed.stdout or "",
                    stderr=completed.stderr or "",
                    timed_out=False,
                    limit_outcomes=self._read_limit_outcomes(outcomes_path),
                )
        finally:
            stop_watch.set()
            watcher.join(timeout=5)
            _unlink_quietly(outcomes_path)
            _unlink_quietly(legacy_outcomes)
        # Fail closed on any integrity violation: the result is not trusted
        # and is discarded rather than silently allowed.
        if poisoned_during_run.is_set() or not _profile_file_matches(
            launch_profile, self._profile_digest
        ):
            raise SandboxError(
                "sandbox profile integrity violation: the profile file used "
                f"by this launch was modified during execution "
                f"({launch_profile}); the result is not trusted and is "
                "discarded"
            )
        return result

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
