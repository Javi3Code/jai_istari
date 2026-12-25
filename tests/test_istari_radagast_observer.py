"""Tests for the Radagast local observer and local defense audit (T3.3/T3.4).

Every test here asserts observable behaviour of the public interfaces only:
the structured ``Observation``/``DefenseFinding`` results, the reproducible
advisory-only Markdown renderers, the fail-closed contract (absent, failing
or timed-out commands are recorded as "not observed", never as a fabricated
clean/empty state), and the opt-in ``--local-audit`` watch wiring (kill
switch exit 3 and lock exit 4 unchanged, evidence untouched on refusal).

The observer and the audit are read-only, non-root, advisory-only: no
remediation, no installs, no network, no writes outside the operator-supplied
evidence path. Command execution goes through an injectable runner seam, so
these tests never execute a real system command.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

from istari.radagast import local_audit, monitor_plan, observer
from istari.radagast.watch import RECORD_HEADING, run_watch

OBSERVER_HEADING = "## Radagast local observer record"
AUDIT_HEADING = "## Radagast local defense audit record"

ADVISORY_LINES = (
    "- advisory_only: true",
    "- escalation: human",
    "- auto_remediation: false",
    "- network: false",
)

# Commands that must never appear in any observer/audit argv: remediation,
# privilege escalation or installation verbs.
FORBIDDEN_ARGV_TOKENS = frozenset(
    {
        "sudo",
        "enable",
        "disable",
        "start",
        "stop",
        "install",
        "uninstall",
        "--globalstateon",
        "--globalstateoff",
        "--enable",
        "--disable",
        "--start",
        "--stop",
        "erase",
        "format",
        "turnon",
        "turnoff",
    }
)


def run_cli(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "istari.radagast", *args],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(REPO_ROOT),
        env=env,
    )


class FakeRunner:
    """Injectable command runner: never executes a real command.

    Maps ``argv[0]`` to a ``(returncode, stdout, stderr)`` tuple or to an
    exception instance to raise. Records every call for assertions.
    """

    def __init__(self, responses: dict):
        self.responses = responses
        self.calls: list[tuple[list[str], float]] = []

    def __call__(self, argv, timeout):
        self.calls.append((list(argv), timeout))
        spec = self.responses.get(argv[0])
        if spec is None:
            raise AssertionError(f"unexpected command: {argv}")
        if isinstance(spec, BaseException):
            raise spec
        returncode, stdout, stderr = spec
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def fake_which(available: frozenset | set):
    def which(name: str):
        return f"/usr/bin/{name}" if name in available else None

    return which


ALL_COMMANDS = frozenset(
    {
        "nettop",
        "log",
        "fdesetup",
        "csrutil",
        "tmutil",
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
    }
)


def ok_nettop() -> tuple:
    return (0, "Processes: 3 total\nfoo 1.2\nbar 3.4\n", "")


def ok_log() -> tuple:
    return (0, json.dumps([{"messageType": "logEvent"}, {"messageType": "logEvent"}]), "")


def ok_firewall() -> tuple:
    return (0, "Firewall is enabled. (State = 1)\n", "")


def ok_filevault() -> tuple:
    return (0, "FileVault is On.\n", "")


def ok_sip() -> tuple:
    return (0, "System Integrity Protection status: enabled.\n", "")


def ok_tmutil() -> tuple:
    return (0, json.dumps({"Running": False, "PercentComplete": 0}), "")


def all_ok_responses() -> dict:
    return {
        "nettop": ok_nettop(),
        "log": ok_log(),
        "/usr/libexec/ApplicationFirewall/socketfilterfw": ok_firewall(),
        "fdesetup": ok_filevault(),
        "csrutil": ok_sip(),
        "tmutil": ok_tmutil(),
    }


class ObserverObservationTests(unittest.TestCase):
    def test_observed_snapshots_are_structured_and_reproducible(self):
        runner = FakeRunner({"nettop": ok_nettop(), "log": ok_log()})
        observations = observer.collect_observations(
            runner=runner, which=fake_which({"nettop", "log"})
        )
        self.assertEqual(len(observations), 2)
        by_source = {obs.source: obs for obs in observations}
        self.assertEqual(by_source["nettop"].status, "observed")
        self.assertTrue(by_source["nettop"].available)
        self.assertEqual(by_source["nettop"].summary["line_count"], 3)
        self.assertEqual(by_source["log-show"].status, "observed")
        self.assertEqual(by_source["log-show"].summary["entry_count"], 2)
        # Reproducible: same observations + same timestamp -> identical text.
        first = observer.render_observer_markdown(
            observations, generated_at="2026-01-01T00:00:00Z"
        )
        second = observer.render_observer_markdown(
            observations, generated_at="2026-01-01T00:00:00Z"
        )
        self.assertEqual(first, second)
        for line in ADVISORY_LINES:
            self.assertIn(line, first)
        self.assertIn(OBSERVER_HEADING, first)

    def test_missing_command_fails_closed_never_clean(self):
        runner = FakeRunner({"log": ok_log()})
        observations = observer.collect_observations(
            runner=runner, which=fake_which({"log"})
        )
        nettop = next(o for o in observations if o.source == "nettop")
        self.assertEqual(nettop.status, "not-observed")
        self.assertFalse(nettop.available)
        self.assertIn("not observed", nettop.note)
        # The absent command was never invoked.
        self.assertNotIn("nettop", [argv[0] for argv, _ in runner.calls])
        rendered = observer.render_observer_markdown(
            observations, generated_at="2026-01-01T00:00:00Z"
        )
        self.assertIn("not observed", rendered)
        # Never a fabricated clean/empty state: the nettop section itself
        # must not claim an observed status.
        section = rendered.split("### Observation: `nettop`")[1]
        section = section.split("### Observation:")[0]
        self.assertIn("status: not-observed", section)
        self.assertNotIn("status: observed", section)

    def test_failing_command_fails_closed(self):
        runner = FakeRunner({"nettop": (1, "", "nettop: permission denied\n")})
        observations = observer.collect_observations(
            runner=runner, which=fake_which({"nettop"})
        )
        nettop = next(o for o in observations if o.source == "nettop")
        self.assertEqual(nettop.status, "not-observed")
        self.assertIn("not observed", nettop.note)

    def test_timeout_fails_closed(self):
        timeout = subprocess.TimeoutExpired(cmd="nettop", timeout=10)
        runner = FakeRunner({"nettop": timeout})
        observations = observer.collect_observations(
            runner=runner, which=fake_which({"nettop"})
        )
        nettop = next(o for o in observations if o.source == "nettop")
        self.assertEqual(nettop.status, "not-observed")
        self.assertIn("not observed", nettop.note)

    def test_unparseable_output_fails_closed(self):
        runner = FakeRunner({"log": (0, "this is not json", "")})
        observations = observer.collect_observations(
            runner=runner, which=fake_which({"log"})
        )
        log = next(o for o in observations if o.source == "log-show")
        self.assertEqual(log.status, "not-observed")
        self.assertIn("not observed", log.note)

    def test_raw_output_and_secrets_are_never_embedded(self):
        secret_stdout = (
            "Processes: 1 total\n"
            "API_TOKEN=supersecret-value 1.0\n"
        )
        runner = FakeRunner({"nettop": (0, secret_stdout, "")})
        observations = observer.collect_observations(
            runner=runner, which=fake_which({"nettop"})
        )
        rendered = observer.render_observer_markdown(
            observations, generated_at="2026-01-01T00:00:00Z"
        )
        self.assertNotIn("supersecret-value", rendered)
        self.assertNotIn("API_TOKEN", rendered)


class LocalDefenseAuditTests(unittest.TestCase):
    def test_all_four_checks_parse_statuses(self):
        runner = FakeRunner(all_ok_responses())
        findings = local_audit.collect_findings(
            runner=runner, which=fake_which(ALL_COMMANDS)
        )
        by_check = {f.check: f for f in findings}
        self.assertEqual(
            set(by_check), {"firewall", "filevault", "sip", "time-machine"}
        )
        self.assertEqual(by_check["firewall"].status, "observed")
        self.assertEqual(by_check["firewall"].state, "enabled")
        self.assertEqual(by_check["filevault"].state, "on")
        self.assertEqual(by_check["sip"].state, "enabled")
        self.assertEqual(by_check["time-machine"].state, "stopped")
        rendered = local_audit.render_audit_markdown(
            findings, generated_at="2026-01-01T00:00:00Z"
        )
        for line in ADVISORY_LINES:
            self.assertIn(line, rendered)
        self.assertIn(AUDIT_HEADING, rendered)
        # Reproducible.
        again = local_audit.render_audit_markdown(
            findings, generated_at="2026-01-01T00:00:00Z"
        )
        self.assertEqual(rendered, again)

    def test_unavailable_check_fails_closed_others_continue(self):
        responses = all_ok_responses()
        runner = FakeRunner(responses)
        findings = local_audit.collect_findings(
            runner=runner, which=fake_which(ALL_COMMANDS - {"csrutil"})
        )
        by_check = {f.check: f for f in findings}
        self.assertEqual(by_check["sip"].status, "not-observed")
        self.assertFalse(by_check["sip"].available)
        self.assertIn("not observed", by_check["sip"].note)
        self.assertEqual(by_check["firewall"].status, "observed")
        # The unavailable command was never invoked.
        self.assertNotIn("csrutil", [argv[0] for argv, _ in runner.calls])

    def test_failing_and_timeout_checks_fail_closed(self):
        responses = all_ok_responses()
        responses["fdesetup"] = (2, "", "fdesetup: error\n")
        responses["tmutil"] = subprocess.TimeoutExpired(cmd="tmutil", timeout=10)
        runner = FakeRunner(responses)
        findings = local_audit.collect_findings(
            runner=runner, which=fake_which(ALL_COMMANDS)
        )
        by_check = {f.check: f for f in findings}
        self.assertEqual(by_check["filevault"].status, "not-observed")
        self.assertIn("not observed", by_check["filevault"].note)
        self.assertEqual(by_check["time-machine"].status, "not-observed")
        self.assertIn("not observed", by_check["time-machine"].note)

    def test_no_remediation_commands_ever_built(self):
        for check in local_audit.CHECKS:
            for token in check.argv:
                self.assertNotIn(
                    token,
                    FORBIDDEN_ARGV_TOKENS,
                    f"forbidden remediation token in {check.check}: {token}",
                )
            self.assertTrue(check.read_only)


class ObserverModuleSafetyTests(unittest.TestCase):
    def test_no_shell_sudo_writes_or_installs_in_source(self):
        for module in (observer, local_audit):
            source = Path(module.__file__).read_text(encoding="utf-8")
            self.assertNotIn("shell=True", source, module.__name__)
            self.assertNotIn("sudo", source.lower(), module.__name__)
            self.assertNotIn("open(", source, module.__name__)
            self.assertNotIn(".write(", source, module.__name__)
            self.assertNotIn("os.system", source, module.__name__)
            self.assertNotIn("os.remove", source, module.__name__)
            self.assertNotIn("os.unlink", source, module.__name__)
            self.assertNotIn("shutil.copy", source, module.__name__)
            self.assertNotIn("shutil.move", source, module.__name__)
            self.assertNotIn("pip", source, module.__name__)
            self.assertNotIn("npm", source, module.__name__)
            # Every subprocess.run call is shell=False and check=False.
            import ast

            tree = ast.parse(source)
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "run"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "subprocess"
                ):
                    keywords = {kw.arg: kw.value for kw in node.keywords}
                    self.assertIn("shell", keywords, module.__name__)
                    self.assertIsInstance(keywords["shell"], ast.Constant)
                    self.assertIs(keywords["shell"].value, False)
                    self.assertIn("check", keywords, module.__name__)
                    self.assertIsInstance(keywords["check"], ast.Constant)
                    self.assertIs(keywords["check"].value, False)


class MonitorPlanLocalObserverTests(unittest.TestCase):
    def test_local_observer_source_allowed_and_plan_defaults_hold(self):
        signal = monitor_plan.LocalSignal(
            source="local-observer", path_pattern="evidence/observer.md"
        )
        signal.validate()
        self.assertTrue(signal.read_only)
        schedule = monitor_plan.MonitorSchedule(
            interval_seconds=300, window_seconds=300, enabled=False,
            kill_switch=True,
        )
        plan = monitor_plan.build_monitoring_plan(schedule, [signal])
        self.assertEqual(plan["status"], "designed")
        self.assertFalse(plan["scheduled"])
        self.assertFalse(plan["network"])
        self.assertTrue(plan["advisory_only"])
        self.assertEqual(plan["escalation"], "human")
        self.assertFalse(plan["auto_remediation"])
        self.assertEqual(plan["signals"][0]["source"], "local-observer")

    def test_local_observer_signal_stays_read_only_and_safe(self):
        with self.assertRaises(monitor_plan.MonitorPlanError):
            monitor_plan.LocalSignal(
                source="local-observer",
                path_pattern="evidence/observer.md",
                read_only=False,
            )
        with self.assertRaises(monitor_plan.MonitorPlanError):
            monitor_plan.LocalSignal(
                source="local-observer", path_pattern="../etc/passwd"
            )

    def test_unknown_sources_still_rejected(self):
        with self.assertRaises(monitor_plan.MonitorPlanError):
            monitor_plan.LocalSignal(
                source="internet", path_pattern="evidence/log.md"
            )


class WatchLocalAuditIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-observer-"))
        self.plan_path = self.tmp / "plan.json"
        self.evidence_path = self.tmp / "evidence.md"
        self.lock_path = self.tmp / "watch.lock"
        self.kill_switch_path = self.tmp / "kill-switch"
        signal = self.tmp / "signal-a.log"
        signal.write_text("alpha signal line\n", encoding="utf-8")
        payload = {"signals": [{"name": "alpha", "path": str(signal)}]}
        self.plan_path.write_text(json.dumps(payload), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_pass(self, **kwargs):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = run_watch(
                plan_path=self.plan_path,
                evidence_path=self.evidence_path,
                lock_path=self.lock_path,
                kill_switch_path=self.kill_switch_path,
                **kwargs,
            )
        self._stdout = stdout.getvalue()
        return code

    def test_flag_off_output_unchanged(self):
        code = self.run_pass()
        self.assertEqual(code, 0)
        self.assertEqual(self._stdout, "watch ok: 1 signals\n")
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        self.assertNotIn(OBSERVER_HEADING, evidence)
        self.assertNotIn(AUDIT_HEADING, evidence)
        self.assertFalse(self.lock_path.exists())

    def test_flag_on_appends_advisory_records_after_gates(self):
        runner = FakeRunner(all_ok_responses())
        code = self.run_pass(
            local_audit=True,
            command_runner=runner,
            which=fake_which(ALL_COMMANDS),
        )
        self.assertEqual(code, 0)
        self.assertEqual(self._stdout, "watch ok: 1 signals\n")
        evidence = self.evidence_path.read_text(encoding="utf-8")
        # The pre-existing watch record keeps its heading and format.
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        self.assertEqual(evidence.count(OBSERVER_HEADING), 1)
        self.assertEqual(evidence.count(AUDIT_HEADING), 1)
        for line in ADVISORY_LINES:
            self.assertIn(line, evidence)
        # Commands ran only after the gates passed.
        self.assertTrue(runner.calls)
        self.assertFalse(self.lock_path.exists())

    def test_flag_on_fail_closed_never_blocks_the_pass(self):
        runner = FakeRunner(
            {name: subprocess.TimeoutExpired(cmd=name, timeout=10)
             for name in ("nettop", "log", "fdesetup", "csrutil", "tmutil",
                          "/usr/libexec/ApplicationFirewall/socketfilterfw")}
        )
        code = self.run_pass(
            local_audit=True,
            command_runner=runner,
            which=fake_which(ALL_COMMANDS),
        )
        self.assertEqual(code, 0)
        self.assertEqual(self._stdout, "watch ok: 1 signals\n")
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        self.assertIn("not observed", evidence)
        self.assertFalse(self.lock_path.exists())

    def test_flag_on_kill_switch_exit_3_evidence_untouched(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        runner = FakeRunner({})  # Any call would raise AssertionError.
        code = self.run_pass(
            local_audit=True,
            command_runner=runner,
            which=fake_which(ALL_COMMANDS),
        )
        self.assertEqual(code, 3)
        self.assertEqual(runner.calls, [])
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertFalse(self.lock_path.exists())

    def test_flag_on_lock_exit_4_evidence_untouched(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.lock_path.write_text("9999\n", encoding="utf-8")
        runner = FakeRunner({})
        code = self.run_pass(
            local_audit=True,
            command_runner=runner,
            which=fake_which(ALL_COMMANDS),
        )
        self.assertEqual(code, 4)
        self.assertEqual(runner.calls, [])
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertTrue(self.lock_path.exists())


class WatchCliLocalAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-observer-cli-"))
        self.plan_path = self.tmp / "plan.json"
        self.evidence_path = self.tmp / "evidence.md"
        self.lock_path = self.tmp / "watch.lock"
        self.kill_switch_path = self.tmp / "kill-switch"
        signal = self.tmp / "signal-a.log"
        signal.write_text("alpha signal line\n", encoding="utf-8")
        payload = {"signals": [{"name": "alpha", "path": str(signal)}]}
        self.plan_path.write_text(json.dumps(payload), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def watch_args(self, extra=()):
        return [
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
            *extra,
        ]

    def test_help_documents_local_audit_flag(self):
        result = run_cli("watch", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--local-audit", result.stdout)

    def test_cli_flag_off_is_unchanged(self):
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "watch ok: 1 signals\n")
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        self.assertNotIn(OBSERVER_HEADING, evidence)
        self.assertNotIn(AUDIT_HEADING, evidence)

    def test_cli_flag_on_kill_switch_exit_3(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        result = run_cli(*self.watch_args(["--local-audit"]))
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(
            result.stderr, "watch refused: kill switch present\n"
        )
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertFalse(self.lock_path.exists())

    def test_cli_flag_on_lock_exit_4(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.lock_path.write_text("9999\n", encoding="utf-8")
        result = run_cli(*self.watch_args(["--local-audit"]))
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(result.stderr, "watch refused: already running\n")
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertTrue(self.lock_path.exists())


if __name__ == "__main__":
    unittest.main()