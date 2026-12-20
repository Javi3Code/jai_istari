"""Behavior tests for the isolation-tier registry (audit A5 / S4).

The registry is a detection-only abstraction: tiers expose a name, a pure
availability probe (``shutil.which`` + version probe, no side effects) and a
launch-adapter contract. Operator enablement is explicit — a tier is used
only when the caller requests it AND its probe succeeds; otherwise the run
fails closed with recorded evidence. The module must stay importable on any
platform and its probes must never raise on missing binaries.
"""

import shutil
import subprocess
import sys
import unittest
from unittest import mock

from harness.deterministic import isolation
from harness.deterministic.isolation import (
    IsolationError,
    IsolationTier,
    LaunchRequest,
    LaunchResult,
    ProbeResult,
    get_tier,
    probe_tier,
    register_tier,
    tier_names,
    unregister_tier,
)


def _fake_tier(name="fake-tier", strength=15, available=True, adapter=None):
    def probe():
        return ProbeResult(
            available=available,
            reason=None if available else "fake tier not available",
            details={"fake": True},
        )

    return IsolationTier(
        name=name,
        strength=strength,
        description="test fake tier",
        probe=probe,
        adapter=adapter,
    )


class TestTierRegistry(unittest.TestCase):
    def test_builtin_tiers_are_ordered_weakest_to_strongest(self):
        names = tier_names()
        self.assertEqual(names, ["seatbelt", "container", "microvm"])
        strengths = [get_tier(name).strength for name in names]
        for previous, current in zip(strengths, strengths[1:]):
            self.assertLess(previous, current)

    def test_builtin_tiers_expose_name_probe_and_adapter_contract(self):
        for name in tier_names():
            tier = get_tier(name)
            with self.subTest(tier=name):
                self.assertEqual(tier.name, name)
                self.assertIsInstance(tier.description, str)
                self.assertTrue(tier.description)
                self.assertTrue(callable(tier.probe))
                # The adapter is a contract: either a callable or None
                # (documented as not wired — detection only).
                self.assertTrue(tier.adapter is None or callable(tier.adapter))

    def test_get_tier_unknown_returns_none(self):
        self.assertIsNone(get_tier("no-such-tier"))

    def test_probe_tier_unknown_raises_isolation_error(self):
        with self.assertRaises(IsolationError) as caught:
            probe_tier("no-such-tier")
        self.assertIn("no-such-tier", str(caught.exception))

    def test_get_tier_unhashable_name_returns_none(self):
        # T11/R1-UNHASHABLE-TIER: an unhashable tier name is unknown, not a
        # TypeError leaking from the dict lookup — the registry lookup is
        # guarded so callers fail closed with their own error type.
        self.assertIsNone(get_tier(["unhashable"]))
        self.assertIsNone(get_tier({"dict": True}))

    def test_probe_tier_unhashable_name_raises_isolation_error(self):
        # The same guard on the probe lookup: an unhashable name raises the
        # registry's own IsolationError, never a TypeError.
        with self.assertRaises(IsolationError) as caught:
            probe_tier(["unhashable"])
        self.assertIn("unknown isolation tier", str(caught.exception))

    def test_register_and_unregister_a_tier(self):
        tier = _fake_tier(name="registry-fake")
        register_tier(tier)
        self.addCleanup(
            lambda: unregister_tier("registry-fake")
            if get_tier("registry-fake") is not None
            else None
        )
        self.assertIs(get_tier("registry-fake"), tier)
        self.assertIn("registry-fake", tier_names())
        unregister_tier("registry-fake")
        self.assertIsNone(get_tier("registry-fake"))
        self.assertNotIn("registry-fake", tier_names())

    def test_unregister_unknown_tier_raises(self):
        with self.assertRaises(IsolationError):
            unregister_tier("never-registered")

    def test_register_tier_rejects_invalid_definitions(self):
        with self.assertRaises(IsolationError):
            register_tier(IsolationTier(name="", strength=1, description="x", probe=lambda: ProbeResult(True)))
        with self.assertRaises(IsolationError):
            register_tier(
                IsolationTier(
                    name="bad-probe", strength=1, description="x", probe="not-callable"
                )
            )
        self.assertIsNone(get_tier("bad-probe"))


class TestSeatbeltProbe(unittest.TestCase):
    def test_probe_available_on_darwin_with_sandbox_exec(self):
        with mock.patch.object(isolation.sys, "platform", "darwin"), mock.patch.object(
            isolation.os.path, "exists", return_value=True
        ):
            result = isolation.probe_seatbelt()
        self.assertTrue(result.available)
        self.assertIsNone(result.reason)
        self.assertEqual(result.details["binary"], isolation.SANDBOX_EXEC)

    def test_probe_unavailable_on_non_darwin(self):
        with mock.patch.object(isolation.sys, "platform", "linux"):
            result = isolation.probe_seatbelt()
        self.assertFalse(result.available)
        self.assertIn("linux", result.reason)

    def test_probe_unavailable_when_sandbox_exec_missing(self):
        with mock.patch.object(isolation.sys, "platform", "darwin"), mock.patch.object(
            isolation.os.path, "exists", return_value=False
        ):
            result = isolation.probe_seatbelt()
        self.assertFalse(result.available)
        self.assertIn(isolation.SANDBOX_EXEC, result.reason)


class TestBackendProbe(unittest.TestCase):
    """container/microvm probes: pure detection, read-only, never raising."""

    def _probe(self, name, which_map, version_output="tool version 1.2.3\n"):
        def fake_which(binary):
            return which_map.get(binary)

        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout=version_output, stderr=""
        )
        with mock.patch.object(
            isolation.shutil, "which", side_effect=fake_which
        ), mock.patch.object(
            isolation.subprocess, "run", return_value=completed
        ) as runner:
            result = probe_tier(name)
        return result, runner

    def test_container_probe_unavailable_when_no_backend_on_path(self):
        result, runner = self._probe("container", {})
        self.assertFalse(result.available)
        self.assertIn("docker", result.reason)
        self.assertIn("podman", result.reason)
        # No version probe was run: detection stopped at shutil.which.
        runner.assert_not_called()

    def test_container_probe_available_with_docker_version_evidence(self):
        result, _runner = self._probe(
            "container",
            {"docker": "/usr/local/bin/docker"},
            "Docker version 27.4.0, build abc123\n",
        )
        self.assertTrue(result.available)
        backends = result.details["backends"]
        self.assertEqual(len(backends), 1)
        self.assertEqual(backends[0]["binary"], "/usr/local/bin/docker")
        self.assertIn("Docker version 27.4.0", backends[0]["version"])

    def test_container_probe_falls_back_to_podman(self):
        result, _runner = self._probe(
            "container", {"podman": "/opt/homebrew/bin/podman"}
        )
        self.assertTrue(result.available)
        self.assertEqual(
            result.details["backends"][0]["binary"], "/opt/homebrew/bin/podman"
        )

    def test_backend_probe_unavailable_when_version_probe_fails(self):
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=1, stdout="", stderr="boom\n"
        )
        with mock.patch.object(
            isolation.shutil, "which", return_value="/usr/local/bin/docker"
        ), mock.patch.object(isolation.subprocess, "run", return_value=completed):
            result = probe_tier("container")
        self.assertFalse(result.available)
        self.assertIn("version probe", result.reason)

    def test_backend_probe_tries_remaining_candidates_before_declaring_unavailable(self):
        # T11/R3-backend-probe-early-return: a backend found on PATH whose
        # version probe fails must not hide the remaining candidates — the
        # probe tries every candidate before declaring the tier unavailable.
        # Here docker's version probe fails but podman's succeeds: the tier
        # is AVAILABLE through podman.
        def fake_which(binary):
            return {"docker": "/usr/local/bin/docker",
                    "podman": "/opt/homebrew/bin/podman"}.get(binary)

        def fake_run(args, **kwargs):
            if args[0] == "/usr/local/bin/docker":
                return subprocess.CompletedProcess(
                    args=args, returncode=1, stdout="", stderr="boom\n"
                )
            return subprocess.CompletedProcess(
                args=args, returncode=0,
                stdout="podman version 5.3.0\n", stderr="",
            )

        with mock.patch.object(
            isolation.shutil, "which", side_effect=fake_which
        ), mock.patch.object(isolation.subprocess, "run", side_effect=fake_run):
            result = probe_tier("container")
        self.assertTrue(result.available)
        backends = result.details["backends"]
        self.assertEqual([item["binary"] for item in backends],
                         ["/opt/homebrew/bin/podman"])
        self.assertIn("podman version 5.3.0", backends[0]["version"])

    def test_backend_probe_unavailable_when_every_candidate_version_probe_fails(self):
        # Every candidate found on PATH fails its version probe: the tier is
        # unavailable and the failure evidence names the failed backends.
        def fake_which(binary):
            return {"docker": "/usr/local/bin/docker",
                    "podman": "/opt/homebrew/bin/podman"}.get(binary)

        completed = subprocess.CompletedProcess(
            args=["x"], returncode=1, stdout="", stderr="boom\n"
        )
        with mock.patch.object(
            isolation.shutil, "which", side_effect=fake_which
        ), mock.patch.object(isolation.subprocess, "run", return_value=completed):
            result = probe_tier("container")
        self.assertFalse(result.available)
        self.assertIn("version probe", result.reason)
        self.assertIn("docker", result.reason)
        self.assertIn("podman", result.reason)

    def test_backend_probe_unavailable_when_version_probe_raises(self):
        with mock.patch.object(
            isolation.shutil, "which", return_value="/usr/local/bin/docker"
        ), mock.patch.object(
            isolation.subprocess, "run", side_effect=OSError("exec refused")
        ):
            result = probe_tier("container")
        self.assertFalse(result.available)
        self.assertIn("version probe", result.reason)

    def test_microvm_probe_detects_firecracker_and_limactl(self):
        result, _runner = self._probe(
            "microvm", {"limactl": "/opt/homebrew/bin/limactl"}
        )
        self.assertTrue(result.available)
        self.assertEqual(
            result.details["backends"][0]["binary"], "/opt/homebrew/bin/limactl"
        )
        result, _runner = self._probe("microvm", {})
        self.assertFalse(result.available)
        self.assertIn("firecracker", result.reason)
        self.assertIn("lima", result.reason)

    def test_probes_never_raise_when_binaries_are_missing(self):
        # Read-only detection: every builtin probe returns a ProbeResult
        # (available or not) without raising, on any platform.
        with mock.patch.object(isolation.shutil, "which", return_value=None):
            for name in ("container", "microvm"):
                with self.subTest(tier=name):
                    result = probe_tier(name)
                    self.assertIsInstance(result, ProbeResult)
                    self.assertFalse(result.available)
                    self.assertTrue(result.reason)


class TestLaunchContract(unittest.TestCase):
    def test_launch_request_exposes_the_profile_limits_contract(self):
        request = LaunchRequest(
            argv=["/usr/bin/python3", "-c", "pass"],
            env={"PATH": "/usr/bin"},
            cwd="/tmp/scratch/work",
            timeout=30,
            limits={"cpu_seconds": 30},
            profile_text="(version 1)\n",
            profile_path="/tmp/profiles/sandbox-x.sb",
            outcomes_path="/tmp/outcomes.json",
        )
        data = request.to_dict()
        self.assertEqual(
            set(data),
            {
                "argv",
                "env",
                "cwd",
                "timeout",
                "limits",
                "profile_text",
                "profile_path",
                "outcomes_path",
            },
        )
        # The stronger tier receives the same profile/limits contract.
        self.assertEqual(data["profile_text"], "(version 1)\n")
        self.assertEqual(data["limits"], {"cpu_seconds": 30})

    def test_launch_result_shape(self):
        result = LaunchResult(exit_code=0, stdout="ok", timed_out=False)
        data = result.to_dict()
        self.assertEqual(
            set(data),
            {"exit_code", "stdout", "stderr", "timed_out", "limit_outcomes", "evidence"},
        )
        self.assertEqual(data["exit_code"], 0)
        self.assertEqual(data["stdout"], "ok")
        self.assertFalse(data["timed_out"])

    def test_probe_result_shape(self):
        data = ProbeResult(available=False, reason="missing").to_dict()
        self.assertEqual(set(data), {"available", "reason", "details"})
        self.assertFalse(data["available"])
        self.assertEqual(data["reason"], "missing")
        self.assertEqual(data["details"], {})


if __name__ == "__main__":
    unittest.main()