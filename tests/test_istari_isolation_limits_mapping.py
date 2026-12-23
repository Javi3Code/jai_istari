"""Behavior tests for the isolation limits Mapping contract (wave 2, S2).

Durable probes for the R4-LIMITS-DICT-NARROW fix (S2-A2) and the
strict-env limits-wrapper probe (S2-F2/T1), recast from the independent
verifier's probe script as unittest tests:

- S2-A2: any ``collections.abc.Mapping`` of resource limits is accepted
  (custom Mapping, ``types.MappingProxyType``, empty Mapping) with the
  limit actually applied; non-Mapping shapes (str, int, list, None,
  dict_keys, object, bytes, float) fail closed with
  ``"limits must be a mapping: ..."``; and every per-key validation
  (unknown key, invalid value, soft above hard) is unchanged when the
  limits arrive through a Mapping.
- S2-F2/T1: with ``strict_env=True`` the child environment is scrubbed
  end-to-end on the limits-wrapper launch path (a parent secret and PATH
  are both absent in the child), and a non-strict control proves the
  scrub is attributable to ``strict_env``.

Tests go through the public interface of ``harness.isolation`` only and
follow the conventions of ``tests/test_istari_isolation_backend.py``.
"""

import collections.abc
import os
import resource
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from harness.isolation import (
    LocalUnprivilegedBackend,
    RunSpec,
    resolve_backend,
)


class _LimitsMapping(collections.abc.Mapping):
    """A non-dict ``collections.abc.Mapping`` of resource limits.

    R4-LIMITS-DICT-NARROW: the baseline duck-typed ``.items()`` acceptance
    was intended, so any Mapping (not just a strict dict) must be accepted.
    """

    def __init__(self, data: dict):
        self._data = dict(data)

    def __getitem__(self, key):
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)


# Non-Mapping shapes that must all fail closed (deny) with the mapping
# reason: none of them is a ``collections.abc.Mapping``.
_NON_MAPPING_LIMITS = (
    "RLIMIT_CPU",
    42,
    3.5,
    ["RLIMIT_CPU"],
    None,
    {"RLIMIT_CPU": 7}.keys(),
    object(),
    b"RLIMIT_CPU",
)


class TestLimitsMappingAcceptance(unittest.TestCase):
    def test_custom_mapping_limits_is_accepted_and_applied(self):
        # S2-A2: a custom collections.abc.Mapping is accepted (not just a
        # strict dict) and the limit is actually applied to the child.
        limits = _LimitsMapping({"RLIMIT_CPU": 7})
        self.assertNotIsInstance(limits, dict)
        spec = RunSpec(
            argv=(
                sys.executable,
                "-c",
                "import resource; print(resource.getrlimit(resource.RLIMIT_CPU)[0])",
            ),
            limits=limits,
            granted=True,
        )
        result = resolve_backend("local-unprivileged").run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "7")

    def test_mappingproxytype_limits_is_accepted_and_applied(self):
        # S2-A2: types.MappingProxyType is a Mapping (not a dict) and must
        # be accepted with the limit applied.
        limits = types.MappingProxyType({"RLIMIT_CPU": 7})
        self.assertNotIsInstance(limits, dict)
        self.assertIsInstance(limits, collections.abc.Mapping)
        spec = RunSpec(
            argv=(
                sys.executable,
                "-c",
                "import resource; print(resource.getrlimit(resource.RLIMIT_CPU)[0])",
            ),
            limits=limits,
            granted=True,
        )
        result = resolve_backend("local-unprivileged").run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "7")

    def test_empty_mapping_limits_is_accepted(self):
        # S2-A2: an empty Mapping is accepted; the run proceeds normally
        # (no limits wrapper needed, nothing denied).
        for limits in (_LimitsMapping({}), types.MappingProxyType({})):
            with self.subTest(limits=type(limits).__name__):
                spec = RunSpec(
                    argv=(sys.executable, "-c", "print('empty-mapping-ok')"),
                    limits=limits,
                    granted=True,
                )
                result = resolve_backend("local-unprivileged").run(spec)
                self.assertEqual(result.status, "ok")
                self.assertEqual(result.exit_code, 0)
                self.assertIn("empty-mapping-ok", result.stdout)

    def test_non_mapping_limits_is_denied(self):
        # S2-A2: every non-Mapping shape fails closed (deny) with the
        # mapping reason and never executes.
        for limits in _NON_MAPPING_LIMITS:
            with self.subTest(limits=type(limits).__name__):
                self.assertNotIsInstance(limits, collections.abc.Mapping)
                with tempfile.TemporaryDirectory() as tmp:
                    directory = Path(tmp)
                    marker = directory / "executed-marker"
                    spec = RunSpec(
                        argv=("touch", str(marker)),
                        limits=limits,
                        granted=True,
                    )
                    result = resolve_backend("local-unprivileged").run(spec)
                    self.assertEqual(result.status, "denied")
                    self.assertIn(
                        "limits must be a mapping", result.reason or ""
                    )
                    self.assertFalse(
                        marker.exists(), "rejected spec must never execute"
                    )

    def test_unknown_limit_key_through_mapping_is_denied(self):
        # S2-A2: per-key validation is unchanged through a Mapping: an
        # unknown key is denied before execution.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker = directory / "executed-marker"
            spec = RunSpec(
                argv=("touch", str(marker)),
                limits=_LimitsMapping({"RLIMIT_BOGUS": 1}),
                granted=True,
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertIn("unknown resource limit", result.reason or "")
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_invalid_value_through_mapping_is_denied(self):
        # S2-A2: per-key validation is unchanged through a Mapping:
        # negative, bool and non-int values are denied before execution.
        for value in (-1, True, "7"):
            with self.subTest(value=value):
                with tempfile.TemporaryDirectory() as tmp:
                    directory = Path(tmp)
                    marker = directory / "executed-marker"
                    spec = RunSpec(
                        argv=("touch", str(marker)),
                        limits=_LimitsMapping({"RLIMIT_CPU": value}),
                        granted=True,
                    )
                    result = resolve_backend("local-unprivileged").run(spec)
                    self.assertEqual(result.status, "denied")
                    self.assertIn(
                        "invalid value for resource limit", result.reason or ""
                    )
                    self.assertFalse(
                        marker.exists(), "rejected spec must never execute"
                    )

    def test_limit_above_hard_limit_through_mapping_is_denied(self):
        # S2-A2: per-key validation is unchanged through a Mapping: a soft
        # limit above the hard limit is denied before any child starts.
        hard = resource.getrlimit(resource.RLIMIT_NPROC)[1]
        if hard == resource.RLIM_INFINITY:
            self.skipTest("RLIMIT_NPROC hard limit is infinite on this host")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker = directory / "executed-marker"
            spec = RunSpec(
                argv=("touch", str(marker)),
                limits=_LimitsMapping({"RLIMIT_NPROC": hard + 1}),
                granted=True,
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertIn("hard", (result.reason or "").lower())
            self.assertFalse(marker.exists(), "rejected spec must never execute")


class TestStrictEnvWithMappingLimits(unittest.TestCase):
    _PROBE_CODE = (
        "import os; print('ISTARI_PARENT_SECRET' in os.environ,"
        " 'PATH' in os.environ)"
    )

    def test_strict_env_scrubs_child_env_with_mapping_limits(self):
        # S2-F2/T1: strict-env scrubbing holds end-to-end on the limits
        # wrapper launch path: with strict_env=True and Mapping limits,
        # the child runs with a scrubbed (empty) environment — the parent
        # secret and PATH are both absent.
        backend = LocalUnprivilegedBackend(strict_env=True)
        spec = RunSpec(
            argv=(sys.executable, "-c", self._PROBE_CODE),
            limits=_LimitsMapping({"RLIMIT_CPU": 7}),
            granted=True,
        )
        with mock.patch.dict(
            os.environ, {"ISTARI_PARENT_SECRET": "istari-parent-secret"}
        ):
            result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "False False")

    def test_non_strict_control_inherits_parent_env_with_mapping_limits(self):
        # S2-F2/T1 control: with strict_env=False the same granted spec
        # with Mapping limits inherits the parent environment (the secret
        # and PATH are both present), proving the scrub above is
        # attributable to strict_env and not to the limits wrapper.
        backend = LocalUnprivilegedBackend(strict_env=False)
        spec = RunSpec(
            argv=(sys.executable, "-c", self._PROBE_CODE),
            limits=_LimitsMapping({"RLIMIT_CPU": 7}),
            granted=True,
        )
        with mock.patch.dict(
            os.environ, {"ISTARI_PARENT_SECRET": "istari-parent-secret"}
        ):
            result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "True True")


if __name__ == "__main__":
    unittest.main()