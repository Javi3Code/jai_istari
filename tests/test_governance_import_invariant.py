"""Governance import invariant (F3 / S4, odd/tasks/istari-followups-wave2.md).

Repository invariant: ``harness/`` never imports ``istari/`` at module level.
The deterministic harness must stay loadable and testable without pulling in
the wizard facade package at import time; function-level imports are outside
the invariant and remain allowed.

This test walks every ``harness/**/*.py`` file, parses it with ``ast``, and
fails on any ``import istari...`` / ``from istari...`` statement appearing
directly in the module body. A self-check guards against a silently broken
walker making the invariant test vacuous.
"""

import ast
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS_DIR = REPO_ROOT / "harness"


def _is_istari_name(name):
    """True for ``istari`` and any ``istari.*`` submodule reference."""
    return name == "istari" or name.startswith("istari.")


def _module_level_istari_imports(tree):
    """Return (lineno, module) for module-level istari imports in ``tree``.

    Only nodes appearing directly in the module body count: imports nested
    inside FunctionDef/AsyncFunctionDef/ClassDef/If/Try bodies are allowed.
    """
    violations = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_istari_name(alias.name):
                    violations.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            if node.module is not None:
                if _is_istari_name(node.module):
                    violations.append((node.lineno, node.module))
            else:
                # Relative import (``from . import istari``): flag any
                # imported name that resolves to an istari submodule.
                for alias in node.names:
                    if _is_istari_name(alias.name):
                        violations.append((node.lineno, alias.name))
    return violations


def _iter_harness_python_files():
    """Every ``*.py`` file under ``harness/``, recursively, sorted."""
    return sorted(HARNESS_DIR.rglob("*.py"))


class TestHarnessNeverImportsIstariAtModuleLevel(unittest.TestCase):
    def test_no_module_level_istari_imports_in_harness(self):
        files = _iter_harness_python_files()
        self.assertTrue(files, "walker found no .py files under harness/")
        for path in files:
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                source = path.read_bytes()
                try:
                    tree = ast.parse(source, filename=str(path))
                except SyntaxError as exc:
                    self.fail(
                        f"{path.relative_to(REPO_ROOT)}: cannot parse "
                        f"({exc.__class__.__name__}: {exc}); the import "
                        "invariant cannot be verified on this file"
                    )
                violations = _module_level_istari_imports(tree)
                if violations:
                    detail = ", ".join(
                        f"line {lineno}: {module}" for lineno, module in violations
                    )
                    self.fail(
                        f"{path.relative_to(REPO_ROOT)} imports istari at "
                        f"module level ({detail}); harness/ must never import "
                        "istari/ at module level (function-level imports are "
                        "allowed)"
                    )

    def test_walker_finds_non_trivial_number_of_files(self):
        files = _iter_harness_python_files()
        self.assertGreater(
            len(files),
            50,
            f"walker found only {len(files)} .py files under harness/; the "
            "invariant test would be vacuously passing",
        )

    def test_detector_flags_module_level_and_allows_nested_imports(self):
        # Synthetic source: the detector must flag module-level istari
        # imports and must not flag nested ones (proves the test is not
        # vacuous and that the nesting rule is implemented as specified).
        violating = ast.parse(
            "import istari\n"
            "import istari.gandalf as gate\n"
            "from istari import radagast\n"
            "from istari.saruman import sbom\n"
        )
        found = _module_level_istari_imports(violating)
        self.assertEqual(
            [(lineno, module) for lineno, module in found],
            [(1, "istari"), (2, "istari.gandalf"), (3, "istari"), (4, "istari.saruman")],
        )

        allowed = ast.parse(
            "def f():\n"
            "    import istari\n"
            "class C:\n"
            "    from istari import x\n"
            "if True:\n"
            "    from istari import y\n"
            "try:\n"
            "    from istari import z\n"
            "except ImportError:\n"
            "    pass\n"
        )
        self.assertEqual(_module_level_istari_imports(allowed), [])

        unrelated = ast.parse(
            "import os\n"
            "from pathlib import Path\n"
            "from harness.gate import security_gate\n"
        )
        self.assertEqual(_module_level_istari_imports(unrelated), [])


if __name__ == "__main__":
    unittest.main()