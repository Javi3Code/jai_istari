"""Tests for the Saruman offline SBOM/verify tooling (istari-pantheon T3).

Every test runs the operator CLI as a subprocess over isolated temporary
directories and asserts the exact observable contract: exit codes, exact
stdout/stderr, manifest determinism, mismatch detection for changed,
missing and extra files, malformed-manifest rejection, tree immutability
under ``verify``, and the absence of any external process spawning.

Nothing here may wire cosign, Syft, SLSA verifiers or GUAC: the SBOM is a
local, stdlib-only, SHA-256 manifest.
"""

import ast
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "istari.saruman.sbom/v1"


def run_cli(*args):
    """Run the Saruman operator CLI in the repo root with an isolated env."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        [sys.executable, "-m", "istari.saruman", *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(ROOT),
        env=env,
    )


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_snapshot(root: Path) -> list[tuple[str, int, str, int]]:
    """Deterministic snapshot of a tree: path, size, sha256 and mtime_ns."""
    snapshot = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(directory) / name
            rel = full.relative_to(root).as_posix()
            st = full.lstat()
            if stat.S_ISREG(st.st_mode):
                snapshot.append(
                    (rel, st.st_size, sha256_of(full), st.st_mtime_ns)
                )
    return sorted(snapshot)


class SarumanTreeTestCase(unittest.TestCase):
    """Base case with an isolated temporary tree and manifest output."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.tree = self.tmp / "tree"
        self.tree.mkdir()
        self.manifest = self.tmp / "manifest.json"

    def write_file(self, rel: str, content: bytes = b"hello") -> Path:
        path = self.tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def build_standard_tree(self):
        self.write_file("a.txt", b"hello\n")
        self.write_file("sub/b.bin", bytes(range(256)))
        self.write_file("sub/deep/c.txt", b"third\n")

    def run_sbom(self, out: Path | None = None):
        return run_cli(
            "sbom", str(self.tree), "--out", str(out or self.manifest)
        )

    def run_verify(self, manifest: Path | None = None, tree: Path | None = None):
        return run_cli(
            "verify",
            str(tree or self.tree),
            "--manifest",
            str(manifest or self.manifest),
        )


class SbomCommandTests(SarumanTreeTestCase):
    def test_sbom_success_writes_manifest_and_reports_count(self):
        self.build_standard_tree()
        result = self.run_sbom()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "sbom ok: 3 files\n")
        self.assertEqual(result.stderr, "")
        self.assertTrue(self.manifest.is_file())
        data = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], SCHEMA)
        self.assertEqual(data["file_count"], 3)
        paths = [entry["path"] for entry in data["files"]]
        self.assertEqual(paths, sorted(paths))
        self.assertEqual(paths, ["a.txt", "sub/b.bin", "sub/deep/c.txt"])
        by_path = {entry["path"]: entry for entry in data["files"]}
        self.assertEqual(by_path["a.txt"]["size"], 6)
        self.assertEqual(by_path["a.txt"]["sha256"], sha256_of(self.tree / "a.txt"))
        self.assertEqual(by_path["sub/b.bin"]["size"], 256)
        self.assertEqual(
            by_path["sub/deep/c.txt"]["sha256"],
            sha256_of(self.tree / "sub/deep/c.txt"),
        )
        for entry in data["files"]:
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")

    def test_manifest_bytes_are_deterministic_across_runs(self):
        self.build_standard_tree()
        first = self.tmp / "manifest-1.json"
        second = self.tmp / "manifest-2.json"
        third = self.tmp / "manifest-3.json"
        for out in (first, second, third):
            result = self.run_sbom(out=out)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(first.read_bytes(), third.read_bytes())

    def test_sbom_excludes_symlinks_and_escaping_paths(self):
        self.write_file("a.txt", b"real\n")
        os.symlink(self.tree / "a.txt", self.tree / "link.txt")
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"outside\n")
        os.symlink(outside, self.tree / "dirlink")
        result = self.run_sbom()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "sbom ok: 1 files\n")
        data = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertEqual(
            [entry["path"] for entry in data["files"]], ["a.txt"]
        )
        # the outside directory is untouched: no manifest leaked into it
        self.assertEqual(
            sorted(p.name for p in outside.iterdir()), ["secret.txt"]
        )

    def test_sbom_refuses_output_inside_the_tree(self):
        self.write_file("a.txt", b"hello\n")
        before = tree_snapshot(self.tree)
        result = self.run_sbom(out=self.tree / "manifest.json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip() != "")
        self.assertEqual(tree_snapshot(self.tree), before)
        self.assertFalse((self.tree / "manifest.json").exists())

    def test_sbom_missing_directory_is_rejected(self):
        result = run_cli(
            "sbom", str(self.tmp / "nope"), "--out", str(self.manifest)
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("nope", result.stderr)
        self.assertFalse(self.manifest.exists())


class VerifyCommandTests(SarumanTreeTestCase):
    def setUp(self):
        super().setUp()
        self.build_standard_tree()
        result = self.run_sbom()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_verify_success(self):
        result = self.run_verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "verify ok: 3 files\n")
        self.assertEqual(result.stderr, "")

    def test_verify_detects_changed_file(self):
        (self.tree / "a.txt").write_bytes(b"tampered\n")
        result = self.run_verify()
        self.assertEqual(result.returncode, 5)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr, "verify failed: 1 mismatched\na.txt\n"
        )

    def test_verify_detects_missing_file(self):
        (self.tree / "sub/b.bin").unlink()
        result = self.run_verify()
        self.assertEqual(result.returncode, 5)
        self.assertEqual(
            result.stderr, "verify failed: 1 mismatched\nsub/b.bin\n"
        )

    def test_verify_detects_extra_file(self):
        self.write_file("new.txt", b"extra\n")
        result = self.run_verify()
        self.assertEqual(result.returncode, 5)
        self.assertEqual(
            result.stderr, "verify failed: 1 mismatched\nnew.txt\n"
        )

    def test_verify_lists_multiple_mismatches_sorted(self):
        (self.tree / "a.txt").write_bytes(b"tampered\n")
        (self.tree / "sub/deep/c.txt").unlink()
        self.write_file("z.txt", b"extra\n")
        result = self.run_verify()
        self.assertEqual(result.returncode, 5)
        self.assertEqual(
            result.stderr,
            "verify failed: 3 mismatched\na.txt\nsub/deep/c.txt\nz.txt\n",
        )

    def test_verify_never_modifies_the_tree(self):
        before = tree_snapshot(self.tree)
        result = self.run_verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "verify ok: 3 files\n")
        self.assertEqual(tree_snapshot(self.tree), before)

    def test_verify_does_not_modify_the_tree_on_mismatch(self):
        (self.tree / "a.txt").write_bytes(b"tampered\n")
        self.write_file("new.txt", b"extra\n")
        before = tree_snapshot(self.tree)
        result = self.run_verify()
        self.assertEqual(result.returncode, 5)
        self.assertEqual(tree_snapshot(self.tree), before)

    def test_malformed_manifest_is_rejected(self):
        self.manifest.write_text("{not json", encoding="utf-8")
        result = self.run_verify()
        self.assertEqual(result.returncode, 2)
        self.assertIn("manifest", result.stderr.lower())
        self.assertEqual(result.stdout, "")

    def test_unknown_schema_manifest_is_rejected(self):
        payload = {
            "schema": "some-other-schema/v9",
            "file_count": 0,
            "files": [],
        }
        self.manifest.write_text(json.dumps(payload), encoding="utf-8")
        result = self.run_verify()
        self.assertEqual(result.returncode, 2)
        self.assertIn("schema", result.stderr.lower())
        self.assertEqual(result.stdout, "")

    def test_manifest_with_bad_entry_shape_is_rejected(self):
        payload = {
            "schema": SCHEMA,
            "file_count": 1,
            "files": [{"path": "a.txt", "size": "nope", "sha256": "z" * 64}],
        }
        self.manifest.write_text(json.dumps(payload), encoding="utf-8")
        result = self.run_verify()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip() != "")

    def test_missing_manifest_file_is_rejected(self):
        result = self.run_verify(manifest=self.tmp / "absent.json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("absent.json", result.stderr)

    def test_verify_missing_directory_is_rejected(self):
        result = self.run_verify(tree=self.tmp / "nope")
        self.assertEqual(result.returncode, 2)
        self.assertIn("nope", result.stderr)


class SbomTraversalFailureTests(SarumanTreeTestCase):
    def test_unreadable_directory_refuses_build_and_verify(self):
        self.write_file("a.txt", b"hello\n")
        self.assertEqual(self.run_sbom().returncode, 0)
        locked = self.tree / "locked"
        locked.mkdir()
        (locked / "hidden.txt").write_bytes(b"hidden\n")
        locked.chmod(0o000)
        try:
            again = self.run_sbom(out=self.tmp / "again.json")
            self.assertEqual(again.returncode, 2)
            self.assertIn("sbom error", again.stderr)
            self.assertNotIn("sbom ok", again.stdout)
            self.assertFalse((self.tmp / "again.json").exists())
            verified = self.run_verify()
            self.assertEqual(verified.returncode, 2)
            self.assertIn("verify error", verified.stderr)
            self.assertNotIn("verify ok", verified.stdout)
        finally:
            locked.chmod(0o700)

    def test_raising_lstat_refuses_with_sbom_error(self):
        from istari.saruman import sbom as sbom_module

        self.write_file("x.txt", b"data\n")
        manifest = sbom_module.build_sbom(self.tree)

        def fake_lstat(*args, **kwargs):
            raise PermissionError(13, "Permission denied")

        with mock.patch.object(sbom_module.os, "lstat", fake_lstat):
            with self.assertRaises(sbom_module.SbomError):
                sbom_module.build_sbom(self.tree)
            with self.assertRaises(sbom_module.SbomError):
                sbom_module.verify_root(self.tree, manifest)


class NoExternalProcessTests(unittest.TestCase):
    FORBIDDEN_IMPORTS = {
        "subprocess",
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "telnetlib",
    }

    def test_sbom_modules_import_no_process_or_network_modules(self):
        for rel in ("istari/saruman/sbom.py", "istari/saruman/__main__.py"):
            source = (ROOT / rel).read_text(encoding="utf-8")
            tree = ast.parse(source)
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(
                        alias.name.split(".")[0] for alias in node.names
                    )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertFalse(
                imported & self.FORBIDDEN_IMPORTS,
                f"{rel} must not import process/network modules: {imported}",
            )

    def test_describe_reports_no_external_tools_wired(self):
        from istari.saruman.sbom import describe

        info = describe()
        self.assertEqual(info["status"], "implemented")
        self.assertEqual(info["wired_tools"], [])
        joined = " ".join(info["notes"]).lower()
        for tool in ("cosign", "syft", "guac", "slsa"):
            self.assertIn(tool, joined)
        self.assertIn("sha-256", joined)

    def test_describe_states_scope_limitation(self):
        # S5 (audit H5): describe() must state honestly that the SBOM is a
        # deterministic SHA-256 file manifest, not a component/dependency
        # SBOM, and not a CycloneDX or SPDX substitute.
        from istari.saruman.sbom import describe

        info = describe()
        joined = " ".join(info["notes"]).lower()
        self.assertIn("file manifest", joined)
        self.assertIn("not a component or dependency sbom", joined)
        self.assertIn("cyclonedx", joined)
        self.assertIn("spdx", joined)


class PublicApiTests(unittest.TestCase):
    def test_package_exports_sbom_names(self):
        from istari import saruman

        for name in (
            "SBOM_SCHEMA",
            "SbomError",
            "build_sbom",
            "describe_sbom",
            "load_manifest",
            "verify_root",
            "write_manifest",
        ):
            self.assertIn(name, saruman.__all__, f"missing export {name}")
            self.assertTrue(hasattr(saruman, name))

    def test_build_and_verify_roundtrip_in_process(self):
        from istari.saruman import SbomError, build_sbom, load_manifest, verify_root

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            root.mkdir()
            (root / "x.txt").write_bytes(b"data\n")
            manifest = build_sbom(root)
            self.assertEqual(manifest["file_count"], 1)
            self.assertEqual(
                manifest["files"][0]["sha256"],
                hashlib.sha256(b"data\n").hexdigest(),
            )
            self.assertEqual(verify_root(root, manifest), [])
            (root / "x.txt").write_bytes(b"changed\n")
            self.assertEqual(verify_root(root, manifest), ["x.txt"])
            with self.assertRaises(SbomError):
                load_manifest(Path(tmp) / "absent.json")


if __name__ == "__main__":
    unittest.main()