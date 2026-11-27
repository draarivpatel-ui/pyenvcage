"""CLI, package surface, workflow, typing, and repository hygiene tests."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import MappingProxyType

import pyenvcage
from pyenvcage import CODE, ERROR_CODES, EnvCageError
from pyenvcage.cli import build_parser, main

REPO_ROOT = Path(__file__).resolve().parents[1]


def run_cli(args):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        status = main(args)
    return status, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def test_success_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("PORT=8080\nDEBUG=true\n", encoding="utf-8")
            status, stdout, stderr = run_cli(["check", str(path)])
        self.assertEqual(0, status)
        report = json.loads(stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(2, report["entries"])
        self.assertEqual(["DEBUG", "PORT"], report["keys"])
        self.assertEqual("", stderr)
        self.assertNotIn("8080", stdout)

    def test_lint_alias_success_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("A=1\n", encoding="utf-8")
            status, stdout, stderr = run_cli(["lint", str(path), "--no-keys"])
        self.assertEqual(0, status)
        self.assertTrue(json.loads(stdout)["ok"])
        self.assertEqual("", stderr)

    def test_no_keys_success_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("SECRET_VALUE=hidden\n", encoding="utf-8")
            status, stdout, _stderr = run_cli(["check", str(path), "--no-keys"])
        self.assertEqual(0, status)
        report = json.loads(stdout)
        self.assertEqual([], report["keys"])
        self.assertNotIn("hidden", stdout)

    def test_invalid_file_reports_code_without_value(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("A=secret-one\nA=secret-two\n", encoding="utf-8")
            status, stdout, stderr = run_cli(["check", str(path)])
        self.assertEqual(3, status)
        self.assertEqual("", stdout)
        self.assertIn("ERR_ENVCAGE_DUPLICATE_KEY", stderr)
        self.assertIn('"key": "A"', stderr)
        self.assertNotIn("secret-one", stderr)
        self.assertNotIn("secret-two", stderr)

    def test_missing_file_is_error(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / "missing")
            status, _stdout, stderr = run_cli(["check", missing])
        self.assertEqual(3, status)
        self.assertIn("ERR_ENVCAGE_FILE", stderr)

    def test_optional_missing_file_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / "missing")
            status, stdout, _stderr = run_cli(["check", missing, "--optional"])
        self.assertEqual(0, status)
        self.assertEqual(0, json.loads(stdout)["entries"])

    def test_on_duplicate_last(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("A=1\nA=2\n", encoding="utf-8")
            status, stdout, _stderr = run_cli(["check", str(path), "--on-duplicate", "last"])
        self.assertEqual(0, status)
        self.assertEqual(1, json.loads(stdout)["entries"])

    def test_limit_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("A=123456\n", encoding="utf-8")
            status, _stdout, stderr = run_cli(["check", str(path), "--max-bytes", "5"])
        self.assertEqual(3, status)
        self.assertIn("ERR_ENVCAGE_LIMIT_EXCEEDED", stderr)

    def test_unicode_digits_in_numeric_limit_are_rejected(self):
        stderr_capture = io.StringIO()
        with redirect_stderr(stderr_capture):
            with self.assertRaises(SystemExit) as caught:
                main(["check", ".env", "--max-bytes", "١٢"])
        self.assertEqual(2, caught.exception.code)
        self.assertIn("ASCII decimal integer", stderr_capture.getvalue())

    def test_parser_builds(self):
        parser = build_parser()
        self.assertEqual("pyenvcage", parser.prog)

    def test_no_command_returns_usage_error(self):
        _status, _stdout, stderr = run_cli([])
        # main prints usage and returns 2
        self.assertIn("usage:", stderr)

    def test_no_command_status(self):
        status, _stdout, _stderr = run_cli([])
        self.assertEqual(2, status)

    def test_module_invocation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("A=1\n", encoding="utf-8")
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT / "src")
            completed = subprocess.run(
                [sys.executable, "-m", "pyenvcage", "check", str(path), "--no-keys"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
        self.assertEqual(0, completed.returncode)
        self.assertNotIn("1", json.loads(completed.stdout)["keys"])
        self.assertEqual("", completed.stderr)


class PackageSurfaceTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual("1.0.0", pyenvcage.__version__)

    def test_required_exports_exist(self):
        for name in (
            "define_env",
            "redact",
            "redact_string",
            "redact_object",
            "safe_snapshot",
            "parse_dotenv",
            "load_env_file",
            "SecretStr",
            "EnvConfig",
            "EnvCageError",
            "Validator",
            "t",
        ):
            self.assertIn(name, pyenvcage.__all__)
            self.assertTrue(hasattr(pyenvcage, name))

    def test_error_codes_are_unique_uppercase_strings(self):
        self.assertEqual(len(ERROR_CODES), len(set(ERROR_CODES)))
        for code in ERROR_CODES:
            self.assertRegex(code, r"^ERR_ENVCAGE_[A-Z0-9_]+$")

    def test_code_mapping_matches_error_codes(self):
        self.assertIsInstance(CODE, MappingProxyType)
        self.assertEqual(set(ERROR_CODES), set(CODE.values()))

    def test_py_typed_marker_exists(self):
        self.assertTrue((REPO_ROOT / "src" / "pyenvcage" / "py.typed").is_file())

    def test_pyproject_zero_dependencies(self):
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)
        self.assertIn('name = "pyenvcage"', text)
        self.assertIn('version = "1.0.0"', text)
        self.assertIn('requires-python = ">=3.9"', text)

    def test_pyproject_python_classifiers(self):
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"Programming Language :: Python :: ' + version + '"', text)

    def test_package_data_includes_py_typed(self):
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('pyenvcage = ["py.typed"]', text)

    def test_main_module_is_small_safe_entrypoint(self):
        text = (REPO_ROOT / "src" / "pyenvcage" / "__main__.py").read_text(encoding="utf-8")
        self.assertIn("sys.exit(main())", text)


class WorkflowAndDocsTests(unittest.TestCase):
    def test_ci_uses_ubuntu_2404(self):
        text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-24.04", text)

    def test_ci_python_matrix(self):
        text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"' + version + '"', text)

    def test_ci_permissions_read_only(self):
        text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("permissions: {}", text)
        self.assertIn("permissions:\n      contents: read", text)

    def test_ci_runs_cli_smoke_test(self):
        text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("CLI smoke test", text)
        self.assertIn("python3 -m pyenvcage check", text)
        self.assertIn("CLI smoke output leaked a dotenv value", text)

    def test_ci_builds_and_verifies_distributions(self):
        text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("python3 -m build", text)
        self.assertIn("Verify clean distributions", text)
        self.assertIn("pyenvcage/py.typed", text)
        self.assertIn("source distribution is missing py.typed", text)

    def test_publish_uses_oidc(self):
        text = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("id-token: write", text)
        self.assertIn("pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086", text)

    def test_publish_has_no_password_or_token_literal(self):
        text = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8").lower()
        self.assertNotIn("password", text)
        self.assertNotIn("pypi_token", text)

    def test_issue_templates_exist(self):
        self.assertTrue((REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").is_file())
        self.assertTrue((REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "feature_request.md").is_file())

    def test_pull_request_template_exists(self):
        self.assertTrue((REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").is_file())

    def test_license_is_mit(self):
        text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", text)
        self.assertIn("Permission is hereby granted", text)

    def test_security_policy_exists(self):
        text = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("Reporting a vulnerability", text)
        self.assertIn("Out of scope", text)

    def test_contributing_security_invariants_exist(self):
        text = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)
        self.assertIn("Never evaluate dotenv values", text)

    def test_good_first_issues_has_ten_items(self):
        text = (REPO_ROOT / "docs" / "good-first-issues.md").read_text(encoding="utf-8")
        items = re.findall(r"^\d+\. \*\*", text, flags=re.MULTILINE)
        self.assertEqual(10, len(items))

    def test_readme_documents_limitations(self):
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Non-goals and limitations", text)
        self.assertIn("Redaction is defense in depth", text)
        self.assertIn("not SSRF protection", text)

    def test_readme_does_not_claim_pypi_release_is_live(self):
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("PyPI release is pending", text)
        self.assertIn("git+https://github.com/draarivpatel-ui/pyenvcage.git", text)
        self.assertNotIn("python3 -m pip install pyenvcage\n", text)


class RepoHygieneTests(unittest.TestCase):
    def visible_repo_files(self):
        output = []
        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [item for item in dirs if item not in (".git", "__pycache__", ".pytest_cache")]
            for filename in files:
                if filename.endswith((".pyc", ".pyo")) or filename == ".DS_Store":
                    continue
                output.append(Path(root) / filename)
        return output

    def test_zero_em_or_en_dashes_in_text_files(self):
        bad = []
        for path in self.visible_repo_files():
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if "\u2014" in text or "\u2013" in text:
                bad.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual([], bad)

    def test_zero_local_paths_in_repo_files(self):
        users_prefix = "/" + "Users" + "/"
        home_prefix = "/" + "home" + "/"
        bad = []
        for path in self.visible_repo_files():
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if users_prefix in text or home_prefix in text:
                bad.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual([], bad)

    def test_zero_private_email_addresses(self):
        first = "someone" + "@" + "gmail" + ".com"
        second = "handle-redacted286" + "@" + "gmail" + ".com"
        bad = []
        for path in self.visible_repo_files():
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if first in text or second in text:
                bad.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual([], bad)

    def test_gitignore_covers_pycache_and_build_output(self):
        text = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        for entry in ("__pycache__/", "*.py[cod]", "build/", "dist/", "*.egg-info/"):
            self.assertIn(entry, text)

    def test_gitattributes_enforces_lf(self):
        text = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("* text=auto eol=lf", text)

    def test_no_crlf_in_repo_files(self):
        bad = []
        for path in self.visible_repo_files():
            data = path.read_bytes()
            if b"\r\n" in data or b"\r" in data:
                bad.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual([], bad)

    def test_no_test_count_placeholder(self):
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("TEST_COUNT_PLACEHOLDER", text)

    def test_readme_test_count_matches_live_unittest_count(self):
        suite = unittest.TestLoader().discover(str(REPO_ROOT / "tests"))
        live_count = suite.countTestCases()
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        contains = re.search(r"contains (\d+) real tests", text)
        passed = re.search(r"All (\d+) tests passed", text)
        self.assertIsNotNone(contains)
        self.assertIsNotNone(passed)
        self.assertEqual(live_count, int(contains.group(1)))
        self.assertEqual(live_count, int(passed.group(1)))

    def test_git_tracks_no_pycache_when_git_metadata_exists(self):
        if not (REPO_ROOT / ".git").exists():
            self.skipTest("git index is not initialized yet")
        completed = subprocess.run(
            ["git", "ls-files"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        names = completed.stdout.splitlines()
        self.assertFalse(any("__pycache__" in name.split("/") for name in names))
        self.assertFalse(any(name.endswith((".pyc", ".pyo")) for name in names))

    def test_no_vendor_prefixed_placeholder_secrets(self):
        forbidden = tuple(left + right for left, right in (("ts", "key-"), ("s", "k-"), ("gh", "p_"), ("github_", "pat_"), ("AK", "IA"), ("x", "ox"), ("gs", "k_"), ("nv", "api-"), ("tv", "ly-"), ("AI", "za")))
        bad = []
        for path in self.visible_repo_files():
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for prefix in forbidden:
                if prefix in text:
                    bad.append(str(path.relative_to(REPO_ROOT)) + ":" + prefix)
        self.assertEqual([], bad)


if __name__ == "__main__":
    unittest.main()
