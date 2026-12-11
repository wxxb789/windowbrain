"""Regression tests for lockfile/mirror hygiene and gitleaks secret scanning."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import check as check_runner  # noqa: E402
from lib import hygiene, proc as proc_lib  # noqa: E402


def _init_git_repo(root: Path) -> None:
    for argv in (
        ["git", "init", "-q"],
        ["git", "config", "core.autocrlf", "false"],
    ):
        outcome = proc_lib.run_cmd(argv, cwd=root)
        if outcome.returncode != 0:
            raise AssertionError(f"git setup failed: {outcome.stderr}")


class HygieneTests(unittest.TestCase):
    def test_lockfile_hygiene_passes_on_live_repo(self) -> None:
        result = check_runner._check_lockfile_hygiene(REPO_ROOT)
        self.assertEqual(result.status, "PASS", result.detail)

    def test_lockfile_hygiene_rejects_corporate_mirror_and_sha1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            # Build mirror hostnames dynamically so this test file itself stays clean
            # under lockfile-hygiene without a blanket .harness/tests/ exemption.
            azure_host = "dev." + "azure.com"
            vs_host = "visualstudio" + ".com"
            ms_host = "microsoft" + ".io"
            proxy_host = "package" + "feedproxy"
            (root / "README.md").write_text(
                f"mirror1: https://pkgs.{azure_host}/org/_packaging/feed\n"
                f"mirror2: https://org.{vs_host}/_packaging/feed\n"
                f"mirror3: https://feed.{ms_host}/simple\n"
                f"mirror4: https://{proxy_host}.internal/npm\n",
                encoding="utf-8",
                newline="\n",
            )
            (root / ".harness" / "tests").mkdir(parents=True)
            (root / ".harness" / "tests" / "leaked_mirror.py").write_text(
                f"URL = 'https://{azure_host}/internal'\n",
                encoding="utf-8",
                newline="\n",
            )
            (root / "pnpm-lock.yaml").write_text(
                "integrity: sha1-tbcaJaTRavokglkt36YvzMYLx9E=\n",
                encoding="utf-8",
                newline="\n",
            )
            proc_lib.run_cmd(["git", "add", "-A"], cwd=root)

            failed = check_runner._check_lockfile_hygiene(root)
        self.assertEqual(failed.status, "FAIL")
        joined = "\n".join(failed.lines)
        self.assertIn(azure_host, joined)
        self.assertIn(vs_host, joined)
        self.assertIn(ms_host, joined)
        self.assertIn(proxy_host, joined)
        self.assertIn(".harness/tests/leaked_mirror.py:1:", joined)
        self.assertIn("banned sha1- integrity entry", joined)

    def test_lockfile_hygiene_allows_sha1_mention_in_prose_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            (root / "doc.md").write_text(
                "Ban `sha1-` integrity hashes in lockfiles.\n",
                encoding="utf-8",
                newline="\n",
            )
            proc_lib.run_cmd(["git", "add", "-A"], cwd=root)
            passed = check_runner._check_lockfile_hygiene(root)
        self.assertEqual(passed.status, "PASS", passed.detail)

    def test_lockfile_hygiene_fails_closed_on_empty_tree(self) -> None:
        with mock.patch.object(hygiene, "working_tree_files", return_value=([], None)):
            result = check_runner._check_lockfile_hygiene(REPO_ROOT)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("0 files", result.detail)


class GitleaksTests(unittest.TestCase):
    def test_missing_gitleaks_config_fails_closed_with_setup_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = hygiene.run_gitleaks(Path(tmp), check_runner.CheckResult, ci=False)
        self.assertEqual(result.status, "FAIL")
        self.assertTrue(result.setup_error)
        self.assertIn("missing committed gitleaks config", result.detail)

    def test_missing_gitleaks_binary_skips_locally_and_fails_in_ci(self) -> None:
        with mock.patch.object(hygiene, "resolve_executable", return_value=None):
            local_res = hygiene.run_gitleaks(
                REPO_ROOT, check_runner.CheckResult, ci=False
            )
            ci_res = hygiene.run_gitleaks(REPO_ROOT, check_runner.CheckResult, ci=True)
        self.assertEqual(local_res.status, "SKIP")
        self.assertIn("gitleaks not found", local_res.detail)
        self.assertEqual(ci_res.status, "FAIL")
        self.assertIn("CI=true requires", ci_res.detail)

    def test_gitleaks_live_and_must_fail_fixture(self) -> None:
        if shutil.which("gitleaks") is None:
            self.skipTest("gitleaks binary not installed locally")

        live = check_runner._check_gitleaks(REPO_ROOT)
        self.assertEqual(live.status, "PASS", f"{live.detail}\n{live.lines}")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            shutil.copy2(REPO_ROOT / ".gitleaks.toml", root / ".gitleaks.toml")
            # Build a realistic synthetic GitHub PAT at runtime so this test file
            # itself never embeds a literal token string.
            fake_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            (root / "leaked.md").write_text(
                f"token = {fake_pat}\n",
                encoding="utf-8",
                newline="\n",
            )
            failed = hygiene.run_gitleaks(root, check_runner.CheckResult, ci=True)
        self.assertEqual(failed.status, "FAIL")
        self.assertIn("leak(s) found", failed.detail)
        self.assertTrue(
            any("leaked.md:1:" in line for line in failed.lines),
            f"expected leaked.md finding: {failed.lines}",
        )


if __name__ == "__main__":
    unittest.main()
