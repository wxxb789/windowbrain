"""Regression tests for .harness/check.py.

Run with:
    uv run --script .harness/check.py
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import check as check_runner  # noqa: E402  # pyright: ignore[reportImplicitRelativeImport]
from lib import proc as proc_lib  # noqa: E402


def _capture_main(
    argv: list[str],
    *,
    checks: tuple[check_runner.CheckSpec, ...] | None = None,
    root: Path = REPO_ROOT,
) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        if checks is None:
            rc = check_runner.main(argv, root=root)
        else:
            rc = check_runner.main(argv, checks=checks, root=root)
    return rc, stdout.getvalue(), stderr.getvalue()


class CheckRunnerTests(unittest.TestCase):
    def test_repo_root_resolution_is_cwd_independent(self) -> None:
        self.assertEqual(check_runner.REPO_ROOT, REPO_ROOT)
        self.assertEqual(check_runner.HARNESS_DIR, HARNESS_DIR)
        script = HARNESS_DIR / "check.py"
        creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0

        for cwd in (tempfile.gettempdir(), REPO_ROOT / "checks"):
            with self.subTest(cwd=cwd):
                run = subprocess.run(
                    [sys.executable, str(script), "--list", "--json"],
                    cwd=cwd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    creationflags=creationflags,
                    timeout=120,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                payload = json.loads(run.stdout)
                self.assertEqual(
                    [entry["id"] for entry in payload["checks"]],
                    ["validate-index", "self-test", "eol", "lockfile-hygiene", "gitleaks"],
                )

        # Execute a real check from $TEMP so __file__ root resolution proves end-to-end.
        real_run = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; sys.path.insert(0, sys.argv[1]); import check; "
                    "eol = next(c for c in check.DEFAULT_CHECKS if c.id == 'eol'); "
                    "raise SystemExit(check.main(['--json'], checks=(eol,)))"
                ),
                str(HARNESS_DIR),
            ],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            creationflags=creationflags,
            timeout=180,
        )
        self.assertEqual(real_run.returncode, 0, real_run.stderr)
        real_payload = json.loads(real_run.stdout)
        self.assertTrue(real_payload["ok"])
        self.assertEqual(real_payload["checks"][0]["id"], "eol")
        self.assertEqual(real_payload["checks"][0]["status"], "PASS")
        self.assertIn("LF-clean", real_payload["checks"][0]["detail"])

    def test_list_human_and_group_filter(self) -> None:
        rc, out, err = _capture_main(["--list"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        lines = [line for line in out.strip().splitlines() if line]
        self.assertEqual(len(lines), 5)
        self.assertTrue(lines[0].startswith("validate-index\tcore\trequired\t"))
        self.assertEqual(lines[1].split("\t")[0], "self-test")
        self.assertEqual(lines[2].split("\t")[0], "eol")
        self.assertEqual(lines[3].split("\t")[0], "lockfile-hygiene")
        self.assertTrue(lines[4].startswith("gitleaks\tcore\toptional\t"))

        rc_group, group_out, _ = _capture_main(["--list", "--group", "core"])
        self.assertEqual(rc_group, 0)
        self.assertEqual(group_out, out)

    def test_json_schema_partial_and_human_verdict(self) -> None:
        specs = (
            check_runner.CheckSpec(
                "fast",
                "Fast check",
                "core",
                lambda _r: check_runner.CheckResult("PASS", "ok"),
            ),
            check_runner.CheckSpec(
                "opt-skip",
                "Optional skipped",
                "core",
                lambda _r: check_runner.CheckResult("SKIP", "tool absent"),
                required=False,
            ),
        )
        rc, out, err = _capture_main(["--json"], checks=specs)
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["schema_version"], 1)
        self.assertTrue(data["ok"])
        self.assertEqual(data["partial"], ["opt-skip"])
        self.assertEqual([entry["id"] for entry in data["checks"]], ["fast", "opt-skip"])
        for entry in data["checks"]:
            self.assertEqual(set(entry.keys()), {"id", "status", "detail", "ms"})
            self.assertIsInstance(entry["ms"], int)

        rc_human, human, _ = _capture_main([], checks=specs)
        self.assertEqual(rc_human, 0)
        self.assertIn("GATE: PASS (partial: opt-skip)", human)
        self.assertIn("Timing (slowest first):", human)

    def test_bad_invocations_exit_2_without_running(self) -> None:
        ran = False

        def boom(_root: Path) -> check_runner.CheckResult:
            nonlocal ran
            ran = True
            return check_runner.CheckResult("PASS", "should not run")

        specs = (check_runner.CheckSpec("only", "Only", "core", boom),)
        for argv in (["--group", "missing"], ["--bogus"], ["--group"]):
            with self.subTest(argv=argv):
                rc, out, err = _capture_main(argv, checks=specs)
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("usage: check.py", err)
        self.assertFalse(ran)

    def test_required_skip_rewrites_to_fail(self) -> None:
        specs = (
            check_runner.CheckSpec(
                "req-skip",
                "Required skipped check",
                "core",
                lambda _r: check_runner.CheckResult("SKIP", "missing binary"),
                required=True,
            ),
        )
        rc, out, _ = _capture_main(["--json"], checks=specs)
        self.assertEqual(rc, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["checks"][0]["status"], "FAIL")
        self.assertIn("required check returned SKIP", data["checks"][0]["detail"])

    def test_zero_executed_checks_fail_closed(self) -> None:
        rc, out, _ = _capture_main([], checks=())
        self.assertEqual(rc, 1)
        self.assertIn("GATE: FAIL (no checks executed)", out)

        rc_json, out_json, _ = _capture_main(["--json"], checks=())
        self.assertEqual(rc_json, 1)
        data = json.loads(out_json)
        self.assertEqual(data["schema_version"], 1)
        self.assertFalse(data["ok"])
        self.assertEqual(data["checks"], [])

    def test_all_optional_skipped_or_boundary_fails_empty_instrument(self) -> None:
        specs = (
            check_runner.CheckSpec(
                "opt-a",
                "Optional skip",
                "core",
                lambda _r: check_runner.CheckResult("SKIP", "missing tool"),
                required=False,
            ),
            check_runner.CheckSpec(
                "opt-b",
                "Optional boundary",
                "core",
                lambda _r: check_runner.CheckResult("BOUNDARY", "wrong OS"),
                required=False,
            ),
        )
        rc, human, _ = _capture_main([], checks=specs)
        self.assertEqual(rc, 1)
        self.assertIn("GATE: FAIL (no checks executed)", human)

        rc_json, out_json, _ = _capture_main(["--json"], checks=specs)
        self.assertEqual(rc_json, 1)
        data = json.loads(out_json)
        self.assertFalse(data["ok"])
        self.assertEqual(data["partial"], ["opt-a", "opt-b"])

    def test_validate_index_check_fails_on_empty_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = root / ".harness"
            harness.mkdir(parents=True)
            shutil.copy2(HARNESS_DIR / "validate_index.py", harness / "validate_index.py")
            result = check_runner._check_validate_index(root)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("missing 'checks' directory", "\n".join(result.lines))
        self.assertIn("error(s) under", result.detail)

    def test_validate_index_requires_validator_under_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = check_runner._check_validate_index(Path(tmp))
        self.assertEqual(result.status, "FAIL")
        self.assertIn("missing validator", result.detail)

    def test_validate_index_setup_error_propagates_exit_2(self) -> None:
        with mock.patch.object(check_runner.sys, "version_info", (3, 10, 0)):
            result = check_runner._check_validate_index(REPO_ROOT)
        self.assertTrue(result.setup_error)
        self.assertEqual(result.status, "FAIL")

        spec = check_runner.CheckSpec(
            "validate-index", "Validator", "core", lambda _r: result
        )
        rc, out, _ = _capture_main(["--json"], checks=(spec,))
        self.assertEqual(rc, 2)
        self.assertFalse(json.loads(out)["ok"])

    def test_self_test_check_catches_failing_test_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests_dir = root / ".harness" / "tests"
            tests_dir.mkdir(parents=True)
            (tests_dir / "test_passing.py").write_text(
                "import unittest\n\n"
                "class Passing(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
                newline="\n",
            )
            passed = check_runner._check_self_test(root)
            self.assertEqual(passed.status, "PASS", passed.detail)
            self.assertIn("Ran ", passed.detail)

            (tests_dir / "test_failing.py").write_text(
                "import unittest\n\n"
                "class Failing(unittest.TestCase):\n"
                "    def test_boom(self):\n"
                "        self.fail('boom')\n",
                encoding="utf-8",
                newline="\n",
            )
            failed = check_runner._check_self_test(root)
        self.assertEqual(failed.status, "FAIL")
        self.assertIn("exit 1", failed.detail)
        self.assertTrue(
            any("boom" in line for line in failed.lines),
            f"failure output must name the failing assertion: {failed.lines}",
        )

    def test_self_test_check_rejects_empty_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".harness" / "tests").mkdir(parents=True)
            result = check_runner._check_self_test(root)
        self.assertEqual(result.status, "FAIL")
        evidence = result.detail + "\n" + "\n".join(result.lines)
        self.assertIn("0 tests", evidence)

    def test_self_test_check_rejects_missing_test_count_summary(self) -> None:
        with mock.patch.object(
            check_runner, "_run_cmd", return_value=check_runner.CmdOutcome(0, "", "")
        ):
            result = check_runner._check_self_test(REPO_ROOT)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("no test-count summary", result.detail)

    def test_self_test_single_worker_runs_all_files_and_aggregates_failures(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests_dir = root / ".harness" / "tests"
            tests_dir.mkdir(parents=True)
            for idx in range(3):
                (tests_dir / f"test_mod_{idx}.py").write_text(
                    "import unittest\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_ok(self):\n"
                    "        self.assertTrue(True)\n",
                    encoding="utf-8",
                    newline="\n",
                )
            with mock.patch.object(check_runner.os, "cpu_count", return_value=1):
                passed = check_runner._check_self_test(root)
            self.assertEqual(passed.status, "PASS", passed.detail)
            self.assertEqual(passed.detail, "Ran 3 tests across 3 file(s)")

            # First file returns empty-instrument, second fails, third passes:
            # all files must execute and both failures must surface together.
            outcomes = {
                "test_mod_0.py": check_runner.CmdOutcome(0, "", ""),
                "test_mod_1.py": check_runner.CmdOutcome(1, "", "FAIL: boom_second"),
                "test_mod_2.py": check_runner.CmdOutcome(0, "", "Ran 1 test in 0.01s\nOK"),
            }
            seen: list[str] = []

            def fake_run_cmd(argv: list[str], cwd: Path, **kwargs: object) -> check_runner.CmdOutcome:
                name = argv[-1]
                seen.append(name)
                return outcomes[name]

            with (
                mock.patch.object(check_runner.os, "cpu_count", return_value=1),
                mock.patch.object(check_runner, "_run_cmd", side_effect=fake_run_cmd),
            ):
                failed = check_runner._check_self_test(root)
        self.assertEqual(seen, ["test_mod_0.py", "test_mod_1.py", "test_mod_2.py"])
        self.assertEqual(failed.status, "FAIL")
        self.assertIn("test_mod_0.py: unittest reported no test-count summary", failed.detail)
        self.assertIn("test_mod_1.py: exit 1", failed.detail)
        self.assertTrue(any("boom_second" in line for line in failed.lines), failed.lines)

    def test_eol_check_flags_crlf_tracked_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for argv in (
                ["git", "init", "-q"],
                ["git", "config", "core.autocrlf", "false"],
                ["git", "config", "core.safecrlf", "false"],
            ):
                outcome = check_runner._run_cmd(argv, cwd=root)
                self.assertEqual(outcome.returncode, 0, outcome.stderr)
            (root / "good.md").write_bytes(b"line one\nline two\n")
            (root / "bad.md").write_bytes(b"line one\r\nline two\r\n")
            added = check_runner._run_cmd(["git", "add", "-A"], cwd=root)
            self.assertEqual(added.returncode, 0, added.stderr)

            failed = check_runner._check_eol(root)
            self.assertEqual(failed.status, "FAIL")
            self.assertIn("non-LF index EOL", failed.detail)
            self.assertTrue(
                any("bad.md:1: tracked with i/" in line for line in failed.lines),
                f"offender must be named: {failed.lines}",
            )
            self.assertFalse(any("good.md" in line for line in failed.lines))

            (root / "bad.md").unlink()
            removed = check_runner._run_cmd(["git", "add", "-A"], cwd=root)
            self.assertEqual(removed.returncode, 0, removed.stderr)
            passed = check_runner._check_eol(root)
        self.assertEqual(passed.status, "PASS", passed.detail)
        self.assertIn("LF-clean", passed.detail)

    def test_eol_parser_flags_crlf_and_mixed_and_ignores_lf(self) -> None:
        sample = (
            "i/lf    w/lf    attr/text=auto eol=lf\tAGENTS.md\n"
            "i/crlf  w/crlf  attr/\tbad/crlf.py\n"
            "i/mixed w/mixed attr/\tbad/mixed.md\n"
            "i/-text w/-text attr/\tassets/logo.png\n"
        )
        self.assertEqual(
            check_runner._parse_non_lf_paths(sample),
            [("bad/crlf.py", "i/crlf"), ("bad/mixed.md", "i/mixed")],
        )

    def test_eol_check_fails_closed_on_zero_tracked_files(self) -> None:
        empty_outcome = check_runner.CmdOutcome(0, "", "")
        with mock.patch.object(check_runner, "_run_cmd", return_value=empty_outcome):
            result = check_runner._check_eol(REPO_ROOT)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("0 tracked files", result.detail)

    def test_eol_check_passes_against_live_repository(self) -> None:
        result = check_runner._check_eol(REPO_ROOT)
        self.assertEqual(result.status, "PASS", result.detail)
        self.assertIn("LF-clean", result.detail)

    def test_subprocess_timeout_enforces_deadline_and_keeps_reason(self) -> None:
        outcome = check_runner._run_cmd(
            [
                sys.executable,
                "-c",
                "import time; print('child stdout noise', flush=True); time.sleep(30)",
            ],
            cwd=REPO_ROOT,
            timeout=0.3,
        )
        self.assertFalse(outcome.setup_error)
        self.assertTrue(outcome.timed_out)
        self.assertEqual(outcome.returncode, -1)
        self.assertIn("command timed out", outcome.timeout_detail)
        self.assertIn("child stdout noise", outcome.stdout)
        lines = check_runner._failure_lines(outcome, tail=True)
        self.assertEqual(lines[0], outcome.timeout_detail)
        self.assertIn("child stdout noise", lines)

    def test_windows_batch_shim_is_refused_with_setup_error(self) -> None:
        with (
            mock.patch.object(proc_lib.sys, "platform", "win32"),
            mock.patch.object(
                proc_lib,
                "resolve_executable",
                return_value=r"C:\Program Files\Tool\shim.cmd",
            ),
        ):
            outcome = proc_lib.run_cmd(["shim", "--version"], cwd=REPO_ROOT)
        self.assertTrue(outcome.setup_error)
        self.assertIsNone(outcome.returncode)
        self.assertIn("refusing Windows batch shim", outcome.stderr)

    def test_wait_polls_in_bounded_slices_and_kills_tree_on_keyboard_interrupt(
        self,
    ) -> None:
        fake_proc = mock.MagicMock()
        seen_slices: list[float] = []

        def wait_side_effect(*, timeout: float) -> int:
            seen_slices.append(timeout)
            if len(seen_slices) == 1:
                raise subprocess.TimeoutExpired(["python"], timeout)
            raise KeyboardInterrupt()

        fake_proc.wait.side_effect = wait_side_effect
        with (
            mock.patch.object(proc_lib.subprocess, "Popen", return_value=fake_proc),
            mock.patch.object(proc_lib, "terminate_process_tree") as kill_tree,
        ):
            with self.assertRaises(KeyboardInterrupt):
                proc_lib.run_cmd([sys.executable, "-V"], cwd=REPO_ROOT, timeout=300.0)
        self.assertEqual(len(seen_slices), 2)
        self.assertTrue(
            all(
                0 < item <= proc_lib.WAIT_POLL_INTERVAL_SECS
                for item in seen_slices
            ),
            f"wait slices must be bounded for Ctrl-C delivery: {seen_slices}",
        )
        kill_tree.assert_called_once_with(fake_proc)

    def test_unreadable_capture_fails_closed_with_exit_2(self) -> None:
        with mock.patch.object(
            proc_lib,
            "read_temp_output",
            side_effect=OSError("capture file unreadable"),
        ):
            outcome = proc_lib.run_cmd([sys.executable, "-V"], cwd=REPO_ROOT)
        self.assertTrue(outcome.setup_error)
        self.assertIsNone(outcome.returncode)
        self.assertIn("failed to read captured output", outcome.stderr)

        spec = check_runner.CheckSpec(
            "capture",
            "Broken capture",
            "core",
            lambda _r: check_runner.CheckResult(
                "FAIL", outcome.stderr, setup_error=True
            ),
        )
        rc, _, _ = _capture_main(["--json"], checks=(spec,))
        self.assertEqual(rc, 2)

    def test_subprocess_launch_oserror_returns_exit_2(self) -> None:
        with mock.patch.object(
            proc_lib.subprocess, "Popen", side_effect=OSError("bad binary format")
        ):
            outcome = proc_lib.run_cmd([sys.executable, "-V"], cwd=REPO_ROOT)
        self.assertTrue(outcome.setup_error)
        self.assertIsNone(outcome.returncode)
        self.assertIn("bad binary format", outcome.stderr)

        spec = check_runner.CheckSpec(
            "broken",
            "Broken launch",
            "core",
            lambda _r: check_runner.CheckResult(
                "FAIL", outcome.stderr, setup_error=True
            ),
        )
        rc_json, out_json, _ = _capture_main(["--json"], checks=(spec,))
        self.assertEqual(rc_json, 2)
        self.assertFalse(json.loads(out_json)["ok"])

        rc_human, human, _ = _capture_main([], checks=(spec,))
        self.assertEqual(rc_human, 2)
        self.assertIn("GATE: FAIL", human)

    def test_read_temp_output_bounds_oversized_file_with_head_tail_elision(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "big.txt"
            payload = ("HEAD-" * 10) + ("M" * 400) + ("-TAIL" * 10)
            out_file.write_text(payload, encoding="utf-8", newline="\n")
            captured = proc_lib.read_temp_output(out_file, max_bytes=100)
        self.assertTrue(captured.startswith("HEAD-"))
        self.assertTrue(captured.endswith("-TAIL"))
        self.assertIn("400 byte(s) elided", captured)
        self.assertLess(len(captured), len(payload))

    def test_stage_working_tree_rejects_realpath_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            dest = base / "stage"
            outside = base / "outside.txt"
            repo.mkdir()
            outside.write_text("secret\n", encoding="utf-8", newline="\n")
            (repo / "link.txt").write_text("placeholder\n", encoding="utf-8", newline="\n")

            real_realpath = proc_lib.os.path.realpath

            def fake_realpath(path: object) -> str:
                if Path(str(path)).name == "link.txt":
                    return real_realpath(outside)
                return real_realpath(path)

            with (
                mock.patch.object(
                    proc_lib, "working_tree_files", return_value=(["link.txt"], None)
                ),
                mock.patch.object(proc_lib.os.path, "realpath", side_effect=fake_realpath),
            ):
                err = proc_lib.stage_working_tree(repo, dest)
        self.assertIsNotNone(err)
        self.assertIn("escapes repository root", err or "")


if __name__ == "__main__":
    unittest.main()
