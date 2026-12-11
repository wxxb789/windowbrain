"""Regression tests for .harness/check.py.

Run with:
    uv run --script .harness/check.py
"""

from __future__ import annotations

import contextlib
import io
import json
import shlex
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest import mock

import yaml

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import check as check_runner  # noqa: E402  # pyright: ignore[reportImplicitRelativeImport]

GATE_ARGV = ["uv", "run", "--script", ".harness/check.py"]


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


def _validate_workflow_parity(workflow: Mapping[str, object]) -> list[str]:
    problems: list[str] = []
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return ["workflow defines no jobs"]
    gate_invocations = 0
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            problems.append(f"job {job_name!r} is not a mapping")
            continue
        if job.get("continue-on-error") not in (None, False):
            problems.append(f"job {job_name!r} sets continue-on-error")
        steps = job.get("steps")
        if not isinstance(steps, list):
            problems.append(f"job {job_name!r} has no steps list")
            continue
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            run_cmd = step.get("run")
            if not isinstance(run_cmd, str):
                continue
            if step.get("continue-on-error") not in (None, False):
                problems.append(f"{job_name}.steps[{idx}] sets continue-on-error")
                continue
            if step.get("if") is not None:
                problems.append(
                    f"{job_name}.steps[{idx}] has conditional if: {step.get('if')!r}"
                )
                continue
            tokens = shlex.split(run_cmd.strip())
            if tokens == GATE_ARGV:
                gate_invocations += 1
            else:
                problems.append(
                    f"{job_name}.steps[{idx}] runs non-gate command: {run_cmd!r}"
                )
    if gate_invocations == 0:
        problems.append("no workflow job invokes .harness/check.py")
    return problems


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
                    ["validate-index", "self-test", "eol"],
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
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("validate-index\tcore\trequired\t"))
        self.assertEqual(lines[1].split("\t")[0], "self-test")
        self.assertEqual(lines[2].split("\t")[0], "eol")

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

    def test_validate_index_check_fails_on_empty_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = check_runner._check_validate_index(Path(tmp))
        self.assertEqual(result.status, "FAIL")
        self.assertIn("missing 'checks' directory", "\n".join(result.lines))
        self.assertIn("error(s) under", result.detail)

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

    def test_ci_workflow_runs_single_gate_command(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        self.assertIsInstance(workflow, dict)
        self.assertEqual(_validate_workflow_parity(workflow), [])

        run_commands = [
            step["run"]
            for job in workflow["jobs"].values()
            for step in job.get("steps", [])
            if isinstance(step.get("run"), str)
        ]
        self.assertEqual(
            [shlex.split(cmd.strip()) for cmd in run_commands],
            [GATE_ARGV],
            "CI must invoke the single harness gate and restate no check steps",
        )

        restated = {
            "jobs": {
                "validate": {
                    "steps": [
                        {"run": "uv run --script .harness/check.py"},
                        {"run": "uv run --script .harness/validate_index.py"},
                    ]
                }
            }
        }
        problems = _validate_workflow_parity(restated)
        self.assertTrue(
            any("non-gate command" in problem for problem in problems), problems
        )

        missing_gate = {"jobs": {"validate": {"steps": [{"run": "git ls-files --eol"}]}}}
        self.assertIn("no workflow job invokes", " ".join(_validate_workflow_parity(missing_gate)))


if __name__ == "__main__":
    unittest.main()
