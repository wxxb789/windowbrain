"""CI workflow parity and SHA-pinned GitHub Actions tests."""

from __future__ import annotations

import copy
import re
import shlex
import unittest
from collections.abc import Mapping
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_ARGV = ["uv", "run", "--script", ".harness/check.py"]
SHA_PINNED_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def _is_continue_on_error_enabled(value: object) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str) and value.strip().lower() == "false":
        return False
    return True


def _is_gitleaks_install_step(step: Mapping[str, object]) -> bool:
    name = str(step.get("name", "")).lower()
    run_cmd = str(step.get("run", ""))
    return "gitleaks" in name and "sha256sum" in run_cmd and "gitleaks" in run_cmd


def _trigger_names(workflow: Mapping[str, object]) -> set[str]:
    # PyYAML resolves a bare `on:` key to True under YAML 1.1 rules.
    triggers = workflow.get("on", workflow.get(True))
    if isinstance(triggers, str):
        return {triggers}
    if isinstance(triggers, list):
        return {str(item) for item in triggers}
    if isinstance(triggers, Mapping):
        return {str(key) for key in triggers}
    return set()


def _is_unconditional_cancel(value: object) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() == "true"


def validate_workflow_hygiene(workflow: Mapping[str, object]) -> list[str]:
    problems: list[str] = []
    if workflow.get("permissions") != {"contents": "read"}:
        problems.append(
            "top-level permissions must be contents: read, found "
            f"{workflow.get('permissions')!r}"
        )
    if "workflow_dispatch" not in _trigger_names(workflow):
        problems.append("missing workflow_dispatch trigger")
    concurrency = workflow.get("concurrency")
    if not isinstance(concurrency, Mapping):
        problems.append("workflow declares no concurrency group")
    else:
        group = concurrency.get("group")
        if not isinstance(group, str) or not group.strip():
            problems.append("concurrency group is empty")
        if _is_unconditional_cancel(concurrency.get("cancel-in-progress")):
            problems.append("concurrency cancel-in-progress is unconditional")
    jobs = workflow.get("jobs")
    if isinstance(jobs, Mapping):
        for job_name, job in jobs.items():
            if not isinstance(job, Mapping):
                continue
            timeout = job.get("timeout-minutes")
            timeout_ok = (
                isinstance(timeout, int)
                and not isinstance(timeout, bool)
                and timeout > 0
            )
            if not timeout_ok:
                problems.append(
                    f"job {job_name!r} lacks a positive integer timeout-minutes"
                )
    return problems


def validate_workflow_parity(workflow: Mapping[str, object]) -> list[str]:
    problems: list[str] = []
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return ["workflow defines no jobs"]
    gate_invocations = 0
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            problems.append(f"job {job_name!r} is not a mapping")
            continue
        job_uncovered = False
        if _is_continue_on_error_enabled(job.get("continue-on-error")):
            problems.append(f"job {job_name!r} sets continue-on-error")
            job_uncovered = True
        if job.get("if") is not None:
            problems.append(f"job {job_name!r} has conditional if: {job.get('if')!r}")
            job_uncovered = True
        steps = job.get("steps")
        if not isinstance(steps, list):
            problems.append(f"job {job_name!r} has no steps list")
            continue
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if isinstance(uses, str):
                ref = uses.strip()
                if not ref.startswith("./") and not SHA_PINNED_USES_RE.fullmatch(ref):
                    problems.append(
                        f"{job_name}.steps[{idx}] uses unpinned action: {uses!r}"
                    )
            run_cmd = step.get("run")
            if not isinstance(run_cmd, str):
                continue
            step_disabled = False
            if _is_continue_on_error_enabled(step.get("continue-on-error")):
                problems.append(f"{job_name}.steps[{idx}] sets continue-on-error")
                step_disabled = True
            if step.get("if") is not None:
                problems.append(
                    f"{job_name}.steps[{idx}] has conditional if: {step.get('if')!r}"
                )
                step_disabled = True
            if step_disabled:
                continue
            if _is_gitleaks_install_step(step):
                continue
            tokens = shlex.split(run_cmd.strip())
            if tokens == GATE_ARGV:
                if not job_uncovered:
                    gate_invocations += 1
            else:
                problems.append(
                    f"{job_name}.steps[{idx}] runs non-gate command: {run_cmd!r}"
                )
    if gate_invocations == 0:
        problems.append("no workflow job invokes .harness/check.py")
    return problems


class CiParityTests(unittest.TestCase):
    def test_all_workflows_pass_parity_and_sha_pinning(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        workflow_files = sorted(workflows_dir.glob("*.yml")) + sorted(
            workflows_dir.glob("*.yaml")
        )
        self.assertTrue(workflow_files, "expected at least one workflow file")
        for workflow_path in workflow_files:
            with self.subTest(workflow=workflow_path.name):
                workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
                self.assertIsInstance(workflow, dict)
                self.assertEqual(validate_workflow_parity(workflow), [])

        ci_workflow = yaml.safe_load(
            (workflows_dir / "ci.yml").read_text(encoding="utf-8")
        )
        gate_cmds = [
            shlex.split(step["run"].strip())
            for job in ci_workflow["jobs"].values()
            for step in job.get("steps", [])
            if isinstance(step.get("run"), str) and not _is_gitleaks_install_step(step)
        ]
        self.assertEqual(
            gate_cmds,
            [GATE_ARGV],
            "CI must invoke the single harness gate and restate no check steps",
        )

    def test_workflow_hygiene_invariants(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        workflow_files = sorted(workflows_dir.glob("*.yml")) + sorted(
            workflows_dir.glob("*.yaml")
        )
        self.assertTrue(workflow_files, "expected at least one workflow file")
        for workflow_path in workflow_files:
            with self.subTest(workflow=workflow_path.name):
                workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
                self.assertEqual(validate_workflow_hygiene(workflow), [])

    def test_hygiene_mutations_fail(self) -> None:
        valid: dict[str, object] = {
            "on": {"push": None, "workflow_dispatch": None},
            "permissions": {"contents": "read"},
            "concurrency": {
                "group": "ci-${{ github.ref }}",
                "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
            },
            "jobs": {
                "validate": {
                    "timeout-minutes": 5,
                    "steps": [{"run": "uv run --script .harness/check.py"}],
                }
            },
        }
        self.assertEqual(validate_workflow_hygiene(valid), [])

        def variant(**overrides: object) -> dict[str, object]:
            merged = copy.deepcopy(valid)
            merged.update(overrides)
            return merged

        for overrides, expected in (
            ({"permissions": {"contents": "write"}}, "top-level permissions"),
            ({"on": {"push": None}}, "workflow_dispatch"),
            ({"concurrency": None}, "no concurrency group"),
            ({"concurrency": {"group": "", "cancel-in-progress": False}}, "group is empty"),
            (
                {"concurrency": {"group": "ci", "cancel-in-progress": True}},
                "cancel-in-progress is unconditional",
            ),
            (
                {"concurrency": {"group": "ci", "cancel-in-progress": "true"}},
                "cancel-in-progress is unconditional",
            ),
            (
                {"jobs": {"validate": {"steps": [{"run": "true"}]}}},
                "timeout-minutes",
            ),
            (
                {"jobs": {"validate": {"timeout-minutes": 0, "steps": []}}},
                "timeout-minutes",
            ),
            (
                {"jobs": {"validate": {"timeout-minutes": "5", "steps": []}}},
                "timeout-minutes",
            ),
        ):
            problems = validate_workflow_hygiene(variant(**overrides))
            self.assertTrue(
                any(expected in problem for problem in problems),
                (overrides, problems),
            )

    def test_mutations_fail_parity_and_sha_pinning(self) -> None:
        unpinned = {
            "jobs": {
                "validate": {
                    "steps": [
                        {"uses": "actions/checkout@v7"},
                        {"run": "uv run --script .harness/check.py"},
                    ]
                }
            }
        }
        self.assertTrue(
            any("uses unpinned action" in p for p in validate_workflow_parity(unpinned))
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
        self.assertTrue(
            any("non-gate command" in p for p in validate_workflow_parity(restated))
        )

        for mutated, expected in (
            (
                {
                    "jobs": {
                        "validate": {
                            "if": False,
                            "steps": [{"run": "uv run --script .harness/check.py"}],
                        }
                    }
                },
                "job 'validate' has conditional if",
            ),
            (
                {
                    "jobs": {
                        "validate": {
                            "steps": [
                                {
                                    "if": "${{ false }}",
                                    "run": "uv run --script .harness/check.py",
                                }
                            ]
                        }
                    }
                },
                "steps[0] has conditional if",
            ),
            (
                {
                    "jobs": {
                        "validate": {
                            "continue-on-error": True,
                            "steps": [{"run": "uv run --script .harness/check.py"}],
                        }
                    }
                },
                "job 'validate' sets continue-on-error",
            ),
            (
                {
                    "jobs": {
                        "validate": {
                            "steps": [
                                {
                                    "continue-on-error": "${{ true }}",
                                    "run": "uv run --script .harness/check.py",
                                }
                            ]
                        }
                    }
                },
                "steps[0] sets continue-on-error",
            ),
        ):
            problems = validate_workflow_parity(mutated)
            self.assertTrue(any(expected in p for p in problems), problems)
            self.assertIn("no workflow job invokes", " ".join(problems))

        missing_gate = {"jobs": {"validate": {"steps": [{"run": "git ls-files --eol"}]}}}
        self.assertIn(
            "no workflow job invokes", " ".join(validate_workflow_parity(missing_gate))
        )


if __name__ == "__main__":
    unittest.main()
