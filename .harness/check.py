#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "markdown-it-py>=3",
#     "pyyaml>=6",
# ]
# ///
"""Single gate for the windowbrain repository.

Repo-dev tooling only: consumers of this repository read Markdown and never
execute this file. The repository root is resolved from ``__file__``, so the
gate passes from the repo root, any subdirectory, and ``$TEMP``.

Usage:
    uv run --script .harness/check.py [--group core] [--list] [--json]

Exit codes: 0 every required check passed, 1 any check failed, 2 the harness
could not run (bad invocation or setup error).
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

HARNESS_DIR = Path(os.path.realpath(__file__)).parent
REPO_ROOT = HARNESS_DIR.parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import validate_index  # noqa: E402
from lib import hygiene, proc as proc_lib  # noqa: E402
from lib.proc import (  # noqa: E402
    DEFAULT_CMD_TIMEOUT_SECS,
    MAX_LINES_PER_CHECK,
    WAIT_POLL_INTERVAL_SECS,
    CmdOutcome,
    exit_detail,
    failure_lines,
    normalize_lines,
    read_temp_output,
    resolve_executable,
    run_cmd,
    terminate_process_tree,
)

Status = Literal["PASS", "FAIL", "SKIP", "BOUNDARY"]

SCHEMA_VERSION = 1
MAX_TOTAL_FAILURE_LINES = 120
NON_LF_INDEX_MODES = frozenset({"i/crlf", "i/mixed"})
RAN_TESTS_RE = re.compile(r"^Ran (\d+)\s+tests?\s+in\b")

# Module-level aliases preserved for unit-test patching ergonomics.
_resolve_executable = resolve_executable
_read_temp_output = read_temp_output
_terminate_process_tree = terminate_process_tree
_run_cmd = run_cmd
_failure_lines = failure_lines


@dataclass(frozen=True)
class CheckResult:
    status: Status
    detail: str
    lines: tuple[str, ...] = ()
    setup_error: bool = False


@dataclass(frozen=True)
class CheckSpec:
    id: str
    title: str
    group: str
    run: Callable[[Path], CheckResult]
    required: bool = True


@dataclass(frozen=True)
class ExecutedCheck:
    spec: CheckSpec
    status: Status
    detail: str
    ms: int
    lines: tuple[str, ...] = field(default_factory=tuple)
    setup_error: bool = False


def _check_validate_index(root: Path) -> CheckResult:
    """Run validate_repo in-process to avoid redundant Python/parser cold start."""
    script = root / ".harness" / "validate_index.py"
    if not script.is_file():
        return CheckResult("FAIL", f"missing validator: {script}")
    if sys.version_info < (3, 11):
        return CheckResult(
            "FAIL", "validate-index: Python 3.11+ is required", setup_error=True
        )
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        return CheckResult(
            "FAIL",
            f"validate-index: {resolved_root} is not a directory",
            setup_error=True,
        )
    diagnostics = validate_index.validate_repo(resolved_root)
    if not diagnostics:
        return CheckResult("PASS", "validate-index: OK")
    rendered = tuple(d.render(resolved_root) for d in diagnostics[:MAX_LINES_PER_CHECK])
    return CheckResult(
        "FAIL",
        f"validate-index: {len(diagnostics)} error(s) under {resolved_root}",
        rendered,
    )


def _run_test_file(root: Path, tests_dir: Path, test_file: Path) -> tuple[str, CmdOutcome]:
    outcome = _run_cmd(
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(tests_dir),
            "-p",
            test_file.name,
        ],
        cwd=root,
    )
    return test_file.name, outcome


def _check_self_test(root: Path) -> CheckResult:
    tests_dir = root / ".harness" / "tests"
    if not tests_dir.is_dir():
        return CheckResult("FAIL", f"missing test directory: {tests_dir}")
    test_files = sorted(tests_dir.glob("test_*.py"))
    if not test_files:
        return CheckResult("FAIL", "unittest ran 0 tests (empty instrument)")

    workers = min(len(test_files), max(1, os.cpu_count() or 2))
    if workers == 1:
        results = [_run_test_file(root, tests_dir, tf) for tf in test_files]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(_run_test_file, root, tests_dir, tf) for tf in test_files
            ]
            results = [future.result() for future in futures]

    total_tests = 0
    setup_error = False
    skip_details: list[str] = []
    failed_details: list[str] = []
    failed_lines: list[str] = []
    for name, outcome in results:
        if outcome.setup_error:
            setup_error = True
            failed_details.append(f"{name}: {outcome.stderr}")
            failed_lines.extend(_failure_lines(outcome, tail=True))
            continue
        if outcome.returncode is None:
            skip_details.append(f"{name}: {outcome.stderr}")
            continue
        lines = normalize_lines(f"{outcome.stdout}\n{outcome.stderr}")
        if outcome.returncode != 0:
            failed_details.append(f"{name}: {exit_detail(outcome)}")
            failed_lines.extend(_failure_lines(outcome, tail=True))
            continue
        match = next(
            (m for m in (RAN_TESTS_RE.match(line) for line in lines) if m),
            None,
        )
        if match is None:
            failed_details.append(
                f"{name}: unittest reported no test-count summary (empty instrument)"
            )
            failed_lines.extend(_failure_lines(outcome, tail=True))
            continue
        count = int(match.group(1))
        if count == 0:
            failed_details.append(f"{name}: unittest ran 0 tests (empty instrument)")
            failed_lines.extend(_failure_lines(outcome, tail=True))
            continue
        total_tests += count

    if failed_details:
        return CheckResult(
            "FAIL",
            "; ".join(failed_details),
            tuple(failed_lines[-MAX_LINES_PER_CHECK:]),
            setup_error=setup_error,
        )
    if skip_details:
        return CheckResult("SKIP", "; ".join(skip_details))
    if total_tests == 0:
        return CheckResult("FAIL", "unittest ran 0 tests (empty instrument)")
    return CheckResult(
        "PASS",
        f"Ran {total_tests} tests across {len(test_files)} file(s)",
    )


def _parse_non_lf_paths(stdout: str) -> list[tuple[str, str]]:
    offenders: list[tuple[str, str]] = []
    for raw in stdout.replace("\r\n", "\n").split("\n"):
        if not raw:
            continue
        meta, sep, path = raw.partition("\t")
        if not sep:
            continue
        for token in meta.split():
            if token in NON_LF_INDEX_MODES:
                offenders.append((path, token))
                break
    return offenders


def _check_eol(root: Path) -> CheckResult:
    outcome = _run_cmd(["git", "ls-files", "--eol"], cwd=root)
    if outcome.setup_error:
        return CheckResult("FAIL", outcome.stderr, setup_error=True)
    if outcome.returncode is None:
        return CheckResult("SKIP", outcome.stderr)
    if outcome.returncode != 0:
        detail = (
            outcome.timeout_detail
            if outcome.timed_out
            else f"git ls-files --eol failed (exit {outcome.returncode})"
        )
        return CheckResult("FAIL", detail, _failure_lines(outcome))
    tracked = sum(1 for line in outcome.stdout.splitlines() if "\t" in line)
    if tracked == 0:
        return CheckResult(
            "FAIL", "git ls-files --eol returned 0 tracked files (empty instrument)"
        )
    offenders = _parse_non_lf_paths(outcome.stdout)
    if not offenders:
        return CheckResult("PASS", f"{tracked} tracked files LF-clean")
    return CheckResult(
        "FAIL",
        f"{len(offenders)} tracked file(s) with non-LF index EOL",
        tuple(
            f"{path}:1: tracked with {mode}"
            for path, mode in offenders[:MAX_LINES_PER_CHECK]
        ),
    )


def _check_lockfile_hygiene(root: Path) -> CheckResult:
    return hygiene.run_lockfile_hygiene(root, CheckResult)


def _check_gitleaks(root: Path) -> CheckResult:
    return hygiene.run_gitleaks(root, CheckResult)


DEFAULT_CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec(
        "validate-index",
        "INDEX registry, frontmatter, and links validate",
        "core",
        _check_validate_index,
    ),
    CheckSpec("self-test", "Harness test suite passes", "core", _check_self_test),
    CheckSpec("eol", "Tracked text files use LF", "core", _check_eol),
    CheckSpec(
        "lockfile-hygiene",
        "Tracked files free of corporate mirrors and lockfile sha1- entries",
        "core",
        _check_lockfile_hygiene,
    ),
    CheckSpec(
        "gitleaks",
        "Secret scan (gitleaks)",
        "core",
        _check_gitleaks,
        required=False,
    ),
)


def _known_groups(checks: Sequence[CheckSpec]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(check.group for check in checks))


def _parse_args(
    argv: Sequence[str], checks: Sequence[CheckSpec]
) -> tuple[str | None, bool, bool, str | None]:
    group: str | None = None
    list_only = False
    as_json = False
    idx = 0
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--list":
            list_only = True
        elif arg == "--json":
            as_json = True
        elif arg == "--group":
            if idx + 1 >= len(argv):
                return None, False, False, "missing value for --group"
            group = argv[idx + 1]
            idx += 1
        elif arg.startswith("--group="):
            group = arg.split("=", 1)[1]
        elif arg in ("-h", "--help"):
            return None, False, False, "__HELP__"
        else:
            return None, False, False, f"unknown argument: {arg}"
        idx += 1
    groups = _known_groups(checks)
    if group is not None and group not in groups:
        valid = ", ".join(groups) or "(none)"
        return None, False, False, f"unknown group {group!r}; valid groups: {valid}"
    return group, list_only, as_json, None


def _usage() -> str:
    return "usage: check.py [--group <name>] [--list] [--json]"


def execute_checks(
    checks: Sequence[CheckSpec], root: Path
) -> tuple[bool, bool, list[str], list[ExecutedCheck]]:
    executed: list[ExecutedCheck] = []
    partial: list[str] = []
    failed = False
    setup_error = False
    ran_count = 0
    for spec in checks:
        t0 = time.perf_counter()
        try:
            raw = spec.run(root)
        except OSError as exc:
            raw = CheckResult("FAIL", f"launch error: {exc}", setup_error=True)
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
        status: Status = raw.status
        detail = raw.detail
        if raw.setup_error:
            setup_error = True
            status = "FAIL"
        elif spec.required and status != "PASS":
            if status in ("SKIP", "BOUNDARY"):
                detail = f"required check returned {status}: {detail}"
            status = "FAIL"
        if status in ("PASS", "FAIL"):
            ran_count += 1
        if status == "FAIL":
            failed = True
        elif status in ("SKIP", "BOUNDARY"):
            partial.append(spec.id)
        executed.append(
            ExecutedCheck(spec, status, detail, elapsed_ms, raw.lines, raw.setup_error)
        )
    if ran_count == 0:
        return False, setup_error, partial, executed
    return not failed, setup_error, partial, executed


def _render_human(
    ok: bool, partial: Sequence[str], executed: Sequence[ExecutedCheck]
) -> str:
    out: list[str] = []
    remaining_budget = MAX_TOTAL_FAILURE_LINES
    for item in executed:
        secs = item.ms / 1000.0
        out.append(f"== {item.spec.title}")
        out.append(f"{item.status:<4}  {item.spec.title} ({item.detail}) [{secs:.2f}s]")
        if item.status == "FAIL" and item.lines and remaining_budget > 0:
            shown = item.lines[: min(MAX_LINES_PER_CHECK, remaining_budget)]
            for line in shown:
                out.append(f"  {line}")
            remaining_budget -= len(shown)
            hidden = len(item.lines) - len(shown)
            if hidden > 0:
                out.append(f"  ... ({hidden} more line(s) truncated)")
    out.append("")
    if executed:
        out.append("Timing (slowest first):")
        for item in sorted(executed, key=lambda c: c.ms, reverse=True):
            out.append(f"  {item.ms / 1000.0:6.2f}s  {item.spec.id}")
    passed_n = sum(1 for item in executed if item.status == "PASS")
    failed_n = sum(1 for item in executed if item.status == "FAIL")
    skipped_n = sum(1 for item in executed if item.status in ("SKIP", "BOUNDARY"))
    out.append(f"{passed_n} passed, {failed_n} failed, {skipped_n} skipped")
    if passed_n + failed_n == 0:
        out.append("GATE: FAIL (no checks executed)")
    elif not ok:
        out.append("GATE: FAIL")
    elif partial:
        out.append(f"GATE: PASS (partial: {', '.join(partial)})")
    else:
        out.append("GATE: PASS")
    return "\n".join(out)


def _render_json(
    ok: bool, partial: Sequence[str], executed: Sequence[ExecutedCheck]
) -> str:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "ok": ok,
        "partial": list(partial),
        "checks": [
            {
                "id": item.spec.id,
                "status": item.status,
                "detail": item.detail,
                "ms": item.ms,
            }
            for item in executed
        ],
    }
    return json.dumps(payload, indent=2)


def main(
    argv: Sequence[str] | None = None,
    *,
    checks: Sequence[CheckSpec] = DEFAULT_CHECKS,
    root: Path = REPO_ROOT,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    group, list_only, as_json, err = _parse_args(args, checks)
    if err == "__HELP__":
        print(_usage())
        return 0
    if err is not None:
        print(f"error: {err}\n{_usage()}", file=sys.stderr)
        return 2

    selected = [c for c in checks if group is None or c.group == group]
    if list_only:
        if as_json:
            payload = {
                "schema_version": SCHEMA_VERSION,
                "groups": list(_known_groups(checks)),
                "checks": [
                    {
                        "id": c.id,
                        "group": c.group,
                        "title": c.title,
                        "required": c.required,
                    }
                    for c in selected
                ],
            }
            print(json.dumps(payload, indent=2))
        else:
            for c in selected:
                req = "required" if c.required else "optional"
                print(f"{c.id}\t{c.group}\t{req}\t{c.title}")
        return 0

    ok, setup_error, partial, executed = execute_checks(selected, root)
    if as_json:
        print(_render_json(ok, partial, executed))
    else:
        print(_render_human(ok, partial, executed))
    if setup_error:
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
