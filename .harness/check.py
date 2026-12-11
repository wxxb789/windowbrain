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
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

Status = Literal["PASS", "FAIL", "SKIP", "BOUNDARY"]

SCHEMA_VERSION = 1
MAX_LINES_PER_CHECK = 25
MAX_TOTAL_FAILURE_LINES = 120
DEFAULT_CMD_TIMEOUT_SECS = 300.0
WAIT_POLL_INTERVAL_SECS = 0.25
NON_LF_INDEX_MODES = frozenset({"i/crlf", "i/mixed"})
RAN_TESTS_RE = re.compile(r"^Ran (\d+)\s+tests?\s+in\b")

HARNESS_DIR = Path(os.path.realpath(__file__)).parent
REPO_ROOT = HARNESS_DIR.parent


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


@dataclass(frozen=True)
class CmdOutcome:
    returncode: int | None
    stdout: str
    stderr: str
    setup_error: bool = False
    timed_out: bool = False
    timeout_detail: str = ""


def _creation_flags() -> int:
    if sys.platform != "win32":
        return 0
    return subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP


def _resolve_executable(name: str) -> str | None:
    if os.path.isabs(name) and os.path.isfile(name):
        return name
    return shutil.which(name)


def _normalize_lines(text: str) -> list[str]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return [line for line in normalized.split("\n") if line.strip()]


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if sys.platform == "win32":
        taskkill = shutil.which("taskkill")
        if taskkill is not None:
            try:
                subprocess.run(
                    [taskkill, "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _read_temp_output(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _wait_for_process(
    proc: subprocess.Popen[bytes],
    cmd: Sequence[str],
    timeout: float,
) -> int:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            rc = proc.poll()
            if rc is not None:
                return rc
            raise subprocess.TimeoutExpired(cmd, timeout)
        # Poll in bounded slices so Windows CPython's WaitForSingleObject wakes
        # promptly to deliver Ctrl-C (KeyboardInterrupt) instead of blocking
        # until the child exits.
        try:
            return proc.wait(timeout=min(WAIT_POLL_INTERVAL_SECS, remaining))
        except subprocess.TimeoutExpired:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(cmd, timeout) from None


def _run_cmd(
    argv: Sequence[str],
    cwd: Path,
    *,
    timeout: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> CmdOutcome:
    executable = _resolve_executable(argv[0])
    if executable is None:
        return CmdOutcome(None, "", f"executable not found on PATH: {argv[0]}")

    # Spawn native executables without a shell; refuse Windows .cmd/.bat batch
    # shims because cmd.exe breaks no-shell guarantees and CRT argv quoting.
    if sys.platform == "win32" and Path(executable).suffix.lower() in (".cmd", ".bat"):
        return CmdOutcome(
            None,
            "",
            f"refusing Windows batch shim without shell: {executable}",
            setup_error=True,
        )

    cmd = [executable, *argv[1:]]
    # Redirect stdio to temp files instead of pipes so a grandchild that
    # inherits handles cannot block deadline enforcement after tree kill.
    with tempfile.TemporaryDirectory(
        prefix="windowbrain-check-", ignore_cleanup_errors=True
    ) as tmpdir:
        out_path = Path(tmpdir) / "stdout.txt"
        err_path = Path(tmpdir) / "stderr.txt"
        try:
            with out_path.open("wb") as out_f, err_path.open("wb") as err_f:
                popen_kwargs: dict[str, object] = {
                    "cwd": str(cwd),
                    "stdin": subprocess.DEVNULL,
                    "stdout": out_f,
                    "stderr": err_f,
                }
                if sys.platform == "win32":
                    popen_kwargs["creationflags"] = _creation_flags()
                else:
                    popen_kwargs["start_new_session"] = True
                proc = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[arg-type]
                try:
                    rc = _wait_for_process(proc, cmd, timeout)
                except subprocess.TimeoutExpired:
                    _terminate_process_tree(proc)
                    timeout_msg = f"command timed out after {timeout:g}s: {argv[0]}"
                    try:
                        stdout = _read_temp_output(out_path)
                        stderr = _read_temp_output(err_path)
                    except OSError as read_exc:
                        stdout = ""
                        stderr = f"failed to read output after timeout: {read_exc}"
                    combined_err = f"{timeout_msg}\n{stderr}".strip()
                    return CmdOutcome(
                        -1,
                        stdout,
                        combined_err,
                        timed_out=True,
                        timeout_detail=timeout_msg,
                    )
                except KeyboardInterrupt:
                    _terminate_process_tree(proc)
                    raise
        except OSError as exc:
            return CmdOutcome(
                None, "", f"failed to launch {argv[0]}: {exc}", setup_error=True
            )
        try:
            stdout = _read_temp_output(out_path)
            stderr = _read_temp_output(err_path)
        except OSError as exc:
            return CmdOutcome(
                None,
                "",
                f"failed to read captured output for {argv[0]}: {exc}",
                setup_error=True,
            )
        return CmdOutcome(rc, stdout, stderr)


def _failure_lines(outcome: CmdOutcome, *, tail: bool = False) -> tuple[str, ...]:
    lines = _normalize_lines(f"{outcome.stdout}\n{outcome.stderr}")
    if outcome.timed_out:
        rest = [line for line in lines if line != outcome.timeout_detail]
        budget = MAX_LINES_PER_CHECK - 1
        trimmed = rest[-budget:] if tail else rest[:budget]
        return (outcome.timeout_detail, *trimmed)
    return tuple(lines[-MAX_LINES_PER_CHECK:] if tail else lines[:MAX_LINES_PER_CHECK])


def _exit_detail(outcome: CmdOutcome) -> str:
    if outcome.timed_out:
        return outcome.timeout_detail
    return f"exit {outcome.returncode}"


def _check_validate_index(root: Path) -> CheckResult:
    script = root / ".harness" / "validate_index.py"
    if not script.is_file():
        return CheckResult("FAIL", f"missing validator: {script}")
    outcome = _run_cmd([sys.executable, str(script), str(root)], cwd=root)
    if outcome.setup_error:
        return CheckResult("FAIL", outcome.stderr, setup_error=True)
    if outcome.returncode is None:
        return CheckResult("SKIP", outcome.stderr)
    if outcome.returncode == 0:
        lines = _normalize_lines(outcome.stdout)
        summary = lines[-1] if lines else "validate-index: OK"
        return CheckResult("PASS", summary)
    summary = next(
        (
            line
            for line in reversed(_normalize_lines(outcome.stderr))
            if line.startswith("validate-index:")
        ),
        None,
    )
    return CheckResult(
        "FAIL",
        summary or _exit_detail(outcome),
        _failure_lines(outcome),
        setup_error=outcome.returncode == 2,
    )


def _check_self_test(root: Path) -> CheckResult:
    tests_dir = root / ".harness" / "tests"
    if not tests_dir.is_dir():
        return CheckResult("FAIL", f"missing test directory: {tests_dir}")
    outcome = _run_cmd(
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(tests_dir),
            "-p",
            "test_*.py",
        ],
        cwd=root,
    )
    if outcome.setup_error:
        return CheckResult("FAIL", outcome.stderr, setup_error=True)
    if outcome.returncode is None:
        return CheckResult("SKIP", outcome.stderr)
    lines = _normalize_lines(f"{outcome.stdout}\n{outcome.stderr}")
    if outcome.returncode == 0:
        match = next(
            (actual for actual in (RAN_TESTS_RE.match(line) for line in lines) if actual),
            None,
        )
        if match is None:
            return CheckResult(
                "FAIL",
                "unittest reported no test-count summary (empty instrument)",
                _failure_lines(outcome, tail=True),
            )
        if int(match.group(1)) == 0:
            return CheckResult(
                "FAIL",
                "unittest ran 0 tests (empty instrument)",
                _failure_lines(outcome, tail=True),
            )
        return CheckResult("PASS", match.string)
    return CheckResult("FAIL", _exit_detail(outcome), _failure_lines(outcome, tail=True))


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


DEFAULT_CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec(
        "validate-index",
        "INDEX registry, frontmatter, and links validate",
        "core",
        _check_validate_index,
    ),
    CheckSpec("self-test", "Harness test suite passes", "core", _check_self_test),
    CheckSpec("eol", "Tracked text files use LF", "core", _check_eol),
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
