"""Shared subprocess execution and working-tree staging for the harness."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

MAX_LINES_PER_CHECK = 25
MAX_CAPTURE_BYTES = 1024 * 1024
DEFAULT_CMD_TIMEOUT_SECS = 300.0
WAIT_POLL_INTERVAL_SECS = 0.25
GIT_TIMEOUT_SECS = 120.0


@dataclass(frozen=True)
class CmdOutcome:
    returncode: int | None
    stdout: str
    stderr: str
    setup_error: bool = False
    timed_out: bool = False
    timeout_detail: str = ""


def creation_flags() -> int:
    if sys.platform != "win32":
        return 0
    return subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP


def resolve_executable(name: str) -> str | None:
    if os.path.isabs(name) and os.path.isfile(name):
        return name
    return shutil.which(name)


def normalize_lines(text: str) -> list[str]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return [line for line in normalized.split("\n") if line.strip()]


def terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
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


def read_temp_output(path: Path, *, max_bytes: int = MAX_CAPTURE_BYTES) -> str:
    size = path.stat().st_size
    if size <= max_bytes:
        return path.read_text(encoding="utf-8", errors="replace")
    head_bytes = max_bytes // 2
    tail_bytes = max_bytes - head_bytes
    omitted = size - max_bytes
    with path.open("rb") as fh:
        head = fh.read(head_bytes)
        fh.seek(size - tail_bytes)
        tail = fh.read(tail_bytes)
    head_text = head.decode("utf-8", errors="replace")
    tail_text = tail.decode("utf-8", errors="replace")
    return f"{head_text}\n... ({omitted} byte(s) elided) ...\n{tail_text}"


def wait_for_process(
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


def run_cmd(
    argv: Sequence[str],
    cwd: Path,
    *,
    timeout: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> CmdOutcome:
    executable = resolve_executable(argv[0])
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
                    popen_kwargs["creationflags"] = creation_flags()
                else:
                    popen_kwargs["start_new_session"] = True
                proc = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[arg-type]
                try:
                    rc = wait_for_process(proc, cmd, timeout)
                except subprocess.TimeoutExpired:
                    terminate_process_tree(proc)
                    timeout_msg = f"command timed out after {timeout:g}s: {argv[0]}"
                    try:
                        stdout = read_temp_output(out_path)
                        stderr = read_temp_output(err_path)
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
                    terminate_process_tree(proc)
                    raise
        except OSError as exc:
            return CmdOutcome(
                None, "", f"failed to launch {argv[0]}: {exc}", setup_error=True
            )
        try:
            stdout = read_temp_output(out_path)
            stderr = read_temp_output(err_path)
        except OSError as exc:
            return CmdOutcome(
                None,
                "",
                f"failed to read captured output for {argv[0]}: {exc}",
                setup_error=True,
            )
        return CmdOutcome(rc, stdout, stderr)


def failure_lines(outcome: CmdOutcome, *, tail: bool = False) -> tuple[str, ...]:
    lines = normalize_lines(f"{outcome.stdout}\n{outcome.stderr}")
    if outcome.timed_out:
        rest = [line for line in lines if line != outcome.timeout_detail]
        budget = MAX_LINES_PER_CHECK - 1
        trimmed = rest[-budget:] if tail else rest[:budget]
        return (outcome.timeout_detail, *trimmed)
    return tuple(lines[-MAX_LINES_PER_CHECK:] if tail else lines[:MAX_LINES_PER_CHECK])


def exit_detail(outcome: CmdOutcome) -> str:
    if outcome.timed_out:
        return outcome.timeout_detail
    return f"exit {outcome.returncode}"


def git_paths(root: Path, argv: Sequence[str]) -> tuple[list[str], str | None]:
    outcome = run_cmd(argv, cwd=root, timeout=GIT_TIMEOUT_SECS)
    if outcome.setup_error:
        return [], outcome.stderr
    if outcome.returncode is None:
        return [], outcome.stderr
    if outcome.returncode != 0:
        detail = (
            outcome.timeout_detail
            if outcome.timed_out
            else f"git command failed (exit {outcome.returncode}): {argv[1]}"
        )
        return [], detail
    return [path for path in outcome.stdout.split("\0") if path], None


def working_tree_files(root: Path) -> tuple[list[str], str | None]:
    """Return tracked + untracked-non-ignored relative paths existing on disk."""
    paths, err = git_paths(
        root, ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    )
    if err is not None:
        return [], err
    seen: set[str] = set()
    existing: list[str] = []
    for rel in paths:
        if rel in seen:
            continue
        seen.add(rel)
        if (root / rel).is_file():
            existing.append(rel)
    return existing, None


def _link_or_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_symlink() or dst.exists():
        dst.unlink()
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def stage_working_tree(root: Path, dest: Path) -> str | None:
    """Materialize tracked + untracked-non-ignored existing files under ``dest``."""
    files, err = working_tree_files(root)
    if err is not None:
        return err
    if not files:
        return "working tree returned 0 files (empty instrument)"
    root_real = Path(os.path.realpath(root))
    dest.mkdir(parents=True, exist_ok=True)
    for rel in files:
        src = Path(os.path.realpath(root / rel))
        if not src.is_relative_to(root_real):
            return f"path escapes repository root via link/reparse point: {rel}"
        if src.is_file():
            _link_or_copy(src, dest / rel)
    return None
