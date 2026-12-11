"""Security and supply-chain hygiene checks: gitleaks secret scan & lockfile/mirror hygiene."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from lib.proc import (
    MAX_LINES_PER_CHECK,
    failure_lines,
    resolve_executable,
    run_cmd,
    stage_working_tree,
    working_tree_files,
)

GITLEAKS_CONFIG_NAME = ".gitleaks.toml"
GITLEAKS_TIMEOUT_SECS = 300.0

CORPORATE_MIRROR_RE = re.compile(
    r"microsoft\.io|pkgs\.visualstudio\.com|pkgs\.dev\.azure\.com|packagefeedproxy",
    re.IGNORECASE,
)
SHA1_INTEGRITY_RE = re.compile(r"sha1-")

LOCKFILE_NAMES = frozenset(
    {
        "uv.lock",
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "pdm.lock",
        "requirements.txt",
        "pipfile.lock",
        "cargo.lock",
    }
)


def is_ci_env() -> bool:
    return os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}


def _leak_lines(report_path: Path) -> tuple[str, ...] | None:
    try:
        findings = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(findings, list):
        return None
    lines: list[str] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        path = finding.get("File") or "?"
        line = finding.get("StartLine") or "?"
        rule = finding.get("RuleID") or "secret"
        lines.append(f"{path}:{line}: {rule}")
    return tuple(lines)


def run_gitleaks(root: Path, result_cls: Any, *, ci: bool | None = None) -> Any:
    """Scan tracked + non-ignored working-tree files with gitleaks and .gitleaks.toml."""
    config = root / GITLEAKS_CONFIG_NAME
    if not config.is_file():
        return result_cls(
            "FAIL",
            f"missing committed gitleaks config: {config}",
            setup_error=True,
        )

    executable = resolve_executable("gitleaks")
    in_ci = is_ci_env() if ci is None else ci
    if executable is None:
        if in_ci:
            return result_cls(
                "FAIL",
                "gitleaks not found on PATH; CI=true requires the secret scan",
            )
        return result_cls(
            "SKIP",
            "gitleaks not found on PATH; install it or run with CI=true to require it",
        )

    with tempfile.TemporaryDirectory(
        prefix="windowbrain-gitleaks-", ignore_cleanup_errors=True
    ) as tmpdir:
        tmp = Path(tmpdir)
        scan_root = tmp / "tree"
        stage_error = stage_working_tree(root, scan_root)
        if stage_error is not None:
            return result_cls(
                "FAIL",
                f"cannot stage working tree for gitleaks: {stage_error}",
                setup_error=True,
            )
        report = tmp / "report.json"
        outcome = run_cmd(
            [
                executable,
                "dir",
                # Relative source inside staged cwd keeps reported paths repo-relative
                # so path allowlists in .gitleaks.toml match identically on all OSes.
                ".",
                "--config",
                str(config),
                "--no-banner",
                "--redact",
                "--exit-code",
                "1",
                "--report-format",
                "json",
                "--report-path",
                str(report),
            ],
            cwd=scan_root,
            timeout=GITLEAKS_TIMEOUT_SECS,
        )
        if outcome.setup_error:
            return result_cls("FAIL", outcome.stderr, setup_error=True)
        if outcome.returncode == 0:
            return result_cls("PASS", "gitleaks: no leaks found")
        if outcome.returncode == 1:
            leaks = _leak_lines(report)
            if leaks is None:
                return result_cls(
                    "FAIL",
                    "gitleaks reported leaks but its JSON report was unreadable",
                )
            if not leaks:
                return result_cls(
                    "FAIL",
                    "gitleaks exited 1 but its JSON report contains no findings",
                )
            return result_cls(
                "FAIL",
                f"gitleaks: {len(leaks)} leak(s) found",
                leaks[:MAX_LINES_PER_CHECK],
            )
        detail = (
            outcome.timeout_detail
            if outcome.timed_out
            else f"gitleaks failed to run (exit {outcome.returncode})"
        )
        return result_cls("FAIL", detail, failure_lines(outcome))


def _is_lockfile(rel: str) -> bool:
    name = Path(rel).name.lower()
    return name in LOCKFILE_NAMES or name.endswith(".lock")


def _is_hygiene_exempt_file(rel: str) -> bool:
    """Exclude harness tests and the hygiene module itself from mirror-pattern scanning."""
    normalized = rel.replace("\\", "/")
    return normalized == ".harness/lib/hygiene.py" or normalized.startswith(
        ".harness/tests/"
    )


def run_lockfile_hygiene(root: Path, result_cls: Any) -> Any:
    """Guard tracked + non-ignored files against corporate mirrors and lockfile sha1- entries."""
    files, err = working_tree_files(root)
    if err is not None:
        return result_cls("FAIL", f"cannot enumerate working tree: {err}")
    if not files:
        return result_cls(
            "FAIL", "working tree returned 0 files (empty instrument)"
        )

    findings: list[str] = []
    scanned = 0
    lockfiles_scanned = 0
    for rel in files:
        if _is_hygiene_exempt_file(rel):
            continue
        path = root / rel
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")
        scanned += 1
        is_lock = _is_lockfile(rel)
        if is_lock:
            lockfiles_scanned += 1
        for lineno, line in enumerate(text.splitlines(), start=1):
            mirror = CORPORATE_MIRROR_RE.search(line)
            if mirror is not None:
                findings.append(
                    f"{rel}:{lineno}: banned corporate mirror reference '{mirror.group(0)}'"
                )
            if is_lock and SHA1_INTEGRITY_RE.search(line) is not None:
                findings.append(
                    f"{rel}:{lineno}: banned sha1- integrity entry in lockfile"
                )

    if scanned == 0:
        return result_cls(
            "FAIL", "lockfile-hygiene scanned 0 text files (empty instrument)"
        )
    if findings:
        return result_cls(
            "FAIL",
            f"{len(findings)} hygiene violation(s) across {scanned} file(s)",
            tuple(findings[:MAX_LINES_PER_CHECK]),
        )
    return result_cls(
        "PASS",
        f"{scanned} files clean ({lockfiles_scanned} lockfile(s) checked)",
    )
