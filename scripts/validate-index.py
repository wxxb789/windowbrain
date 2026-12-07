#!/usr/bin/env python3
"""Validate windowbrain repository invariants.

This is repo-dev tooling only: consumers of this repository read Markdown and
never execute this file. It uses only the Python standard library and requires
Python 3.11+.

Checks performed:
  1. checks/INDEX.md registry parity with checks/<category>/<slug>.md files.
  2. Frontmatter schema, identity, and enum validity for every check file.
  3. Relative Markdown links in README, GUIDE, INDEX, and check files resolve.
  4. Exact check-count claims in the READMEs/GUIDE match the real check count.

Usage:
    python3 scripts/validate-index.py [repo-root]

Diagnostics are printed as ``path:line: message``. Exit code 0 means every
invariant holds; 1 means at least one diagnostic was printed; 2 means the
validator could not run (bad root or Python older than 3.11).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

VALID_CATEGORIES = (
    "paths-fs",
    "perf-defender",
    "processes",
    "shell-encoding",
    "toolchain-mcp",
    "wsl-interop",
)
VALID_SEVERITIES = ("high", "medium", "low")
VALID_SHELLS = ("powershell",)
VALID_BOOLEANS = ("true", "false")
REQUIRED_FRONTMATTER_KEYS = (
    "id",
    "category",
    "severity",
    "requires_admin",
    "shell",
    "reversible",
    "applies_to",
    "symptoms",
)
SCALAR_FRONTMATTER_KEYS = (
    "id",
    "category",
    "severity",
    "requires_admin",
    "shell",
    "reversible",
    "applies_to",
)
DOC_FILES = ("README.md", "README.zh-CN.md", "GUIDE.md")
INDEX_HEADER = ("ID", "Category", "Severity", "Requires Admin", "Path", "Key Symptoms")

_SLUG_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_CHECK_PATH_RE = re.compile(r"checks/([^/]+)/([^/]+)\.md")
_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_LIST_ITEM_RE = re.compile(r"^-\s+(.*)$")
_DELIMITER_RE = re.compile(r"^---\s*$")
_SEPARATOR_CELL_RE = re.compile(r":?-{3,}:?")
_FENCE_RE = re.compile(r"^(?P<fence>`{3,}|~{3,})")
_LINK_RE = re.compile(
    r"(?<![A-Za-z0-9_\\])!?\[[^\]\n]*\]\(\s*(?P<target><[^>\n]*>|[^)\s]+)"
    r"(?:\s+(?:\"[^\"\n]*\"|'[^'\n]*'))?\s*\)"
)
_REF_DEF_RE = re.compile(
    r"^[ ]{0,3}\[(?!\^)([^\]\n]+)\]:(?!:)[ \t]*(<[^>\n]*>|[^ \t\n]+)"
    r"(?:[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*$",
    re.MULTILINE,
)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_COUNT_PATTERNS = (
    re.compile(
        r"(?<![\w-])(\d+)\s+checks\s+(?:across|in)\s+(\d+)\s+categor(?:y|ies)\b",
        re.IGNORECASE,
    ),
    re.compile(r"共\s*(\d+)\s*个检查[，,]\s*覆盖\s*(\d+)\s*个分类"),
)


@dataclass(frozen=True)
class Diagnostic:
    """One validation failure anchored to a file and line."""

    path: Path
    line: int
    message: str

    def render(self, root: Path) -> str:
        try:
            shown = self.path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            shown = self.path.as_posix()
        return f"{shown}:{self.line}: {self.message}"


@dataclass(frozen=True)
class IndexRow:
    """One row of the ``Registered Checks`` table in checks/INDEX.md."""

    line: int
    check_id: str
    category: str
    severity: str
    requires_admin: str
    path: str


def _read_text(path: Path, diagnostics: list[Diagnostic]) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        diagnostics.append(Diagnostic(path, 1, f"cannot read file: {exc.strerror or exc}"))
    except UnicodeDecodeError:
        diagnostics.append(Diagnostic(path, 1, "file is not valid UTF-8"))
    return None


def _strip_inline_code(line: str) -> str:
    """Remove CommonMark code spans, matching backtick-run lengths exactly."""
    result: list[str] = []
    index = 0
    while index < len(line):
        if line[index] != "`":
            result.append(line[index])
            index += 1
            continue
        start = index
        while index < len(line) and line[index] == "`":
            index += 1
        size = index - start
        close = _find_code_span_close(line, index, size)
        if close is None:
            result.append(line[start:index])
        else:
            index = close + size
    return "".join(result)


def _find_code_span_close(line: str, start: int, size: int) -> int | None:
    index = start
    while index < len(line):
        if line[index] != "`":
            index += 1
            continue
        run_start = index
        while index < len(line) and line[index] == "`":
            index += 1
        if index - run_start == size:
            return run_start
    return None


def _strip_code(text: str) -> str:
    """Blank out fenced blocks and inline code while preserving line numbers."""
    kept: list[str] = []
    fence: str | None = None
    for line in text.splitlines():
        stripped = line.lstrip()
        if fence is not None:
            closing = re.fullmatch(
                re.escape(fence[0]) + r"{" + str(len(fence)) + r",}\s*", stripped
            )
            if closing is not None:
                fence = None
            kept.append("")
            continue
        match = _FENCE_RE.match(stripped)
        if match is not None:
            fence = match.group("fence")
            kept.append("")
            continue
        kept.append(_strip_inline_code(line))
    return "\n".join(kept)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _has_unterminated_quote(value: str) -> bool:
    value = value.strip()
    return bool(value) and value[0] in {"'", '"'} and (
        len(value) < 2 or value[-1] != value[0]
    )


def _parse_frontmatter(
    text: str,
) -> tuple[dict[str, str | list[str]] | None, dict[str, int], list[tuple[int, str]]]:
    """Parse the small YAML subset used by check frontmatter.

    Returns ``(fields, key_lines, errors)``. ``fields`` is ``None`` when the
    frontmatter block itself is missing or unclosed.
    """
    lines = text.splitlines()
    if not lines or _DELIMITER_RE.match(lines[0]) is None:
        return None, {}, [(1, "file must start with a '---' frontmatter block")]
    close_at: int | None = None
    for offset in range(1, len(lines)):
        if _DELIMITER_RE.match(lines[offset]) is not None:
            close_at = offset
            break
    if close_at is None:
        return None, {}, [(1, "frontmatter block is not closed with '---'")]

    fields: dict[str, str | list[str]] = {}
    key_lines: dict[str, int] = {}
    errors: list[tuple[int, str]] = []
    current_key: str | None = None
    for offset in range(1, close_at):
        line = lines[offset]
        lineno = offset + 1
        if not line.strip():
            continue
        if line[0].isspace():
            item = _LIST_ITEM_RE.match(line.strip())
            if item is None:
                errors.append((lineno, f"unsupported frontmatter line: {line.strip()!r}"))
                continue
            if current_key is None:
                errors.append((lineno, "list item without a parent key"))
                continue
            item_raw = item.group(1)
            if _has_unterminated_quote(item_raw):
                errors.append((lineno, "unterminated quoted list item"))
            value = fields.get(current_key)
            if isinstance(value, list):
                value.append(_unquote(item_raw))
            elif isinstance(value, str) and value == "":
                fields[current_key] = [_unquote(item_raw)]
            else:
                errors.append((lineno, f"key '{current_key}' does not accept list items"))
            continue
        match = _KEY_RE.match(line)
        if match is None:
            errors.append((lineno, f"invalid frontmatter line: {line.strip()!r}"))
            continue
        key, raw = match.group(1), match.group(2).strip()
        if key in fields:
            errors.append((lineno, f"duplicate frontmatter key '{key}'"))
            continue
        key_lines[key] = lineno
        if raw and _has_unterminated_quote(raw):
            errors.append((lineno, f"unterminated quoted value for key '{key}'"))
        fields[key] = _unquote(raw) if raw else ""
        current_key = key
    return fields, key_lines, errors


def _scalar(fields: dict[str, str | list[str]], key: str) -> str | None:
    value = fields.get(key)
    return value if isinstance(value, str) and value.strip() else None


def _check_enum(
    path: Path,
    fields: dict[str, str | list[str]],
    key_lines: dict[str, int],
    key: str,
    allowed: Sequence[str],
    diagnostics: list[Diagnostic],
) -> None:
    value = _scalar(fields, key)
    if value is not None and value not in allowed:
        diagnostics.append(
            Diagnostic(
                path,
                key_lines.get(key, 1),
                f"{key} '{value}' is not one of: {', '.join(allowed)}",
            )
        )


def _validate_check(
    path: Path, text: str, diagnostics: list[Diagnostic]
) -> dict[str, str | list[str]] | None:
    fields, key_lines, parse_errors = _parse_frontmatter(text)
    for line, message in parse_errors:
        diagnostics.append(Diagnostic(path, line, message))
    if fields is None:
        return None

    missing = [key for key in REQUIRED_FRONTMATTER_KEYS if key not in fields]
    if missing:
        diagnostics.append(
            Diagnostic(path, 1, "missing required frontmatter key(s): " + ", ".join(missing))
        )
    for key in fields:
        if key not in REQUIRED_FRONTMATTER_KEYS:
            diagnostics.append(
                Diagnostic(path, key_lines.get(key, 1), f"unknown frontmatter key '{key}'")
            )

    for key in SCALAR_FRONTMATTER_KEYS:
        if key not in fields:
            continue
        value = fields[key]
        if not isinstance(value, str):
            diagnostics.append(
                Diagnostic(
                    path,
                    key_lines.get(key, 1),
                    f"{key} must be a single value, not a list",
                )
            )
        elif not value.strip():
            diagnostics.append(
                Diagnostic(path, key_lines.get(key, 1), f"{key} must not be empty")
            )

    slug = path.stem
    check_id = _scalar(fields, "id")
    if check_id is not None:
        if _SLUG_RE.fullmatch(check_id) is None:
            diagnostics.append(
                Diagnostic(
                    path,
                    key_lines.get("id", 1),
                    f"id '{check_id}' must be lowercase letters, digits, and single hyphens",
                )
            )
        if check_id != slug:
            diagnostics.append(
                Diagnostic(
                    path,
                    key_lines.get("id", 1),
                    f"id '{check_id}' does not match filename slug '{slug}'",
                )
            )

    category = _scalar(fields, "category")
    if category is not None:
        if category not in VALID_CATEGORIES:
            diagnostics.append(
                Diagnostic(
                    path,
                    key_lines.get("category", 1),
                    f"category '{category}' is not one of: {', '.join(VALID_CATEGORIES)}",
                )
            )
        elif category != path.parent.name:
            diagnostics.append(
                Diagnostic(
                    path,
                    key_lines.get("category", 1),
                    f"category '{category}' does not match parent directory '{path.parent.name}'",
                )
            )

    _check_enum(path, fields, key_lines, "severity", VALID_SEVERITIES, diagnostics)
    _check_enum(path, fields, key_lines, "shell", VALID_SHELLS, diagnostics)
    _check_enum(path, fields, key_lines, "requires_admin", VALID_BOOLEANS, diagnostics)
    _check_enum(path, fields, key_lines, "reversible", VALID_BOOLEANS, diagnostics)

    symptoms = fields.get("symptoms")
    if symptoms is not None:
        if not isinstance(symptoms, list) or not symptoms:
            diagnostics.append(
                Diagnostic(
                    path,
                    key_lines.get("symptoms", 1),
                    "symptoms must be a block list with at least one item",
                )
            )
        else:
            empty_items = [index for index, item in enumerate(symptoms, start=1) if not item.strip()]
            if empty_items:
                diagnostics.append(
                    Diagnostic(
                        path,
                        key_lines.get("symptoms", 1),
                        f"symptoms contains empty item(s) at position: {', '.join(map(str, empty_items))}",
                    )
                )
    return fields


def _discover_check_files(root: Path, diagnostics: list[Diagnostic]) -> list[Path]:
    checks_dir = root / "checks"
    discovered: list[Path] = []
    if not checks_dir.is_dir():
        diagnostics.append(Diagnostic(checks_dir, 1, "missing 'checks' directory"))
        return discovered
    for entry in sorted(checks_dir.iterdir(), key=lambda item: item.name):
        if entry.is_file():
            if entry.suffix == ".md" and entry.name != "INDEX.md":
                diagnostics.append(
                    Diagnostic(entry, 1, "check files must live under checks/<category>/")
                )
            continue
        if not entry.is_dir():
            continue
        valid_category = entry.name in VALID_CATEGORIES
        for path in sorted(entry.rglob("*.md")):
            if not valid_category:
                diagnostics.append(
                    Diagnostic(
                        path,
                        1,
                        f"unknown check category '{entry.name}'; valid categories: "
                        + ", ".join(VALID_CATEGORIES),
                    )
                )
            elif path.parent != entry:
                diagnostics.append(
                    Diagnostic(path, 1, "check files must live directly under a category directory")
                )
            else:
                discovered.append(path)
    return discovered


def _split_table_row(line: str) -> list[str] | None:
    stripped = line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")):
        return None
    cells = re.split(r"(?<!\\)\|", stripped)
    return [cell.strip() for cell in cells[1:-1]]


def _cell_value(cell: str) -> str:
    if len(cell) >= 2 and cell[0] == "`" and cell[-1] == "`":
        return cell[1:-1].strip()
    return cell


def _parse_index(
    index_path: Path, text: str, diagnostics: list[Diagnostic]
) -> list[IndexRow] | None:
    lines = text.splitlines()
    header_at: int | None = None
    for offset, line in enumerate(lines):
        if _split_table_row(line) == list(INDEX_HEADER):
            header_at = offset
            break
    if header_at is None:
        diagnostics.append(
            Diagnostic(
                index_path,
                1,
                "missing Registered Checks table header: "
                "| ID | Category | Severity | Requires Admin | Path | Key Symptoms |",
            )
        )
        return None

    rows: list[IndexRow] = []
    for offset in range(header_at + 1, len(lines)):
        cells = _split_table_row(lines[offset])
        if cells is None:
            break
        lineno = offset + 1
        if cells and all(_SEPARATOR_CELL_RE.fullmatch(cell) for cell in cells):
            continue
        if len(cells) != len(INDEX_HEADER):
            diagnostics.append(
                Diagnostic(
                    index_path,
                    lineno,
                    f"expected {len(INDEX_HEADER)} table cells, found {len(cells)}",
                )
            )
            continue
        rows.append(
            IndexRow(
                line=lineno,
                check_id=_cell_value(cells[0]),
                category=_cell_value(cells[1]),
                severity=_cell_value(cells[2]),
                requires_admin=_cell_value(cells[3]),
                path=_cell_value(cells[4]),
            )
        )
    return rows


def _validate_registry(
    root: Path,
    index_path: Path,
    rows: list[IndexRow],
    check_files: dict[str, Path],
    check_fields: dict[str, dict[str, str | list[str]] | None],
    diagnostics: list[Diagnostic],
) -> None:
    seen: dict[str, int] = {}
    seen_ids: dict[str, int] = {}
    for row in rows:
        if _CHECK_PATH_RE.fullmatch(row.path) is None:
            diagnostics.append(
                Diagnostic(
                    index_path,
                    row.line,
                    f"registered path '{row.path}' must match checks/<category>/<slug>.md",
                )
            )
            continue
        if row.path in seen:
            diagnostics.append(
                Diagnostic(
                    index_path,
                    row.line,
                    f"path '{row.path}' is registered more than once "
                    f"(first at line {seen[row.path]})",
                )
            )
            continue
        seen[row.path] = row.line
        if row.check_id in seen_ids:
            diagnostics.append(
                Diagnostic(
                    index_path,
                    row.line,
                    f"ID '{row.check_id}' is registered more than once "
                    f"(first at line {seen_ids[row.check_id]})",
                )
            )
        else:
            seen_ids[row.check_id] = row.line
        path_category = row.path.split("/")[1]
        if row.category != path_category:
            diagnostics.append(
                Diagnostic(
                    index_path,
                    row.line,
                    f"category '{row.category}' does not match path directory '{path_category}'",
                )
            )
        disk_path = root / row.path
        if not disk_path.is_file():
            diagnostics.append(
                Diagnostic(
                    index_path, row.line, f"registered path '{row.path}' does not exist on disk"
                )
            )
            continue
        fields = check_fields.get(row.path)
        if fields is None:
            continue
        for key, index_value in (
            ("id", row.check_id),
            ("category", row.category),
            ("severity", row.severity),
            ("requires_admin", row.requires_admin),
        ):
            file_value = _scalar(fields, key)
            if file_value is not None and file_value != index_value:
                diagnostics.append(
                    Diagnostic(
                        index_path,
                        row.line,
                        f"{key} '{index_value}' does not match frontmatter {key} "
                        f"'{file_value}' in {row.path}",
                    )
                )

    for rel, path in check_files.items():
        if rel not in seen:
            diagnostics.append(
                Diagnostic(path, 1, f"check '{rel}' is not registered in checks/INDEX.md")
            )


def _has_exact_case(root: Path, path: Path) -> bool:
    """Return whether ``path`` matches on-disk component casing exactly."""
    try:
        relative = path.relative_to(root)
    except ValueError:
        return False
    current = root
    for part in relative.parts:
        try:
            if part not in {entry.name for entry in current.iterdir()}:
                return False
        except OSError:
            return False
        current = current / part
    return True


def _validate_link_target(
    root: Path,
    root_resolved: Path,
    doc: Path,
    target: str,
    lineno: int,
    diagnostics: list[Diagnostic],
) -> None:
    target = target.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    if not target or target.startswith("#"):
        return
    if target.startswith("//") or _SCHEME_RE.match(target):
        return
    target = re.split(r"[?#]", target, maxsplit=1)[0]
    if not target:
        return
    target = urllib.parse.unquote(target)
    if "\\" in target:
        diagnostics.append(
            Diagnostic(doc, lineno, f"link target '{target}' must use forward slashes")
        )
        return
    candidate = (
        (root / target.lstrip("/")) if target.startswith("/") else (doc.parent / target)
    )
    candidate = Path(os.path.normpath(candidate))
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root_resolved):
        diagnostics.append(
            Diagnostic(doc, lineno, f"link target '{target}' escapes the repository root")
        )
    elif not resolved.exists():
        diagnostics.append(
            Diagnostic(doc, lineno, f"relative link target '{target}' does not exist")
        )
    elif not _has_exact_case(root_resolved, candidate):
        diagnostics.append(
            Diagnostic(
                doc,
                lineno,
                f"relative link target '{target}' does not match on-disk path casing",
            )
        )


def _check_links(root: Path, docs: list[Path], diagnostics: list[Diagnostic]) -> None:
    root_resolved = root.resolve()
    for doc in docs:
        text = _read_text(doc, diagnostics)
        if text is None:
            continue
        stripped = _strip_code(text)
        for match in _LINK_RE.finditer(stripped):
            lineno = stripped.count("\n", 0, match.start()) + 1
            _validate_link_target(
                root, root_resolved, doc, match.group("target"), lineno, diagnostics
            )
        for match in _REF_DEF_RE.finditer(stripped):
            lineno = stripped.count("\n", 0, match.start()) + 1
            _validate_link_target(
                root, root_resolved, doc, match.group(2), lineno, diagnostics
            )


def _check_counts(
    root: Path, actual: int, category_count: int, diagnostics: list[Diagnostic]
) -> None:
    for name in DOC_FILES:
        path = root / name
        if not path.is_file():
            continue
        text = _read_text(path, diagnostics)
        if text is None:
            continue
        stripped = _strip_code(text)
        for pattern in _COUNT_PATTERNS:
            for match in pattern.finditer(stripped):
                claimed = int(match.group(1))
                claimed_categories = int(match.group(2))
                lineno = stripped.count("\n", 0, match.start()) + 1
                if claimed != actual:
                    diagnostics.append(
                        Diagnostic(
                            path,
                            lineno,
                            f"claims {claimed} checks but the repository contains {actual}",
                        )
                    )
                if claimed_categories != category_count:
                    diagnostics.append(
                        Diagnostic(
                            path,
                            lineno,
                            f"claims {claimed_categories} categories but checks exist in "
                            f"{category_count}",
                        )
                    )


def validate_repo(root: Path) -> list[Diagnostic]:
    """Return every validation diagnostic for the repository at ``root``."""
    root = root.resolve()
    diagnostics: list[Diagnostic] = []
    checks_dir = root / "checks"
    index_path = checks_dir / "INDEX.md"

    check_files: dict[str, Path] = {}
    for path in _discover_check_files(root, diagnostics):
        check_files[path.relative_to(root).as_posix()] = path

    check_fields: dict[str, dict[str, str | list[str]] | None] = {}
    for rel, path in check_files.items():
        text = _read_text(path, diagnostics)
        check_fields[rel] = _validate_check(path, text, diagnostics) if text is not None else None

    if index_path.is_file():
        index_text = _read_text(index_path, diagnostics)
        if index_text is not None:
            rows = _parse_index(index_path, index_text, diagnostics)
            if rows is not None:
                _validate_registry(
                    root, index_path, rows, check_files, check_fields, diagnostics
                )
    else:
        diagnostics.append(Diagnostic(index_path, 1, "missing checks/INDEX.md"))

    docs = [root / name for name in DOC_FILES if (root / name).is_file()]
    if index_path.is_file():
        docs.append(index_path)
    docs.extend(check_files.values())
    _check_links(root, docs, diagnostics)

    category_count = len({rel.split("/")[1] for rel in check_files})
    _check_counts(root, len(check_files), category_count, diagnostics)

    diagnostics.sort(key=lambda item: (item.path.as_posix(), item.line, item.message))
    return diagnostics


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the windowbrain INDEX registry, check frontmatter, and links."
    )
    parser.add_argument(
        "root",
        nargs="?",
        type=Path,
        help="repository root (default: the parent of the scripts/ directory)",
    )
    args = parser.parse_args(argv)
    if sys.version_info < (3, 11):
        print("validate-index: Python 3.11+ is required", file=sys.stderr)
        return 2
    root = (args.root or Path(__file__).resolve().parent.parent).resolve()
    if not root.is_dir():
        print(f"validate-index: {root} is not a directory", file=sys.stderr)
        return 2

    diagnostics = validate_repo(root)
    for diagnostic in diagnostics:
        print(diagnostic.render(root))
    if diagnostics:
        print(
            f"validate-index: {len(diagnostics)} error(s) under {root}",
            file=sys.stderr,
        )
        return 1
    print("validate-index: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
