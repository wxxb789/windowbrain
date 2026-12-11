#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "markdown-it-py>=3",
#     "pyyaml>=6",
# ]
# ///
"""Validate windowbrain repository invariants.

This is repo-dev tooling only: consumers of this repository read Markdown and
never execute this file. It requires Python 3.11+ and the parser dependencies
declared in the PEP 723 metadata above.

Checks performed:
  1. checks/INDEX.md registry parity with checks/<category>/<slug>.md files.
  2. Frontmatter schema, identity, and enum validity for every check file.
  3. Relative Markdown links in README, GUIDE, INDEX, and check files resolve.
  4. Exact check-count claims in the READMEs/GUIDE match the real check count.

Usage:
    uv run --script .harness/validate_index.py [repo-root]

Diagnostics are printed as ``path:line: message``. Exit code 0 means every
invariant holds; 1 means at least one diagnostic was printed; 2 means the
validator could not run (bad root, Python older than 3.11, or missing
dependencies).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Sequence

try:
    import yaml
    from markdown_it import MarkdownIt
    from markdown_it.rules_block.table import escapedSplit
    from markdown_it.token import Token
    from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode
except ModuleNotFoundError as exc:
    print(
        f"validate-index: missing dependency '{exc.name}'; "
        "run `uv run --script .harness/validate_index.py`",
        file=sys.stderr,
    )
    raise SystemExit(2)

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
_DELIMITER_RE = re.compile(r"^---\s*$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_COUNT_PATTERNS = (
    re.compile(
        r"(?<![\w-])(\d+)\s+checks\s+(?:across|in)\s+(\d+)\s+categor(?:y|ies)\b",
        re.IGNORECASE,
    ),
    re.compile(r"共\s*(\d+)\s*个检查[，,]\s*覆盖\s*(\d+)\s*个分类"),
)
_YAML_NULL_TAG = "tag:yaml.org,2002:null"
_FRONTMATTER_LINE_OFFSET = 2

_MARKDOWN = MarkdownIt("commonmark", {"store_labels": True}).enable("table")

Frontmatter = dict[str, str | list[str]]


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


def _frontmatter_value(node: Node, key: str, errors: list[tuple[int, str]]) -> str | list[str]:
    """Convert one YAML node to the scalar-or-string-list frontmatter model."""
    if isinstance(node, ScalarNode):
        return "" if node.tag == _YAML_NULL_TAG else node.value
    if isinstance(node, SequenceNode):
        items: list[str] = []
        for item in node.value:
            if isinstance(item, ScalarNode):
                items.append("" if item.tag == _YAML_NULL_TAG else item.value)
            else:
                errors.append(
                    (
                        item.start_mark.line + _FRONTMATTER_LINE_OFFSET,
                        f"list item for key '{key}' must be a scalar",
                    )
                )
                items.append("")
        return items
    errors.append(
        (
            node.start_mark.line + _FRONTMATTER_LINE_OFFSET,
            f"key '{key}' must be a scalar or a list of scalars",
        )
    )
    return ""


def _parse_frontmatter(
    text: str,
) -> tuple[Frontmatter | None, dict[str, int], list[tuple[int, str]]]:
    """Parse check frontmatter with a spec-compliant YAML composer.

    Returns ``(fields, key_lines, errors)``. ``fields`` is ``None`` when the
    frontmatter block itself is missing or unclosed.
    """
    lines = text.splitlines()
    if not lines or _DELIMITER_RE.match(lines[0]) is None:
        if text.startswith("\ufeff"):
            return (
                None,
                {},
                [
                    (
                        1,
                        "file must not start with a UTF-8 BOM before the "
                        "'---' frontmatter block",
                    )
                ],
            )
        return None, {}, [(1, "file must start with a '---' frontmatter block")]
    close_at: int | None = None
    for offset in range(1, len(lines)):
        if _DELIMITER_RE.match(lines[offset]) is not None:
            close_at = offset
            break
    if close_at is None:
        return None, {}, [(1, "frontmatter block is not closed with '---'")]

    body = "\n".join(lines[1:close_at]) + "\n"
    try:
        document = yaml.compose(body, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        problem_mark = getattr(exc, "problem_mark", None)
        context_mark = getattr(exc, "context_mark", None)
        mark = problem_mark
        if (
            problem_mark is not None
            and context_mark is not None
            and problem_mark.line >= close_at - 1
        ):
            mark = context_mark
        line = mark.line + _FRONTMATTER_LINE_OFFSET if mark is not None else 1
        problem = getattr(exc, "problem", None) or str(exc)
        context = getattr(exc, "context", None)
        message = f"{context}: {problem}" if context else problem
        return None, {}, [(line, f"invalid frontmatter YAML: {message}")]

    if document is None:
        return {}, {}, []
    if not isinstance(document, MappingNode):
        return (
            None,
            {},
            [
                (
                    document.start_mark.line + _FRONTMATTER_LINE_OFFSET,
                    "frontmatter must be a YAML mapping",
                )
            ],
        )

    fields: Frontmatter = {}
    key_lines: dict[str, int] = {}
    errors: list[tuple[int, str]] = []
    for key_node, value_node in document.value:
        if not isinstance(key_node, ScalarNode):
            errors.append(
                (
                    key_node.start_mark.line + _FRONTMATTER_LINE_OFFSET,
                    "frontmatter keys must be scalars",
                )
            )
            continue
        key = key_node.value
        lineno = key_node.start_mark.line + _FRONTMATTER_LINE_OFFSET
        if key in fields:
            errors.append((lineno, f"duplicate frontmatter key '{key}'"))
            continue
        key_lines[key] = lineno
        fields[key] = _frontmatter_value(value_node, key, errors)
    return fields, key_lines, errors


def _mask_frontmatter(text: str) -> str:
    """Blank leading YAML frontmatter while preserving line numbers."""
    lines = text.splitlines()
    if not lines or _DELIMITER_RE.match(lines[0]) is None:
        return text
    end = len(lines)
    for offset in range(1, len(lines)):
        if _DELIMITER_RE.match(lines[offset]) is not None:
            end = offset + 1
            break
    return "\n".join([""] * end + lines[end:])


def _scalar(fields: Frontmatter, key: str) -> str | None:
    value = fields.get(key)
    return value if isinstance(value, str) and value.strip() else None


def _check_enum(
    path: Path,
    fields: Frontmatter,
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
) -> Frontmatter | None:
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
                    "symptoms must be a YAML list with at least one item",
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


def _parse_markdown(text: str) -> tuple[list[Token], dict[str, Any]]:
    env: dict[str, Any] = {}
    tokens = _MARKDOWN.parse(text, env)
    return tokens, env.get("references", {})


def _plain_text(token: Token) -> str:
    parts: list[str] = []
    for child in token.children or ():
        if child.type == "text":
            parts.append(child.content)
        elif child.type == "code_inline":
            parts.append(child.content)
        elif child.type in {"softbreak", "hardbreak"}:
            parts.append("\n")
    return "".join(parts).strip()


def _tables(tokens: Sequence[Token]) -> Iterator[tuple[list[str], list[tuple[int, list[str]]]]]:
    header: list[str] = []
    rows: list[tuple[int, list[str]]] = []
    row: list[str] | None = None
    row_line = 1
    in_head = False
    for token in tokens:
        if token.type == "table_open":
            header, rows = [], []
        elif token.type == "thead_open":
            in_head = True
        elif token.type == "thead_close":
            in_head = False
        elif token.type == "tr_open":
            row = []
            row_line = token.map[0] + 1 if token.map else 1
        elif token.type == "tr_close":
            if row is not None:
                if in_head:
                    header = row
                else:
                    rows.append((row_line, row))
            row = None
        elif token.type == "inline" and row is not None:
            row.append(_plain_text(token))
        elif token.type == "table_close":
            yield header, rows


def _raw_table_cell_count(line: str) -> int:
    cells = escapedSplit(line.strip())
    if cells and not cells[0]:
        cells.pop(0)
    if cells and not cells[-1]:
        cells.pop()
    return len(cells)


def _parse_index(
    index_path: Path,
    tokens: Sequence[Token],
    lines: Sequence[str],
    diagnostics: list[Diagnostic],
) -> list[IndexRow] | None:
    for header, rows in _tables(tokens):
        if header != list(INDEX_HEADER):
            continue
        parsed_rows: list[IndexRow] = []
        for line, cells in rows:
            raw = lines[line - 1] if 0 < line <= len(lines) else ""
            cell_count = _raw_table_cell_count(raw)
            if cell_count != len(INDEX_HEADER):
                diagnostics.append(
                    Diagnostic(
                        index_path,
                        line,
                        f"expected {len(INDEX_HEADER)} table cells, "
                        f"found {cell_count}",
                    )
                )
                continue
            parsed_rows.append(
                IndexRow(
                    line=line,
                    check_id=cells[0],
                    category=cells[1],
                    severity=cells[2],
                    requires_admin=cells[3],
                    path=cells[4],
                )
            )
        return parsed_rows
    diagnostics.append(
        Diagnostic(
            index_path,
            1,
            "missing Registered Checks table header: "
            "| ID | Category | Severity | Requires Admin | Path | Key Symptoms |",
        )
    )
    return None


def _validate_registry(
    root: Path,
    index_path: Path,
    rows: list[IndexRow],
    check_files: dict[str, Path],
    check_fields: dict[str, Frontmatter | None],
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


def _mask_inline_code(text: str) -> str:
    """Blank CommonMark code spans while preserving newlines."""
    chars = list(text)
    index = 0
    while index < len(text):
        if text[index] != "`":
            index += 1
            continue
        start = index
        while index < len(text) and text[index] == "`":
            index += 1
        size = index - start
        search = index
        close = -1
        while search < len(text):
            if text[search] != "`":
                search += 1
                continue
            run_start = search
            while search < len(text) and text[search] == "`":
                search += 1
            if search - run_start == size:
                close = run_start
                break
        if close < 0:
            continue
        for position in range(start, close + size):
            if chars[position] != "\n":
                chars[position] = " "
        index = close + size
    return "".join(chars)


def _is_escaped(text: str, index: int) -> bool:
    backslashes = 0
    index -= 1
    while index >= 0 and text[index] == "\\":
        backslashes += 1
        index -= 1
    return backslashes % 2 == 1


def _inline_destination(content: str, start: int) -> tuple[str, int] | None:
    cursor = start
    while cursor < len(content) and content[cursor] in " \t\n":
        cursor += 1
    if cursor >= len(content):
        return None
    if content[cursor] == "<":
        end = cursor + 1
        while end < len(content) and content[end] != "\n":
            if content[end] == "\\":
                end += 2
                continue
            if content[end] == ">":
                return content[cursor + 1 : end], end + 1
            end += 1
        return None
    end = cursor
    depth = 0
    while end < len(content):
        char = content[end]
        if char == "\\" and end + 1 < len(content):
            end += 2
            continue
        if char in " \t\n":
            break
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                break
            depth -= 1
        end += 1
    if depth:
        return None
    return content[cursor:end], end


def _locate_inline_target(
    token: Token, masked: str, target: str, start: int, stop: int, last: bool = False
) -> tuple[int, int] | None:
    """Locate an inline link destination in the block source for its line number."""
    content = token.content
    variants = {target, urllib.parse.unquote(target)}
    found: tuple[int, int] | None = None
    position = start
    while position < stop:
        marker = masked.find("](", position)
        if marker < 0 or marker >= stop:
            return found
        position = marker + 2
        if _is_escaped(masked, marker):
            continue
        destination = _inline_destination(content, marker + 2)
        if destination is None:
            continue
        raw, after = destination
        if (
            raw in variants
            or urllib.parse.unquote(raw) in variants
            or raw.replace("\\", "") in variants
        ):
            line = token.map[0] + 1 + content.count("\n", 0, marker)
            found = (line, after)
            if not last:
                return found
    return found


def _inline_links(tokens: Sequence[Token]) -> Iterator[tuple[str, int]]:
    for token in tokens:
        if token.type != "inline" or token.map is None:
            continue
        content = token.content
        masked = _mask_inline_code(content)
        cursor = 0
        for child in token.children or ():
            if child.type == "link_open":
                if child.meta.get("label"):
                    continue
                target = child.attrGet("href")
            elif child.type == "image":
                if child.meta.get("label"):
                    continue
                target = child.attrGet("src")
            else:
                continue
            if not target:
                continue
            located = _locate_inline_target(
                token, masked, target, cursor, len(masked)
            )
            if located is None and cursor > 0:
                located = _locate_inline_target(
                    token, masked, target, 0, cursor, last=True
                )
            if located is None:
                yield target, token.map[0] + 1
            else:
                line, after = located
                cursor = max(cursor, after)
                yield target, line


def _count_blocks(tokens: Sequence[Token]) -> Iterator[tuple[int, str]]:
    for token in tokens:
        if token.type != "inline" or token.map is None:
            continue
        parts: list[str] = []
        for child in token.children or ():
            if child.type == "text":
                parts.append(child.content)
            elif child.type in {"softbreak", "hardbreak"}:
                parts.append("\n")
            elif child.type == "code_inline":
                parts.append("\n" * child.content.count("\n"))
        yield token.map[0] + 1, "".join(parts)


def _check_links(
    root: Path,
    documents: dict[Path, tuple[list[Token], dict[str, Any]]],
    diagnostics: list[Diagnostic],
) -> None:
    root_resolved = root.resolve()
    for doc, (tokens, references) in documents.items():
        for reference in references.values():
            target = reference.get("href")
            # ``[Type]::Member(...)`` parses as a definition with a colon-led destination.
            if not isinstance(target, str) or target.startswith(":"):
                continue
            reference_map = reference.get("map")
            lineno = reference_map[0] + 1 if reference_map else 1
            _validate_link_target(root, root_resolved, doc, target, lineno, diagnostics)
        for target, lineno in _inline_links(tokens):
            _validate_link_target(root, root_resolved, doc, target, lineno, diagnostics)


def _check_counts(
    root: Path,
    documents: dict[Path, tuple[list[Token], dict[str, Any]]],
    actual: int,
    category_count: int,
    diagnostics: list[Diagnostic],
) -> None:
    for name in DOC_FILES:
        path = root / name
        parsed = documents.get(path)
        if parsed is None:
            continue
        for block_line, block_text in _count_blocks(parsed[0]):
            for pattern in _COUNT_PATTERNS:
                for match in pattern.finditer(block_text):
                    claimed = int(match.group(1))
                    claimed_categories = int(match.group(2))
                    lineno = block_line + block_text.count("\n", 0, match.start())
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

    texts: dict[Path, str] = {}
    for name in DOC_FILES:
        path = root / name
        if path.is_file():
            text = _read_text(path, diagnostics)
            if text is not None:
                texts[path] = text

    check_fields: dict[str, Frontmatter | None] = {}
    for rel, path in check_files.items():
        text = _read_text(path, diagnostics)
        if text is None:
            check_fields[rel] = None
            continue
        texts[path] = text
        check_fields[rel] = _validate_check(path, text, diagnostics)

    parsed_index: tuple[list[Token], dict[str, Any]] | None = None
    if index_path.is_file():
        index_text = _read_text(index_path, diagnostics)
        if index_text is not None:
            texts[index_path] = index_text
            parsed_index = _parse_markdown(index_text)
            rows = _parse_index(
                index_path,
                parsed_index[0],
                index_text.splitlines(),
                diagnostics,
            )
            if rows is not None:
                _validate_registry(
                    root, index_path, rows, check_files, check_fields, diagnostics
                )
    else:
        diagnostics.append(Diagnostic(index_path, 1, "missing checks/INDEX.md"))

    check_paths = set(check_files.values())
    documents: dict[Path, tuple[list[Token], dict[str, Any]]] = {}
    for path, text in texts.items():
        if path == index_path and parsed_index is not None:
            documents[path] = parsed_index
        elif path in check_paths:
            documents[path] = _parse_markdown(_mask_frontmatter(text))
        else:
            documents[path] = _parse_markdown(text)
    _check_links(root, documents, diagnostics)

    category_count = len({rel.split("/")[1] for rel in check_files})
    _check_counts(root, documents, len(check_files), category_count, diagnostics)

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
        help="repository root (default: the parent of the .harness/ directory)",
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
