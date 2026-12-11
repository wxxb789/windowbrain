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
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

_HARNESS_DIR = str(Path(os.path.realpath(__file__)).parent)
if _HARNESS_DIR not in sys.path:
    sys.path.insert(0, _HARNESS_DIR)

try:
    from lib.frontmatter import (
        REQUIRED_FRONTMATTER_KEYS,
        SCALAR_FRONTMATTER_KEYS,
        VALID_BOOLEANS,
        VALID_CATEGORIES,
        VALID_SEVERITIES,
        VALID_SHELLS,
        Frontmatter,
        mask_frontmatter,
        scalar_field,
        validate_check_frontmatter,
    )
    from lib.markdown_links import (
        Diagnostic,
        ParsedMarkdown,
        check_counts,
        check_links,
        extract_tables,
        has_exact_case,
        parse_markdown,
        raw_table_cell_count,
    )
except ModuleNotFoundError as exc:
    print(
        f"validate-index: missing dependency '{exc.name}'; "
        "run `uv run --script .harness/validate_index.py`",
        file=sys.stderr,
    )
    raise SystemExit(2)

DOC_FILES = ("README.md", "README.zh-CN.md", "GUIDE.md")
INDEX_HEADER = ("ID", "Category", "Severity", "Requires Admin", "Path", "Key Symptoms")
_CHECK_PATH_RE = re.compile(r"checks/([^/]+)/([^/]+)\.md")

_has_exact_case = has_exact_case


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


def _parse_index(
    index_path: Path,
    parsed: ParsedMarkdown,
    lines: Sequence[str],
    diagnostics: list[Diagnostic],
) -> list[IndexRow] | None:
    for header, rows in extract_tables(parsed.tokens):
        if header != list(INDEX_HEADER):
            continue
        parsed_rows: list[IndexRow] = []
        for line, cells in rows:
            raw = lines[line - 1] if 0 < line <= len(lines) else ""
            cell_count = raw_table_cell_count(raw)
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
            file_value = scalar_field(fields, key)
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
        check_fields[rel] = validate_check_frontmatter(path, text, diagnostics)

    parsed_index: ParsedMarkdown | None = None
    if index_path.is_file():
        index_text = _read_text(index_path, diagnostics)
        if index_text is not None:
            texts[index_path] = index_text
            parsed_index = parse_markdown(index_text)
            rows = _parse_index(
                index_path,
                parsed_index,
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
    documents: dict[Path, ParsedMarkdown] = {}
    for path, text in texts.items():
        if path == index_path and parsed_index is not None:
            documents[path] = parsed_index
        elif path in check_paths:
            documents[path] = parse_markdown(mask_frontmatter(text))
        else:
            documents[path] = parse_markdown(text)
    check_links(root, documents, diagnostics)

    category_count = len({rel.split("/")[1] for rel in check_files})
    check_counts(root, DOC_FILES, documents, len(check_files), category_count, diagnostics)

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
