"""Deep module for Markdown parsing, table extraction, links, and count blocks."""

from __future__ import annotations

import os
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Sequence

from markdown_it import MarkdownIt
from markdown_it.rules_block.table import escapedSplit
from markdown_it.rules_inline import image as _image_rule
from markdown_it.rules_inline import link as _link_rule
from markdown_it.token import Token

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
class ParsedMarkdown:
    """Parsed CommonMark + GFM-table token stream and reference definitions."""

    tokens: list[Token]
    references: dict[str, Any]


def _wrap_inline_pos(rule_fn: Any) -> Any:
    """Record ``src_pos`` on emitted ``link_open`` / ``image`` tokens from the parser."""

    def _wrapped(state: Any, silent: bool) -> bool:
        start_pos = state.pos
        before = len(state.tokens)
        matched = rule_fn(state, silent)
        if matched and not silent:
            for token in state.tokens[before:]:
                if token.type in ("link_open", "image"):
                    token.meta.setdefault("src_pos", start_pos)
        return matched

    return _wrapped


def _build_markdown_parser() -> MarkdownIt:
    parser = MarkdownIt("commonmark", {"store_labels": True}).enable("table")
    parser.inline.ruler.at("link", _wrap_inline_pos(_link_rule))
    parser.inline.ruler.at("image", _wrap_inline_pos(_image_rule))
    return parser


_MARKDOWN = _build_markdown_parser()


def parse_markdown(text: str) -> ParsedMarkdown:
    env: dict[str, Any] = {}
    tokens = _MARKDOWN.parse(text, env)
    return ParsedMarkdown(tokens=tokens, references=env.get("references", {}))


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


def extract_tables(
    tokens: Sequence[Token],
) -> Iterator[tuple[list[str], list[tuple[int, list[str]]]]]:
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


def raw_table_cell_count(line: str) -> int:
    cells = escapedSplit(line.strip())
    if cells and not cells[0]:
        cells.pop(0)
    if cells and not cells[-1]:
        cells.pop()
    return len(cells)


def has_exact_case(root: Path, path: Path) -> bool:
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
    elif not has_exact_case(root_resolved, candidate):
        diagnostics.append(
            Diagnostic(
                doc,
                lineno,
                f"relative link target '{target}' does not match on-disk path casing",
            )
        )


def _inline_links(tokens: Sequence[Token]) -> Iterator[tuple[str, int]]:
    """Yield ``(target, 1-based line)`` for inline links and images via token positions."""
    for token in tokens:
        if token.type != "inline" or token.map is None:
            continue
        base_line = token.map[0] + 1
        content = token.content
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
            src_pos = child.meta.get("src_pos")
            if isinstance(src_pos, int):
                line = base_line + content.count("\n", 0, src_pos)
            else:
                line = base_line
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


def check_links(
    root: Path,
    documents: dict[Path, ParsedMarkdown],
    diagnostics: list[Diagnostic],
) -> None:
    """Validate reference-style and inline relative links across parsed documents."""
    root_resolved = root.resolve()
    for doc, parsed in documents.items():
        for reference in parsed.references.values():
            target = reference.get("href")
            # ``[Type]::Member(...)`` parses as a definition with a colon-led destination.
            if not isinstance(target, str) or target.startswith(":"):
                continue
            reference_map = reference.get("map")
            lineno = reference_map[0] + 1 if reference_map else 1
            _validate_link_target(root, root_resolved, doc, target, lineno, diagnostics)
        for target, lineno in _inline_links(parsed.tokens):
            _validate_link_target(root, root_resolved, doc, target, lineno, diagnostics)


def check_counts(
    root: Path,
    doc_files: Sequence[str],
    documents: dict[Path, ParsedMarkdown],
    actual: int,
    category_count: int,
    diagnostics: list[Diagnostic],
) -> None:
    """Verify check-count and category-count claims in documentation files."""
    for name in doc_files:
        path = root / name
        parsed = documents.get(path)
        if parsed is None:
            continue
        for block_line, block_text in _count_blocks(parsed.tokens):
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
