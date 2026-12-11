"""YAML frontmatter parsing and schema validation for windowbrain checks."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from lib.markdown_links import Diagnostic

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

_SLUG_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_DELIMITER_RE = re.compile(r"^---\s*$")
_YAML_NULL_TAG = "tag:yaml.org,2002:null"
_FRONTMATTER_LINE_OFFSET = 2

Frontmatter = dict[str, str | list[str]]


def scalar_field(fields: Frontmatter, key: str) -> str | None:
    value = fields.get(key)
    return value if isinstance(value, str) and value.strip() else None


def mask_frontmatter(text: str) -> str:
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


def _check_enum(
    path: Path,
    fields: Frontmatter,
    key_lines: dict[str, int],
    key: str,
    allowed: Sequence[str],
    diagnostics: list[Diagnostic],
) -> None:
    value = scalar_field(fields, key)
    if value is not None and value not in allowed:
        diagnostics.append(
            Diagnostic(
                path,
                key_lines.get(key, 1),
                f"{key} '{value}' is not one of: {', '.join(allowed)}",
            )
        )


def validate_check_frontmatter(
    path: Path, text: str, diagnostics: list[Diagnostic]
) -> Frontmatter | None:
    """Parse and validate a check document's closed-schema YAML frontmatter."""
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
    check_id = scalar_field(fields, "id")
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

    category = scalar_field(fields, "category")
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
            empty_items = [
                index for index, item in enumerate(symptoms, start=1) if not item.strip()
            ]
            if empty_items:
                diagnostics.append(
                    Diagnostic(
                        path,
                        key_lines.get("symptoms", 1),
                        f"symptoms contains empty item(s) at position: "
                        f"{', '.join(map(str, empty_items))}",
                    )
                )
    return fields
