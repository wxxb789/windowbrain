"""Regression tests for scripts/validate-index.py.

Run with:
    uv run --with "pyyaml>=6" --with "markdown-it-py>=3" python3 -m unittest discover -s scripts -p 'test_*.py'
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = REPO_ROOT / "scripts" / "validate-index.py"


def _load_validator():
    spec = importlib.util.spec_from_file_location("validate_index", VALIDATOR_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load validator from {VALIDATOR_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


validate_index = _load_validator()


def _check_document(
    check_id: str,
    category: str,
    severity: str = "high",
    requires_admin: str = "false",
) -> str:
    return (
        "---\n"
        f"id: {check_id}\n"
        f"category: {category}\n"
        f"severity: {severity}\n"
        f"requires_admin: {requires_admin}\n"
        "shell: powershell\n"
        "reversible: true\n"
        "applies_to: Windows 10/11\n"
        "symptoms:\n"
        '  - "symptom one"\n'
        "  - symptom two\n"
        "---\n"
        "\n"
        f"# {check_id}\n"
        "\n"
        "## Detect (Read-Only)\n"
        "\n"
        "```powershell\n"
        "Write-Output ok\n"
        "```\n"
    )


def _fixture_files() -> dict[str, str]:
    return {
        "README.md": (
            "# Fixture\n"
            "\n"
            "2 checks across 2 categories today.\n"
            "\n"
            "See [GUIDE.md](GUIDE.md) and [INDEX](checks/INDEX.md).\n"
        ),
        "README.zh-CN.md": (
            "# Fixture\n"
            "\n"
            "共 2 个检查，覆盖 2 个分类。\n"
            "\n"
            "[English](README.md)\n"
        ),
        "GUIDE.md": (
            "# Guide\n"
            "\n"
            "Read [INDEX][index] and follow the checks.\n"
            "\n"
            "[index]: checks/INDEX.md\n"
        ),
        "checks/INDEX.md": (
            "# Checks Index\n"
            "\n"
            "Machine-readable registry of fixture checks.\n"
            "\n"
            "## Registered Checks\n"
            "\n"
            "| ID | Category | Severity | Requires Admin | Path | Key Symptoms |\n"
            "|---|---|---|---|---|---|\n"
            "| `utf8-console` | `shell-encoding` | `high` | `false` | "
            "`checks/shell-encoding/utf8-console.md` | Mojibake |\n"
            "| `long-paths` | `paths-fs` | `high` | `true` | "
            "`checks/paths-fs/long-paths.md` | `ENAMETOOLONG` |\n"
        ),
        "checks/shell-encoding/utf8-console.md": _check_document(
            "utf8-console", "shell-encoding"
        ),
        "checks/paths-fs/long-paths.md": _check_document(
            "long-paths", "paths-fs", requires_admin="true"
        ),
    }


class FixtureTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        for rel, content in _fixture_files().items():
            self._write(rel, content)

    def _write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")

    def _replace(self, rel: str, old: str, new: str) -> None:
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")

    def _append(self, rel: str, addition: str) -> None:
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        path.write_text(text + addition, encoding="utf-8", newline="\n")

    def _messages(self) -> list[str]:
        return [item.render(self.root) for item in validate_index.validate_repo(self.root)]

    def _assert_message(self, needle: str) -> None:
        messages = self._messages()
        self.assertTrue(
            any(needle in message for message in messages),
            f"expected {needle!r} in diagnostics:\n" + "\n".join(messages),
        )


class GoldenAndLiveTests(FixtureTestCase):
    def test_golden_fixture_passes(self) -> None:
        self.assertEqual([], self._messages())

    def test_live_repository_passes(self) -> None:
        messages = [item.render(REPO_ROOT) for item in validate_index.validate_repo(REPO_ROOT)]
        self.assertEqual([], messages)

    def test_cli_exit_codes(self) -> None:
        command = [sys.executable, str(VALIDATOR_PATH), str(self.root)]
        passed = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", timeout=60
        )
        self.assertEqual(0, passed.returncode, passed.stderr)
        self.assertIn("validate-index: OK", passed.stdout)

        self._append("GUIDE.md", "\n[Broken](nope.md)\n")
        failed = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", timeout=60
        )
        self.assertEqual(1, failed.returncode)
        self.assertIn("relative link target 'nope.md' does not exist", failed.stdout)


class MutationTests(FixtureTestCase):
    def test_unindexed_check_fails(self) -> None:
        self._write(
            "checks/shell-encoding/extra-check.md",
            _check_document("extra-check", "shell-encoding"),
        )
        self._assert_message(
            "check 'checks/shell-encoding/extra-check.md' is not registered in checks/INDEX.md"
        )

    def test_missing_index_path_fails(self) -> None:
        self._replace(
            "checks/INDEX.md",
            "`checks/paths-fs/long-paths.md`",
            "`checks/paths-fs/missing.md`",
        )
        self._assert_message(
            "registered path 'checks/paths-fs/missing.md' does not exist on disk"
        )

    def test_frontmatter_identity_and_enum_failures(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(check, "id: utf8-console", "id: utf8-wrong")
        self._replace(check, "category: shell-encoding", "category: paths-fs")
        self._replace(check, "severity: high", "severity: critical")
        self._assert_message(
            "checks/shell-encoding/utf8-console.md:2: id 'utf8-wrong' "
            "does not match filename slug 'utf8-console'"
        )
        self._assert_message("does not match filename slug 'utf8-console'")
        self._assert_message("does not match parent directory 'shell-encoding'")
        self._assert_message("severity 'critical' is not one of: high, medium, low")

    def test_empty_and_list_scalar_values_fail(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(check, "severity: high", "severity:")
        self._replace(check, "requires_admin: false", "requires_admin:\n  - true")
        self._assert_message("severity must not be empty")
        self._assert_message("requires_admin must be a single value, not a list")

    def test_unterminated_quoted_frontmatter_fails(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(check, "applies_to: Windows 10/11", 'applies_to: "Windows 10/11')
        self._assert_message("invalid frontmatter YAML")

    def test_unquoted_colon_in_frontmatter_value_reports_yaml_line(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(check, "applies_to: Windows 10/11", "applies_to: Windows: 10/11")
        self._assert_message(
            "checks/shell-encoding/utf8-console.md:8: invalid frontmatter YAML:"
        )

    def test_multiline_frontmatter_scalar_is_valid(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(
            check,
            "applies_to: Windows 10/11",
            "applies_to: >-\n  Windows 10/11",
        )
        self.assertEqual([], self._messages())

    def test_quoted_frontmatter_values_are_valid(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(check, "id: utf8-console", 'id: "utf8-console"')
        self._replace(
            check, "applies_to: Windows 10/11", 'applies_to: "Windows 10/11"'
        )
        self.assertEqual([], self._messages())

    def test_duplicate_frontmatter_key_reports_second_line(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(check, "severity: high\n", "severity: high\nseverity: low\n")
        self._assert_message(
            "checks/shell-encoding/utf8-console.md:5: duplicate frontmatter key 'severity'"
        )

    def test_frontmatter_link_like_text_is_not_validated(self) -> None:
        check = "checks/shell-encoding/utf8-console.md"
        self._replace(
            check,
            "  - symptom two",
            '  - "see [missing](nope-frontmatter.md)"',
        )
        self.assertEqual([], self._messages())

    def test_bom_before_frontmatter_reports_clear_diagnostic(self) -> None:
        check = self.root / "checks/shell-encoding/utf8-console.md"
        text = check.read_text(encoding="utf-8")
        check.write_text("\ufeff" + text, encoding="utf-8", newline="\n")
        self._assert_message("must not start with a UTF-8 BOM")

    def test_index_field_mismatch_fails(self) -> None:
        self._replace(
            "checks/INDEX.md",
            "| `utf8-console` | `shell-encoding` | `high` | `false` |",
            "| `utf8-console` | `shell-encoding` | `medium` | `false` |",
        )
        self._replace(
            "checks/INDEX.md",
            "| `medium` | `false` | `checks/shell-encoding/utf8-console.md` |",
            "| `medium` | `true` | `checks/shell-encoding/utf8-console.md` |",
        )
        self._assert_message(
            "severity 'medium' does not match frontmatter severity 'high'"
        )
        self._assert_message(
            "requires_admin 'true' does not match frontmatter requires_admin 'false'"
        )

    def test_duplicate_registry_path_fails(self) -> None:
        index = self.root / "checks/INDEX.md"
        text = index.read_text(encoding="utf-8")
        row = next(line for line in text.splitlines() if "`utf8-console`" in line)
        index.write_text(
            text.replace(row + "\n", row + "\n" + row + "\n", 1),
            encoding="utf-8",
            newline="\n",
        )
        self._assert_message(
            "path 'checks/shell-encoding/utf8-console.md' is registered more than once"
        )

    def test_duplicate_id_fails(self) -> None:
        self._write(
            "checks/paths-fs/utf8-console.md",
            _check_document("utf8-console", "paths-fs"),
        )
        self._replace(
            "checks/INDEX.md",
            "| `long-paths` |",
            "| `utf8-console` | `paths-fs` | `high` | `false` | "
            "`checks/paths-fs/utf8-console.md` | Duplicate ID |\n"
            "| `long-paths` |",
        )
        self._assert_message("ID 'utf8-console' is registered more than once")

    def test_broken_relative_link_fails(self) -> None:
        self._append("GUIDE.md", "\n[Missing](checks/does-not-exist.md)\n")
        self._assert_message(
            "relative link target 'checks/does-not-exist.md' does not exist"
        )

    def test_broken_reference_style_link_fails(self) -> None:
        self._append(
            "GUIDE.md",
            "\nRead [missing][check].\n\n[check]: checks/does-not-exist.md\n",
        )
        self._assert_message(
            "GUIDE.md:9: relative link target 'checks/does-not-exist.md' does not exist"
        )

    def test_powershell_static_call_is_not_a_reference_link(self) -> None:
        self._append(
            "GUIDE.md",
            "\n[Environment]::SetEnvironmentVariable('A', 'B')\n"
            "\n[IO.File]::Exists($path)\n",
        )
        self.assertEqual([], self._messages())

    def test_windows_style_links_fail(self) -> None:
        self._append("GUIDE.md", "\n[Index](checks\\INDEX.md)\n\n[Guide](guide.md)\n")
        messages = self._messages()
        self.assertTrue(
            any("must use forward slashes" in message for message in messages), messages
        )
        self.assertTrue(
            any(
                "guide.md" in message
                and ("does not match on-disk path casing" in message or "does not exist" in message)
                for message in messages
            ),
            messages,
        )

    def test_chinese_prose_links_are_validated(self) -> None:
        self._append("README.zh-CN.md", "\n详见[缺失](checks/missing-cn.md)\n")
        self._assert_message("relative link target 'checks/missing-cn.md' does not exist")

    def test_code_spans_and_fences_are_ignored(self) -> None:
        self._append(
            "GUIDE.md",
            "\nText with ``[a](nope-inline.md)`` and `[b](nope-code.md)`.\n"
            "\n```text\n[broken](nope-fence.md)\n```\n"
            "\n```text\n```powershell\n[broken](nope-nested.md)\n```\n"
            "\n[Query](GUIDE.md?plain=1)\n",
        )
        self.assertEqual([], self._messages())

    def test_indented_fence_inside_fence_does_not_close_it(self) -> None:
        self._append(
            "GUIDE.md",
            "\n```text\n    ```\n[broken](nope-indented-close.md)\n```\n",
        )
        self.assertEqual([], self._messages())

    def test_indented_code_block_links_are_ignored(self) -> None:
        self._append("GUIDE.md", "\n    [broken](nope-indented-code.md)\n")
        self.assertEqual([], self._messages())

    def test_inline_link_reports_exact_line_in_multiline_paragraph(self) -> None:
        self._append(
            "GUIDE.md",
            "\nParagraph first line\n[Missing](nope-second-line.md)\n",
        )
        self._assert_message(
            "GUIDE.md:8: relative link target 'nope-second-line.md' does not exist"
        )

    def test_inline_link_line_ignores_matching_code_span(self) -> None:
        self._append(
            "GUIDE.md",
            "\n`[code](nope-locator.md)`\n[real](nope-locator.md)\n",
        )
        self._assert_message(
            "GUIDE.md:8: relative link target 'nope-locator.md' does not exist"
        )

    def test_inline_link_line_handles_balanced_parentheses(self) -> None:
        self._append("GUIDE.md", "\nText\n[Bad](nope(one).md)\n")
        self._assert_message(
            "GUIDE.md:8: relative link target 'nope(one).md' does not exist"
        )

    def test_nested_image_line_is_reported(self) -> None:
        self._append(
            "GUIDE.md",
            "\nText\n[![alt](nope-image.png)](GUIDE.md)\n",
        )
        self._assert_message(
            "GUIDE.md:8: relative link target 'nope-image.png' does not exist"
        )

    def test_table_cells_accept_escaped_pipes(self) -> None:
        self._replace(
            "checks/INDEX.md",
            "`ENAMETOOLONG`",
            "`a\\|b`, `x\\|y`",
        )
        self.assertEqual([], self._messages())

    def test_index_row_with_missing_last_column_fails(self) -> None:
        self._replace("checks/INDEX.md", "| Mojibake |", "|")
        self._assert_message(
            "checks/INDEX.md:9: expected 6 table cells, found 5"
        )

    def test_index_row_with_extra_column_fails(self) -> None:
        self._replace("checks/INDEX.md", "| Mojibake |", "| Mojibake | Extra |")
        self._assert_message(
            "checks/INDEX.md:9: expected 6 table cells, found 7"
        )

    def test_incidental_count_phrases_are_ignored(self) -> None:
        self._append("GUIDE.md", "\nRun 3 checks in shell-encoding during triage.\n")
        self.assertEqual([], self._messages())

    def test_count_phrases_inside_code_are_ignored(self) -> None:
        self._append(
            "GUIDE.md",
            "\n`3 checks across 3 categories`\n\n```text\n3 checks across 3 categories\n```\n",
        )
        self.assertEqual([], self._messages())

    def test_check_count_drift_fails(self) -> None:
        self._replace("README.md", "2 checks", "3 checks")
        self._assert_message("claims 3 checks but the repository contains 2")

    def test_category_count_drift_fails(self) -> None:
        self._replace("README.md", "2 categories", "3 categories")
        self._assert_message("claims 3 categories but checks exist in 2")

    def test_chinese_count_drift_fails(self) -> None:
        self._replace("README.zh-CN.md", "共 2 个检查", "共 3 个检查")
        self._assert_message("claims 3 checks but the repository contains 2")

    def test_exact_case_helper_rejects_wrong_case(self) -> None:
        root = self.root.resolve()
        self.assertTrue(validate_index._has_exact_case(root, root / "GUIDE.md"))
        self.assertFalse(validate_index._has_exact_case(root, root / "guide.md"))


if __name__ == "__main__":
    unittest.main()
