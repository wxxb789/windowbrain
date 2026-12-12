# windowbrain harness

Repo-dev gate for this pure-Markdown repository. Consumers never execute it; it
validates the check registry, harness self-tests, tracked line endings,
corporate-mirror/lockfile hygiene, and secret scanning before changes land.

## Single command

```sh
uv run --script .harness/check.py
```

`check.py` resolves the repository root from `__file__`, so it works from the
repo root, any subdirectory, and `$TEMP` (`uv run --script <repo>/.harness/check.py`).
PEP 723 metadata in `.harness/check.py` and `.harness/validate_index.py` is the
only dependency path (`pyyaml>=6`, `markdown-it-py>=3`); no `requirements.txt`.

| Command | Behavior |
|---|---|
| `uv run --script .harness/check.py` | run all checks in group `core` |
| `uv run --script .harness/check.py --group core` | explicit group selection |
| `uv run --script .harness/check.py --list` | print `id`, group, required, title |
| `uv run --script .harness/check.py --json` | machine JSON (`schema_version`, `ok`, `partial`, `checks[]`) |

Unknown flags, unknown groups, and extra arguments print usage to stderr and
exit `2` without running anything.

## Checks

| ID | Req | Verifies |
|---|---|---|
| `validate-index` | yes | `checks/INDEX.md` parity, frontmatter, relative links, count claims (in-process) |
| `self-test` | yes | `.harness/tests/test_*.py` run in parallel across test files |
| `eol` | yes | `git ls-files --eol` has zero `i/crlf` or `i/mixed` tracked files |
| `lockfile-hygiene` | yes | working-tree files have no corporate mirror URLs and lockfiles have no `sha1-` |
| `gitleaks` | opt | secret scan via committed `.gitleaks.toml` (`SKIP` locally if absent; `FAIL` in `CI=true`) |

## Layout

- `.harness/check.py` — gate runner and check registry
- `.harness/validate_index.py` — frontmatter and `checks/INDEX.md` validator
- `.harness/lib/frontmatter.py` — YAML frontmatter composer and schema checks
- `.harness/lib/markdown_links.py` — `markdown-it-py` parser, tables, link/count validation
- `.harness/lib/proc.py` — Windows-safe subprocess runner and working-tree staging
- `.harness/lib/hygiene.py` — `gitleaks` and lockfile/mirror hygiene checks
- `.harness/tests/` — unit tests and CI-parity proof

## Verdict

Statuses: `PASS`, `FAIL`, `SKIP`, `BOUNDARY`. Non-`PASS` on a required check
rewrites to `FAIL`; zero executed checks fails. Ends with `GATE: PASS`,
`GATE: PASS (partial: ...)` for optional checks, or `GATE: FAIL`. Exit codes:
`0` pass, `1` check failure, `2` bad invocation or setup error. Failure output
is bounded to 25 lines/check and 120 total; timing is slowest-first.

## CI

`.github/workflows/ci.yml` runs `uv run --script .harness/check.py` on
`ubuntu-latest` (with pinned SHA actions, a cached `uv`, and a pinned
`gitleaks`). The CI-parity test in `.harness/tests/test_ci_parity.py` parses
workflow YAML and asserts single-gate invocation, 100% 40-char SHA-pinned
`uses:`, top-level `contents: read`, a positive `timeout-minutes:` per job, a
`concurrency` group, and a `workflow_dispatch:` trigger.

## Platform notes

- Windows: argv arrays only (no shell), `shutil.which`/`PATHEXT`, batch shims
  refused, temp-file stdio, `CREATE_NEW_PROCESS_GROUP` + `taskkill /T /F`,
  `CREATE_NO_WINDOW`, and `os.path.realpath` for 8.3 short-path safety.
- Child output is normalized CRLF → LF before parsing or printing.
- CI runs on Linux; Windows behavior is verified locally, not on every push.
