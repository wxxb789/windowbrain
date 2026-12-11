# windowbrain harness

Repo-dev gate for this pure-Markdown repository. Consumers never execute it; it
validates the check registry, the harness self-tests, and tracked line endings
before any check or `checks/INDEX.md` change lands.

## Single command

```sh
uv run --script .harness/check.py
```

`check.py` resolves the repository root from `__file__`, so the command works
from the repo root, any subdirectory, and `$TEMP`
(`uv run --script <repo>/.harness/check.py`). PEP 723 metadata in
`.harness/check.py` and `.harness/validate_index.py` is the only dependency
path (`pyyaml>=6`, `markdown-it-py>=3`); there is no `requirements.txt`.

| Command | Behavior |
|---|---|
| `uv run --script .harness/check.py` | run all required checks in group `core` |
| `uv run --script .harness/check.py --group core` | explicit group selection (only `core` exists) |
| `uv run --script .harness/check.py --list` | print `id`, group, required, title |
| `uv run --script .harness/check.py --json` | one machine object: `schema_version`, `ok`, `partial`, `checks[]` |

Unknown flags, unknown groups, and extra arguments print usage to stderr and
exit `2` without running anything.

## Checks

| ID | Verifies |
|---|---|
| `validate-index` | `checks/INDEX.md` parity, frontmatter schema, relative links, and check-count claims via `.harness/validate_index.py` |
| `self-test` | unit tests in `.harness/tests/` (`test_validate_index.py`, `test_check_runner.py`) |
| `eol` | `git ls-files --eol` reports no `i/crlf` or `i/mixed` tracked text file |

## Verdict

Statuses are `PASS`, `FAIL`, `SKIP`, and `BOUNDARY`. Every check is required:
a `SKIP`/`BOUNDARY` on a required check rewrites to `FAIL`, and zero executed
checks fails. Output ends with `GATE: PASS`, `GATE: PASS (partial: ...)` for
optional checks only, or `GATE: FAIL`. Exit codes: `0` pass, `1` check
failure, `2` bad invocation or setup error. Failure output is bounded to 25
lines per check and 120 overall; the timing table is slowest-first.

## CI

`.github/workflows/ci.yml` runs exactly one step,
`uv run --script .harness/check.py`, on `ubuntu-latest` for pushes to `main`
and pull requests. The workflow restates no individual check; the CI-parity
test in `.harness/tests/test_check_runner.py` parses the workflow YAML and
fails if a raw check step reappears.

## Platform notes

- Windows: argv arrays only (no shell), executables resolved through
  `shutil.which`/`PATHEXT`, batch shims refused, child stdio redirected to temp
  files, deadlines enforced with `CREATE_NEW_PROCESS_GROUP` plus
  `taskkill /PID <pid> /T /F`, `CREATE_NO_WINDOW` on console children, and
  `os.path.realpath` for 8.3 short-path safety.
- Child output is normalized from CRLF to LF before parsing or printing.
- CI runs on Linux; Windows behavior is verified locally, not on every push.
