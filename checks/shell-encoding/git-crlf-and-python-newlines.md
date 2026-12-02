---
id: git-crlf-and-python-newlines
category: shell-encoding
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Git, Python scripts, cross-platform repos)
symptoms:
  - 'fatal: LF would be replaced by CRLF or CRLF would be replaced by LF (core.safecrlf)'
  - Whole-file diffs after Python Path.write_text() edits on Windows
  - 'bad interpreter: /bin/bash^M or broken shell scripts / git hooks after checkout'
  - New files committed as i/crlf in an LF repository despite clean git diff --check
---

# Git Line Endings (`core.autocrlf`) & Python CRLF Writes

## Failure Mode

Git for Windows defaults to `core.autocrlf=true`, converting LF files to CRLF on checkout. Combined with `core.safecrlf=true` or `.gitattributes` pinning LF, AI agents editing files hit two recurring failures:
1. **Python `Path.write_text()` defaults to `os.linesep` (`\r\n`) on Windows**: automated scripts rewriting JSON, YAML, Markdown, or shell files turn single-line edits into whole-file CRLF diffs, causing `git add` to abort under `core.safecrlf=true` or silently committing `i/crlf` new files.
2. **Checked-out CRLF shell scripts**: bash scripts, shims, and hooks checked out with CRLF fail in WSL/Git Bash/Linux CI with `^M: bad interpreter`.

## Detect (Read-Only)

```powershell
$hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
$autoCrlf = if ($hasGit) { (git config --global --get core.autocrlf 2>$null) } else { 'NO_GIT' }
$safeCrlf = if ($hasGit) { (git config --global --get core.safecrlf 2>$null) } else { 'NO_GIT' }
$inRepo   = $hasGit -and ((git rev-parse --is-inside-work-tree 2>$null) -eq 'true')
$crlfIdx  = if ($inRepo) {
  @(git ls-files --eol 2>$null | Where-Object { $_ -match '^i/crlf\s' } | Select-Object -First 10)
} else { @() }

[PSCustomObject]@{
  Git_CoreAutoCrlf   = $autoCrlf
  Git_CoreSafeCrlf   = $safeCrlf
  InGitRepo          = $inRepo
  IndexCrlfSample    = $crlfIdx.Count
}
```

- **PASS**: `Git_CoreAutoCrlf` is `'input'` or `'false'`, AND (if inside a repo with LF convention) `IndexCrlfSample -eq 0`.
- **FAIL**: `Git_CoreAutoCrlf -eq 'true'` (auto-converting checkouts to CRLF) OR unexpected `i/crlf` files found in an LF repo.
- **SKIP**: `git` is not installed.

## Fix

1. **Prevent Git from rewriting LF checkouts to CRLF**:
```powershell
git config --global core.autocrlf input
```

2. **For agent-authored Python file edits on Windows**, always pass `newline="\n"` (or use `read_bytes`/`write_bytes`):
```python
from pathlib import Path
Path("target.md").write_text(content, encoding="utf-8", newline="\n")
```

3. **Before committing new files in an LF repo**, verify index line endings:
```powershell
git ls-files --eol <new-or-edited-files>
# Expect i/lf for text files (except *.bat / *.cmd / *.ps1 if repo specifies crlf)
```

4. **Normalize already-corrupted working tree files** (inside a repo):
```powershell
git add --renormalize .
```

## Verify

Re-run `Detect (Read-Only)`.
- **PASS**: `Git_CoreAutoCrlf` is `'input'` (or `'false'`) and `git ls-files --eol <touched-files>` reports `i/lf`.

## Rollback

```powershell
# Restore Git for Windows default if a legacy Windows-only workflow requires CRLF checkouts
git config --global core.autocrlf true
```

## Edge Cases

- Repositories with an explicit `.gitattributes` (e.g., `* text=auto eol=lf`, `*.cmd text eol=crlf`) override `core.autocrlf` per path; always honor `.gitattributes` over global settings.
- `git diff --check` with default `cr-at-eol` does **not** flag CRLF in newly added files; `git ls-files --eol` is the reliable check.
