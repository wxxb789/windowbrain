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
  - New files committed as i/crlf or i/mixed in an LF repository despite clean git diff --check
  - git ls-files --eol reports w/crlf or i/mixed only on Windows checkouts
---

# Git Line Endings (`core.autocrlf`) & Python CRLF Writes

## Failure Mode

Git for Windows defaults to `core.autocrlf=true`, converting LF files to CRLF on checkout. Combined with `core.safecrlf=true` or `.gitattributes` pinning LF, AI agents editing files hit three recurring failures:

1. **Python text-mode translation**: `open(..., "w")` and `Path.write_text()` default to `newline=None`, which enables newline translation: every `\n` written is converted to `os.linesep` (`\r\n` on Windows). Passing `encoding="utf-8"` does not change this. Reading is translated too (`\r\n` becomes `\n`), so a read-modify-write silently rewrites line endings, and scripts that concatenate normalized text with raw CRLF text produce `i/mixed` blobs.
2. **`Path.write_text()` version gap**: the `newline` keyword was added to `Path.write_text()`/`Path.read_text()` in Python 3.10. On 3.9 and earlier the only byte-exact options are `write_bytes()` or `open(..., newline="\n")`.
3. **Checked-out CRLF shell scripts**: bash scripts, shims, and hooks checked out with CRLF fail in WSL/Git Bash/Linux CI with `^M: bad interpreter`.

`git diff --check` with the default `cr-at-eol` setting does not flag CRLF in newly added files; `git ls-files --eol` is the reliable detector.

## Detect (Read-Only)

```powershell
$hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)

$repoRoot = $null
if ($hasGit) {
    $candidate = (& git rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -eq 0) { $repoRoot = $candidate }
}
$inRepo = [bool]$repoRoot

$autoCrlf = if (-not $hasGit) { 'NO_GIT' }
    elseif ($inRepo) { (& git -C $repoRoot config --get core.autocrlf 2>$null) }
    else { (& git config --global --get core.autocrlf 2>$null) }
$safeCrlf = if (-not $hasGit) { 'NO_GIT' }
    elseif ($inRepo) { (& git -C $repoRoot config --get core.safecrlf 2>$null) }
    else { (& git config --global --get core.safecrlf 2>$null) }

$eol = if ($inRepo) { @(& git -C $repoRoot ls-files --eol 2>$null) } else { @() }
$indexBad = @($eol | Where-Object {
    $_ -match '^i/(?:crlf|mixed)\s' -and $_ -notmatch 'attr/[^\t]*eol=crlf'
} | Select-Object -First 10)
$worktreeBad = @($eol | Where-Object {
    $_ -match '\sw/(?:crlf|mixed)\s' -and $_ -notmatch 'attr/[^\t]*eol=crlf'
} | Select-Object -First 10)

$pyFiles = if ($inRepo) {
    @(& git -C $repoRoot ls-files '*.py' | ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
} else { @() }
$writeSites = @($pyFiles | ForEach-Object { Select-String -LiteralPath $_ -Pattern 'write_text\(|open\([^)]*["'']w' })
$needsNewline = {
    param([string]$Path, [int]$LineNumber)
    $lines = [IO.File]::ReadAllLines($Path)
    $end = [Math]::Min($lines.Count - 1, $LineNumber + 9)
    $window = $lines[($LineNumber - 1)..$end] -join "`n"
    ($window -notmatch 'newline\s*=') -and ($window -notmatch '["''](?:wb|rb)["'']')
}
$unsafeWrites = @($writeSites | Where-Object { & $needsNewline $_.Path $_.LineNumber } | Select-Object -First 20 Path, LineNumber, Line)

$status = if (-not $hasGit) { 'SKIP' }
    elseif ($autoCrlf -eq 'true' -or $indexBad.Count -gt 0 -or $unsafeWrites.Count -gt 0) { 'FAIL' }
    else { 'PASS' }

[PSCustomObject]@{
    Status                  = $status
    Git_CoreAutoCrlf        = $autoCrlf
    Git_CoreSafeCrlf        = $safeCrlf
    InGitRepo               = $inRepo
    IndexCrlfOrMixed        = $indexBad.Count
    WorktreeCrlfOrMixed     = $worktreeBad.Count
    UnsafePythonWrites      = $unsafeWrites.Count
    IndexSamples            = $indexBad
    WorktreeSamples         = $worktreeBad
    UnsafePythonWriteSites  = $unsafeWrites
}
```

- **PASS**: `Status -eq 'PASS'` (`Git_CoreAutoCrlf` is unset, `input`, or `false`; no `i/crlf` or `i/mixed` index entries outside explicit `eol=crlf` attributes; no Python text write whose call site lacks `newline=`).
- **FAIL**: `Status -eq 'FAIL'` (`Git_CoreAutoCrlf -eq 'true'`, or unexpected `i/crlf`/`i/mixed` index entries, or unsafe Python write sites).
- **SKIP**: `Status -eq 'SKIP'` (`git` is not installed).

## Fix

1. **Prevent Git from rewriting LF checkouts to CRLF** (a repository-local `core.autocrlf` overrides the global value; run the same command inside that repo without `--global`):

```powershell
git config --global core.autocrlf input
```

2. **Pass `newline="\n"` for agent-authored Python text writes on Windows** (Python 3.10+), or use byte-exact writes:

```python
from pathlib import Path

Path("target.md").write_text(content, encoding="utf-8", newline="\n")

with open("target.md", "w", encoding="utf-8", newline="\n") as handle:
    handle.write(content)

Path("target.md").write_bytes(content.encode("utf-8"))
```

3. **Pin LF at the repository level** when the project has an LF-only CI gate. The broad rule must precede specific overrides (later `.gitattributes` lines win):

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    $attrs = Join-Path $repoRoot '.gitattributes'
    $body = if (Test-Path -LiteralPath $attrs) { [IO.File]::ReadAllText($attrs) } else { '' }
    if ($body -notmatch '(?m)^\*\s+text=auto\s+eol=lf\s*$') {
        $updated = '* text=auto eol=lf' + "`n" + $body
        [IO.File]::WriteAllText($attrs, $updated, [Text.UTF8Encoding]::new($false))
    }
    & git -C $repoRoot add .gitattributes
}
```

Add binary and Windows-script exceptions below the root rule as needed, for example `*.cmd text eol=crlf`, `*.bat text eol=crlf`, and `*.png binary`.

4. **Normalize already-corrupted files and re-stage**:

```powershell
git add --renormalize .
```

5. **Verify the exact touched files before committing**:

```powershell
$touchedPaths = @('<path-1>', '<path-2>')
git ls-files --eol -- $touchedPaths
# Expect i/lf for every touched text file (i/crlf only for paths pinned by eol=crlf)
```

## Verify

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$touchedPaths = @('<path-1>', '<path-2>')
$inRepo = ($LASTEXITCODE -eq 0 -and $repoRoot)
$eol = if ($inRepo) { @(& git -C $repoRoot ls-files --eol -- $touchedPaths 2>$null) } else { @() }
$autoCrlf = if ($inRepo) { (& git -C $repoRoot config --get core.autocrlf 2>$null) } else { $null }

[PSCustomObject]@{
    Git_CoreAutoCrlf = $autoCrlf
    TouchedFileEol   = $eol
    BadIndexCount    = @($eol | Where-Object { $_ -match '^i/(?:crlf|mixed)\s' -and $_ -notmatch 'attr/[^\t]*eol=crlf' }).Count
}
```

- **PASS**: `Git_CoreAutoCrlf` is unset, `input`, or `false`, and every touched text file reports `i/lf` (except paths explicitly pinned to `eol=crlf`). Re-run `Detect (Read-Only)` and confirm `UnsafePythonWrites -eq 0`.

## Rollback

```powershell
# Restore Git for Windows default if a legacy Windows-only workflow requires CRLF checkouts
git config --global core.autocrlf true

# Remove a root rule added by this check (keep any pre-existing specific rules)
$attrs = Join-Path (& git rev-parse --show-toplevel) '.gitattributes'
$body = [IO.File]::ReadAllText($attrs)
[IO.File]::WriteAllText($attrs, ($body -replace '(?m)^\* text=auto eol=lf\r?\n', ''), [Text.UTF8Encoding]::new($false))

# Revert file rewrites
$touchedPaths = @('<path-1>', '<path-2>')
git checkout -- $touchedPaths
```

## Edge Cases

- The `Detect` block reads the effective `core.autocrlf` (system, global, and repository-local), so a repository-local `true` is reported even when the global value is `false`.
- Repositories with an explicit `.gitattributes` override `core.autocrlf` per path; honor `eol=lf`/`eol=crlf` rules over global settings.
- `.gitattributes` last-match-wins: put `* text=auto eol=lf` before `*.cmd text eol=crlf`-style exceptions.
- `open(..., newline="")` disables translation and keeps the exact newline bytes; binary mode (`"rb"`/`"wb"`) never translates.
- `Path.read_text()` also translates CRLF to LF; a byte-preserving edit must use `read_bytes()`/`write_bytes()`.
- The write-site scan inspects the call line plus the next 10 lines for `newline=`; options placed farther away require manual review.
- `git diff --check` with default `cr-at-eol` does not flag CRLF in newly added files; `git ls-files --eol` is authoritative.
- `.editorconfig` and `dotnet format` can disagree with LF-only CI when the local checkout is CRLF; keep `.editorconfig` aligned to the same rules.
- Repositories without a `.gitattributes` are not automatically defective; only add the root rule when the project actually enforces LF in CI.
