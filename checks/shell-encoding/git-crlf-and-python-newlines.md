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

$autoCrlf = if (-not $hasGit) {
    'NO_GIT'
} elseif ($inRepo) {
    (& git -C $repoRoot config --get core.autocrlf 2>$null)
} else {
    (& git config --global --get core.autocrlf 2>$null)
}
$safeCrlf = if (-not $hasGit) {
    'NO_GIT'
} elseif ($inRepo) {
    (& git -C $repoRoot config --get core.safecrlf 2>$null)
} else {
    (& git config --global --get core.safecrlf 2>$null)
}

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

# Blank string literals and comments in place so parentheses can be balanced on the masked text.
$maskLiterals = {
    param([string]$Text)
    $chars = $Text.ToCharArray()
    $i = 0
    while ($i -lt $chars.Length) {
        if ($chars[$i] -eq [char]'#') {
            while ($i -lt $chars.Length -and $chars[$i] -ne [char]"`n") { $chars[$i] = ' '; $i++ }
            continue
        }
        if ($chars[$i] -eq [char]"'" -or $chars[$i] -eq [char]'"') {
            $delimiter = $chars[$i]
            $width = 1
            if ($i + 2 -lt $chars.Length -and $chars[$i + 1] -eq $delimiter -and $chars[$i + 2] -eq $delimiter) { $width = 3 }
            for ($k = 0; $k -lt $width; $k++) { $chars[$i + $k] = ' ' }
            $i += $width
            while ($i -lt $chars.Length) {
                if ($chars[$i] -eq [char]'\') {
                    $chars[$i] = ' '
                    if ($i + 1 -lt $chars.Length) {
                        if ($chars[$i + 1] -ne [char]"`n") { $chars[$i + 1] = ' ' }
                        $i += 2
                    } else { $i++ }
                    continue
                }
                if ($chars[$i] -eq $delimiter) {
                    $closing = 1
                    if ($width -eq 3 -and $i + 2 -lt $chars.Length -and $chars[$i + 1] -eq $delimiter -and $chars[$i + 2] -eq $delimiter) { $closing = 3 }
                    if ($width -eq 1 -or $closing -eq 3) {
                        for ($k = 0; $k -lt $closing; $k++) { $chars[$i + $k] = ' ' }
                        $i += $closing
                        break
                    }
                }
                if ($chars[$i] -ne [char]"`n" -and $chars[$i] -ne [char]"`r") { $chars[$i] = ' ' }
                $i++
            }
            continue
        }
        $i++
    }
    -join $chars
}

$findUnsafeWrites = {
    param([string]$Path)
    $text = [IO.File]::ReadAllText($Path)
    $masked = & $maskLiterals $text
    $lines = $text -split "`r?`n"
    foreach ($match in [regex]::Matches($masked, '(?<![\w.])open\s*\(|\.write_text\s*\(')) {
        $openIndex = $masked.IndexOf('(', $match.Index)
        $depth = 1
        $closeIndex = -1
        for ($i = $openIndex + 1; $i -lt $masked.Length; $i++) {
            if ($masked[$i] -eq [char]'(') {
                $depth++
            } elseif ($masked[$i] -eq [char]')') {
                $depth--
                if ($depth -eq 0) { $closeIndex = $i; break }
            }
        }
        if ($closeIndex -lt 0) { continue }

        $bodyMasked = $masked.Substring($openIndex + 1, $closeIndex - $openIndex - 1)
        $bodyRaw = $text.Substring($openIndex + 1, $closeIndex - $openIndex - 1)
        $starts = New-Object 'System.Collections.Generic.List[int]'
        $starts.Add(0)
        $depth = 0
        for ($i = 0; $i -lt $bodyMasked.Length; $i++) {
            $char = $bodyMasked[$i]
            if ($char -eq [char]'(' -or $char -eq [char]'[' -or $char -eq [char]'{') {
                $depth++
            } elseif ($char -eq [char]')' -or $char -eq [char]']' -or $char -eq [char]'}') {
                $depth--
            } elseif ($char -eq [char]',' -and $depth -eq 0) {
                $starts.Add($i + 1)
            }
        }
        $arguments = @()
        for ($index = 0; $index -lt $starts.Count; $index++) {
            $start = $starts[$index]
            $end = if ($index + 1 -lt $starts.Count) { $starts[$index + 1] - 1 } else { $bodyRaw.Length }
            $arguments += $bodyRaw.Substring($start, $end - $start).Trim()
        }

        $keyword = @{}
        $positional = @()
        foreach ($argument in $arguments) {
            $assignment = [regex]::Match($argument, '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)')
            if ($assignment.Success) {
                $keyword[$assignment.Groups[1].Value] = $argument.Substring($assignment.Length).Trim()
            } elseif ($argument) {
                $positional += $argument
            }
        }

        $unsafe = $false
        if ($match.Value -like '.write_text*') {
            if (-not $keyword.ContainsKey('newline') -and $positional.Count -lt 4) {
                $unsafe = $true
            } elseif ($keyword.ContainsKey('newline') -and $keyword['newline'] -match '^(?i)None$') {
                $unsafe = $true
            }
        } else {
            $mode = $keyword['mode']
            if (-not $mode -and $positional.Count -ge 2) { $mode = $positional[1] }
            if ($mode) {
                $literal = [regex]::Match($mode, '^\s*[''""]([^''""]*)[''""]\s*$')
                if ($literal.Success) {
                    $modeText = $literal.Groups[1].Value
                    if ($modeText -match '[wax+]' -and $modeText -notmatch '[bB]') {
                        if (-not $keyword.ContainsKey('newline')) {
                            $unsafe = $true
                        } elseif ($keyword['newline'] -match '^(?i)None$') {
                            $unsafe = $true
                        }
                    }
                }
            }
        }
        if ($unsafe) {
            $lineNumber = ([regex]::Matches($text.Substring(0, $match.Index), [char]"`n")).Count + 1
            [PSCustomObject]@{
                Path       = $Path
                LineNumber = $lineNumber
                Line       = $lines[$lineNumber - 1]
            }
        }
    }
}

$unsafeWrites = @($pyFiles | ForEach-Object { & $findUnsafeWrites $_ } | Select-Object -First 20 Path, LineNumber, Line)

$status = if (-not $hasGit) {
    'SKIP'
} elseif ($autoCrlf -eq 'true' -or $indexBad.Count -gt 0 -or $unsafeWrites.Count -gt 0) {
    'FAIL'
} else {
    'PASS'
}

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

- **PASS**: `Status -eq 'PASS'` (`Git_CoreAutoCrlf` is unset, `input`, or `false`; no `i/crlf` or `i/mixed` index entries outside explicit `eol=crlf` attributes; no Python text write whose call expression lacks an explicit `newline=`).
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

3. **Pin LF at the repository level** when the project has an LF-only CI gate. The broad rule must precede specific overrides (later `.gitattributes` lines win). The snippet refuses to prepend the rule while a tracked `.gitattributes` already differs from `HEAD`, so `Rollback` only ever reverts the rule it added instead of your uncommitted rules:

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    $attrs = Join-Path $repoRoot '.gitattributes'
    $body = if (Test-Path -LiteralPath $attrs) { [IO.File]::ReadAllText($attrs) } else { '' }
    if ($body -notmatch '(?m)^\*\s+text=auto\s+eol=lf\s*$') {
        $drift = @(& git -C $repoRoot status --porcelain -- .gitattributes 2>$null |
            Where-Object { $_ -notmatch '^\?\?' })
        if ($drift.Count -gt 0) {
            throw ".gitattributes already differs from HEAD ($($drift[0].Trim())); commit or stash it so Rollback restores the committed file instead of discarding your rules."
        }
        $updated = '* text=auto eol=lf' + "`n" + $body
        [IO.File]::WriteAllText($attrs, $updated, [Text.UTF8Encoding]::new($false))
    }
    & git -C $repoRoot add .gitattributes
}
```

Add binary and Windows-script exceptions below the root rule as needed, for example `*.cmd text eol=crlf`, `*.bat text eol=crlf`, and `*.png binary`.

4. **Normalize already-corrupted files and re-stage** (refuses a working tree with any change other than `.gitattributes`, because `git add --renormalize .` stages every modified tracked file; commit or stash unrelated work, or scope the command with `git add --renormalize -- <paths>`):

```powershell
& {
    $repoRoot = (& git rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
        throw 'Run this inside the repository.'
    }
    $unrelated = @(& git -C $repoRoot status --porcelain 2>$null |
        Where-Object { ($_.Substring(3).Trim('"')) -ne '.gitattributes' })
    if ($unrelated.Count -gt 0) {
        throw "Working tree has $($unrelated.Count) unrelated change(s); commit or stash them, or scope the renormalize: git add --renormalize -- <paths>"
    }
    & git -C $repoRoot add --renormalize .
}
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
& {
    # Restore Git for Windows default if a legacy Windows-only workflow requires CRLF checkouts
    git config --global core.autocrlf true

    # Remove a root rule added by this check (keep any pre-existing specific rules)
    $repoRoot = (& git rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
        throw 'Run this rollback inside the repository.'
    }
    $attrs = Join-Path $repoRoot '.gitattributes'
    # Fix refuses to run while a tracked .gitattributes differs from HEAD, so only its own rule is reverted here.
    # Do not edit .gitattributes between Fix and Rollback; the checkout below restores HEAD for that path.
    # rev-parse --quiet keeps this silent for stderr-as-terminating-error sessions (PowerShell 5.1 with $ErrorActionPreference='Stop').
    & git -C $repoRoot rev-parse --verify --quiet 'HEAD:.gitattributes' > $null
    if ($LASTEXITCODE -eq 0) {
        & git -C $repoRoot checkout HEAD -- .gitattributes
    } elseif (Test-Path -LiteralPath $attrs) {
        $body = [IO.File]::ReadAllText($attrs)
        $stripped = $body -replace '(?m)^\* text=auto eol=lf\r?\n', ''
        [IO.File]::WriteAllText($attrs, $stripped, [Text.UTF8Encoding]::new($false))
        & git -C $repoRoot rm --cached --quiet --force -- .gitattributes 2>$null
        if (-not $stripped.Trim()) {
            Remove-Item -LiteralPath $attrs -Force
        }
    }

    # Revert file rewrites from HEAD, not from the index: git add --renormalize staged the LF blobs there.
    $touchedPaths = @('<path-1>', '<path-2>')
    git checkout HEAD -- $touchedPaths
}
```

## Edge Cases

- The `Detect` block reads the effective `core.autocrlf` (system, global, and repository-local), so a repository-local `true` is reported even when the global value is `false`.
- Repositories with an explicit `.gitattributes` override `core.autocrlf` per path; honor `eol=lf`/`eol=crlf` rules over global settings.
- `.gitattributes` last-match-wins: put `* text=auto eol=lf` before `*.cmd text eol=crlf`-style exceptions.
- `open(..., newline="")` disables translation and keeps the exact newline bytes; binary mode (`"rb"`/`"wb"`) never translates.
- `Path.read_text()` also translates CRLF to LF; a byte-preserving edit must use `read_bytes()`/`write_bytes()`.
- The write-site scan balances each `open(...)`/`write_text(...)` call and inspects only that call expression; calls whose mode is not a string literal (`open(path, mode_var)`) and wrappers such as `codecs.open` are not classified and require manual review.
- `Fix` step 3 throws while a tracked `.gitattributes` already differs from `HEAD` (modified, staged, or partially staged), so its prepended rule is the only attribute change `Rollback` has to undo; commit or stash your rules, re-run `Fix`, and leave `.gitattributes` untouched until the rollback.
- Rollback restores the committed `.gitattributes` when one exists; when `Fix` created the file from scratch, Rollback strips the rule, unstages the path, and deletes the file only if no other rules remain, so a pre-existing untracked file keeps its content.
- Rollback restores renormalized paths with `git checkout HEAD -- <paths>`, which resets index and working tree together; a plain `git checkout -- <paths>` takes the version from the index, which is exactly the LF blob `git add --renormalize` staged, so the normalization would survive as a staged change. `HEAD` is the pre-fix state only because step 4 refuses a tree whose files already differ from it, and only until someone commits the renormalization.
- `Fix` step 4 and `Rollback` are single `& { ... }` blocks so their `throw` guards halt the whole snippet under `-File`, `-Command -`, and interactive paste; unwrapped, the later blank-line-delimited chunks would still stage or revert files after the guard rejected the tree.
- `git diff --check` with default `cr-at-eol` does not flag CRLF in newly added files; `git ls-files --eol` is authoritative.
- `.editorconfig` and `dotnet format` can disagree with LF-only CI when the local checkout is CRLF; keep `.editorconfig` aligned to the same rules.
- Repositories without a `.gitattributes` are not automatically defective; only add the root rule when the project actually enforces LF in CI.
