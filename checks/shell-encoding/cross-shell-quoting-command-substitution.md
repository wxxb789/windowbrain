---
id: cross-shell-quoting-command-substitution
category: shell-encoding
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (PowerShell, Git Bash/MSYS2, cmd.exe, AI agent wrappers)
symptoms:
  - bash -lc "git commit -m 'it's fixed'" fails with unexpected EOF while looking for matching quote
  - 'A commit or PR body passed through double quotes gained an expanded date/path or lost a literal $(...) fragment'
  - "Text intended as data executed as a command on the wrong side of bash -c, pwsh -Command, or cmd /c"
  - "cmd /c '...' keeps the single quotes as literal characters and splits arguments on spaces"
---

# Cross-Shell Quoting, `$(...)` Substitution & Apostrophe Escaping

## Failure Mode

Windows agent tooling routinely passes text through three shells with incompatible quoting models, and each boundary re-parses the string:

| Shell | Literal string | Embed an apostrophe | Expands inside double quotes |
|---|---|---|---|
| Bash / POSIX sh | `'text'` | `'it'\''s'` | `$VAR`, `$(cmd)`, backticks |
| PowerShell | `'text'` | `'it''s'` | `$var`, `$(cmd)`; backtick is an escape, not substitution |
| cmd.exe | `"text"` | no escape mechanism (`'` is literal) | `%VAR%` before parsing |

Consequences when a command crosses a boundary:

1. **PowerShell to Bash**: `bash -c "git commit -m 'it's fixed'"` breaks because PowerShell hands Bash `it's fixed` and Bash sees an unbalanced apostrophe. `bash -c "echo $(Get-Date)"` expands in **PowerShell** first, so Bash never sees the substitution.
2. **PowerShell to `pwsh -Command`**: the outer PowerShell expands `$(...)` and `$var` before the child runs, silently changing the script the child receives.
3. **Bash to native Windows executables**: a Bash double-quoted `"$payload"` expands `$(...)` and backticks first; the native process receives the result, not the literal text.
4. **cmd.exe quoting**: `'...'` is not quoting at all. `cmd /c 'dir Program Files'` splits on spaces and passes the quote characters through.

Any prompt-, LLM-, or file-derived text containing `$(`, a backtick, or an apostrophe can therefore execute unintended commands or be silently corrupted. The resulting errors are misleading: `unexpected EOF while looking for matching quote`, missing words, or `'x' is not recognized as an internal or external command`.

## Detect (Read-Only)

```powershell
& {
    $repoRoot = (& git rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
        [PSCustomObject]@{ Status = 'SKIP'; Reason = 'Run inside a Git repository to audit cross-shell call sites' }
        return
    }

    $files = @(& git -C $repoRoot ls-files '*.ps1' '*.psm1' '*.cmd' '*.bat' |
        ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
    if ($files.Count -eq 0) {
        [PSCustomObject]@{ Status = 'SKIP'; Reason = 'No tracked PowerShell or batch scripts in repository' }
        return
    }

    $patterns = @(
        'bash(?:\.exe)?\s+-[A-Za-z]*c\s+"[^"]*[$`]'
        'sh(?:\.exe)?\s+-[A-Za-z]*c\s+"[^"]*[$`]'
        'wsl(?:\.exe)?\b.*bash.*-[A-Za-z]*c\s+"[^"]*[$`]'
        'pwsh(?:\.exe)?\s+-[Cc]ommand\s+"[^"]*\$[\(A-Za-z_]'
        "cmd(?:\.exe)?\s+/[cC]\s+'[^']*'"
        'bash(?:\.exe)?\s+-[A-Za-z]*c\s+"[^"]*%[A-Za-z_][A-Za-z0-9_]*%'
    )

    $risky = @($files | ForEach-Object { Select-String -LiteralPath $_ -Pattern $patterns } | Select-Object -First 20 Path, LineNumber, Line)
    $bashSources = @(Get-Command bash -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source } | Where-Object { $_ })

    [PSCustomObject]@{
        Status        = if ($risky.Count -gt 0) { 'FAIL' } else { 'PASS' }
        RiskyCount    = $risky.Count
        RiskyCallSites = $risky
        BashSources   = $bashSources
    }
}
```

- **PASS**: `Status -eq 'PASS'` (`RiskyCount -eq 0`: no tracked PowerShell/batch script interpolates `$(`/backticks/variables into an inner Bash, PowerShell, or `cmd` command line).
- **FAIL**: `Status -eq 'FAIL'` (`RiskyCount -gt 0`; inspect each hit and replace it with a file/stdin/here-string channel).
- **SKIP**: `Status -eq 'SKIP'` (not inside a Git repository, or no tracked `*.ps1`/`*.psm1`/`*.cmd`/`*.bat` files).

## Fix

1. **Stop embedding data in command lines; pass it through a file or stdin.**
   - PowerShell to native CLI text flags: `gh pr create --body-file <path>`, `git commit -F <path>`, `az rest --body @<path>`.
   - PowerShell to Bash: a single-quoted here-string piped to `bash -s -- <args>`; never `bash -c "..."`.
   - Bash to PowerShell: `pwsh -NoProfile -File script.ps1 <args>`; never `pwsh -Command "..."`.
   - PowerShell to `cmd.exe`: avoid it; invoke the real `.exe` from PowerShell with an argv array.

```powershell
[IO.File]::WriteAllText($bodyPath, $body, [Text.UTF8Encoding]::new($false))
gh pr create --title 'fix: quoting' --body-file $bodyPath
git commit -F $messagePath

@'
printf '%s\n' "$1"
'@ | bash -s -- $payload
```

2. **Escape apostrophes per shell** when a single-quoted literal is unavoidable:
   - PowerShell: `'it''s'`
   - Bash: `'it'\''s'`
   - Bash double quotes: `"it's"` keeps the apostrophe, but `$`, backtick, `\`, and interactive `!` still expand.
   - cmd.exe: there is no apostrophe escape; use `"` or leave cmd.

3. **Use stdin for `git commit` messages** so newlines and apostrophes never pass through a shell parser:

```powershell
@'
subject line with 'apostrophes'

body with $(literal) and `backticks`
'@ | git commit -F -
```

## Verify

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$files = if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    @(& git -C $repoRoot ls-files '*.ps1' '*.psm1' '*.cmd' '*.bat' | ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
} else { @() }
$patterns = @(
    'bash(?:\.exe)?\s+-[A-Za-z]*c\s+"[^"]*[$`]'
    'sh(?:\.exe)?\s+-[A-Za-z]*c\s+"[^"]*[$`]'
    'wsl(?:\.exe)?\b.*bash.*-[A-Za-z]*c\s+"[^"]*[$`]'
    'pwsh(?:\.exe)?\s+-[Cc]ommand\s+"[^"]*\$[\(A-Za-z_]'
    "cmd(?:\.exe)?\s+/[cC]\s+'[^']*'"
    'bash(?:\.exe)?\s+-[A-Za-z]*c\s+"[^"]*%[A-Za-z_][A-Za-z0-9_]*%'
)
$hits = if ($files.Count -gt 0) { @($files | ForEach-Object { Select-String -LiteralPath $_ -Pattern $patterns }) } else { @() }

$bash = Get-Command bash -All -ErrorAction SilentlyContinue |
    Where-Object { $_.Source -notmatch '(?i)\\(?:Windows\\System32|WindowsApps)\\bash\.exe$' } |
    Select-Object -First 1
$payload = 'apostrophe: it''s; substitution: $(Get-Date) and `tick`'
$roundTrip = $null
if ($bash) {
    $out = @'
printf '%s' "$1"
'@ | & $bash.Source -s -- $payload
    $roundTrip = (($out -join '') -eq $payload)
}

[PSCustomObject]@{
    RemainingRiskyCallSites = $hits.Count
    BashPath                = if ($bash) { $bash.Source } else { $null }
    VerbatimRoundTrip       = $roundTrip
}
```

- **PASS**: `RemainingRiskyCallSites -eq 0` AND (`VerbatimRoundTrip` is `$null` because no Git Bash is installed, or `$true`).

## Rollback

No persistent system state is modified. Revert script edits with `git checkout -- <file>`; restore any replaced inline invocation only if the target shell truly requires expansion.

## Edge Cases

- `$PSNativeCommandArgumentPassing = 'Standard'` (PowerShell 7.3+) changes quoting for native `.exe` arguments, not how `bash.exe`, `cmd.exe`, or `pwsh -Command` re-parse an embedded script.
- The PowerShell backtick-before-dollar trick (`` "`$(cmd)" ``) forces a literal `$(cmd)`, but it is fragile once quotes are nested; use a single-quoted string or a here-string instead.
- The stop-parsing token `--%` passes the remainder literally but disables variable expansion and behaves differently in `powershell.exe` and `pwsh`.
- `wsl.exe` adds another parse layer and path conversion; use `wsl -- bash -s --` with stdin (see `wsl-nested-quoting-and-mnt-io`).
- MSYS2 rewrites `/`-leading arguments before native Windows tools see them (see `runtime-crlf-jq-and-msys-pathconv`).
- Bash `!` history expansion applies only to interactive shells; `set +H` disables it in scripts.
- `pwsh` to `.cmd` wrappers truncates at newlines and splits `&`; use `--*-file` (see `pwsh-cmd-wrapper-arg-mangling`).
- Untrusted arguments that reach `.cmd`/`.bat` wrappers are a command-injection surface, not only a quoting bug (see `windows-cmd-shim-batbadbut-injection`).
- `Detect` is a single `& { ... }` block so its early `return` ends the whole scan. PowerShell executes blank-line-delimited chunks separately for piped (`-Command -`) or pasted input; without the wrapper the chunk after `return` still runs and emits a second `PASS` object after the `SKIP` one.
- The `Detect` scan covers tracked `*.ps1`, `*.psm1`, `*.cmd`, and `*.bat` files only; cross-shell invocations embedded in `.py`, `.ts`, `.js`, or `.sh` wrappers are outside the static scan.
