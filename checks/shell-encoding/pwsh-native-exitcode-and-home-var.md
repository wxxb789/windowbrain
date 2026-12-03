---
id: pwsh-native-exitcode-and-home-var
category: shell-encoding
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (powershell-5.1, pwsh, ai-agents)
symptoms:
  - "Pasted PowerShell block `& { $ErrorActionPreference = 'Stop'; native-cmd; next-step }` keeps running `next-step` even after `native-cmd` exits non-zero"
  - "`$LASTEXITCODE` stays `0` from an earlier command after a missing command throws, or reflects `Select-Object`/`tail` instead of the failing test runner when piped"
  - "Temporary script using `$home = ...` fails or leaves `$HOME` pointing at the real user profile before `Remove-Item -Recurse` because PowerShell variables are case-insensitive"
  - "PowerShell 5.1 `ConvertFrom-Json` does not enumerate JSON arrays in the pipeline, or `if (...) { @() }` assigns `$null` turning `+=` into string concatenation"
---

# PowerShell Native Exit Codes, Case-Insensitive `$home` & PS 5.1 Array Quirks

## Failure Mode

Three PowerShell runtime behaviors silently bypass error handling or corrupt state in AI-generated Windows scripts:
1. **`$ErrorActionPreference = 'Stop'` does not stop on native exit codes**: In Windows PowerShell 5.1 (and in `pwsh` 7 unless `$PSNativeCommandUseErrorActionPreference = $true`), `& { $ErrorActionPreference = 'Stop'; cmd /c exit 1; 'still-runs' }` still executes `'still-runs'`. Furthermore, `$LASTEXITCODE` is **not** reset when a command fails to launch, and piping a native command to `Select-Object` / `tail` can mask its exit code.
2. **Case-insensitive automatic `$HOME`**: Writing `$home = Join-Path $env:TEMP 'sandbox'` attempts to mutate the read-only automatic `$HOME` variable (or leaves `$HOME` pointing at the real user profile before `Remove-Item -Recurse`).
3. **Windows PowerShell 5.1 array traps**: `ConvertFrom-Json` on a JSON array returns the array as a single unenumerated object in the pipeline (unlike `pwsh` 7), and assigning an `if (...) { @() }` block whose branch emits an empty array can yield `$null` where subsequent `+=` turns into string concatenation.

## Detect (Read-Only)

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$lowerHomeHits = @()
if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    $psFiles = @(& git -C $repoRoot ls-files '*.ps1' '*.psm1' | ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
    if ($psFiles.Count -gt 0) {
        $lowerHomeHits = @($psFiles | Select-String -Pattern '(?-i)\$home\s*=' | Select-Object -First 10 Path, LineNumber, Line)
    }
}

$status = if ($lowerHomeHits.Count -gt 0) { 'FAIL' } else { 'PASS' }

[PSCustomObject]@{
    Status                  = $status
    PSVersion               = $PSVersionTable.PSVersion.ToString()
    LowercaseHomeAssignHits = $lowerHomeHits.Count
    SampleLowerHome         = $lowerHomeHits
}
```

- **PASS**: `Status -eq 'PASS'` (`LowercaseHomeAssignHits -eq 0`).
- **FAIL**: `Status -eq 'FAIL'` (tracked `.ps1`/`.psm1` files assign to `$home`).
- **SKIP**: Not applicable.

## Fix

1. **Check `$LASTEXITCODE` explicitly after every native CLI call** inside `& { ... }` blocks (works on both Windows PowerShell 5.1 and `pwsh` 7+; also set `$PSNativeCommandUseErrorActionPreference = $true` on `pwsh` 7.4+):

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $global:LASTEXITCODE = 0
    & git status --short
    if ($LASTEXITCODE -ne 0) { throw "git status failed with exit code $LASTEXITCODE" }
}
```

2. **Never name a temporary path variable `$home`**: use a distinct name such as `$tempHome` and verify it resolves under `[IO.Path]::GetTempPath()` before recursive deletion.

3. **Initialize collections explicitly** (`[System.Collections.Generic.List[object]]::new()` or `@(...)`) when targeting Windows PowerShell 5.1.

## Verify

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$psFiles = if ($LASTEXITCODE -eq 0 -and $repoRoot) { @(& git -C $repoRoot ls-files '*.ps1' '*.psm1' | ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ }) } else { @() }
$lowerHome = if ($psFiles.Count -gt 0) { @($psFiles | Select-String -Pattern '(?-i)\$home\s*=') } else { @() }
[PSCustomObject]@{
    RemainingLowerHomeHits = $lowerHome.Count
}
```

- **PASS**: `RemainingLowerHomeHits -eq 0`.

## Rollback

No persistent OS state is modified; revert script edits via `git checkout -- <file>` if needed.

## Edge Cases

- Windows PowerShell 5.1 (`powershell.exe`) does **not** have `$PSNativeCommandUseErrorActionPreference`; scripts targeting 5.1 (or ConstrainedLanguage environments) must always check `$LASTEXITCODE -ne 0` after native commands.
- Never pipe a test runner or native command through `Select-Object -Last N` or `tail` when its exit code matters; capture output to a variable or file and inspect `$LASTEXITCODE` directly.
