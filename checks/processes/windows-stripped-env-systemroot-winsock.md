---
id: windows-stripped-env-systemroot-winsock
category: processes
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (python, asyncio, pytest, node, go, ai-agents)
symptoms:
  - "`OSError: [WinError 10106] The requested service provider could not be loaded or initialized` on `import asyncio`, `socket.socket()`, or `ssl` in a subprocess"
  - "Test runners or sandboxes that construct a clean `env={...}` dict pass on Linux/macOS but crash immediately on Windows"
  - "Native tools fail to locate Winsock / crypto DLLs or `%SystemRoot%\\System32` when `SYSTEMROOT` is omitted from child process environments"
---

# Stripped Subprocess Environment Missing `SYSTEMROOT` (`WinError 10106`)

## Failure Mode

On Linux and macOS, test runners and agent sandboxes routinely spawn isolated child processes with a minimal `env={"PATH": ..., "HOME": ...}`. On Windows, Winsock (`ws2_32.dll`), Python's `asyncio`/`socket`, CryptoAPI, and COM require `SYSTEMROOT` (and often `COMSPEC`, `WINDIR`, `TEMP`, `TMP`) in the child's environment block. Omitting `SYSTEMROOT` causes `socket.socket()` and `import asyncio` to crash with `OSError: [WinError 10106] The requested service provider could not be loaded or initialized` even though the exact same code passes on POSIX.

## Detect (Read-Only)

```powershell
$hasSysRoot = [bool]([Environment]::GetEnvironmentVariable('SYSTEMROOT'))

$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$riskyEnvSites = @()
if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    $pyFiles = @(& git -C $repoRoot ls-files '*.py' | ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
    foreach ($file in $pyFiles) {
        $raw = Get-Content -Raw -LiteralPath $file -ErrorAction SilentlyContinue
        if (-not $raw) { continue }
        # Match complete single- or multi-line env={...} dictionary literals (no nested braces)
        foreach ($m in [regex]::Matches($raw, '(?ms)\benv\s*=\s*\{[^{}]*\}')) {
            if ($m.Value -notmatch '(?i)SYSTEMROOT|os\.environ') {
                $lineNum = ($raw.Substring(0, $m.Index) -split "`n").Count
                $riskyEnvSites += [PSCustomObject]@{
                    Path       = $file
                    LineNumber = $lineNum
                    Snippet    = ($m.Value -replace '\s+', ' ').Trim()
                }
            }
        }
    }
}

$status = if (-not $hasSysRoot -or $riskyEnvSites.Count -gt 0) { 'FAIL' } else { 'PASS' }

[PSCustomObject]@{
    Status              = $status
    HasSystemRoot       = $hasSysRoot
    SystemRoot          = $env:SYSTEMROOT
    RiskyCleanEnvSites  = $riskyEnvSites.Count
    Samples             = @($riskyEnvSites | Select-Object -First 10)
}
```

- **PASS**: `Status -eq 'PASS'` (`HasSystemRoot -eq $true` AND no tracked Python subprocess call constructs a hardcoded clean `env={...}` dict literal without forwarding `SYSTEMROOT` or inheriting `os.environ`).
- **FAIL**: `Status -eq 'FAIL'` (`SYSTEMROOT` missing in current env OR tracked Python files pass a complete `env={...}` literal without `SYSTEMROOT` / `os.environ`).
- **SKIP**: Not applicable.

## Fix

Whenever a test runner, sandbox, or agent harness builds a minimal environment dict for a child process on Windows, always preserve the minimal Windows OS runtime keys (`SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PATHEXT`, `TEMP`, `TMP`):

```python
import os, sys

def clean_env(overrides: dict[str, str]) -> dict[str, str]:
    env: dict[str, str] = {}
    if sys.platform == "win32":
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
            val = os.environ.get(key)
            if val:
                env[key] = val
    env.update(overrides)
    return env
```

## Verify

1. **Re-run the `Detect (Read-Only)` scan** to confirm `HasSystemRoot -eq $true` and `RiskyCleanEnvSites -eq 0`.
2. **Run the repaired test suite or subprocess wrapper on Windows** (the exact command or pytest node that previously threw `WinError 10106`) and confirm exit code `0` with no Winsock initialization error.
3. **Optional host prerequisite smoke test** (confirms Python + Winsock succeed when `SYSTEMROOT` is present):

```powershell
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'python not on PATH' }
    return
}
$out = & $py.Source -c "import os, subprocess, sys; env={'SYSTEMROOT': os.environ['SYSTEMROOT']}; r=subprocess.run([sys.executable, '-c', 'import asyncio, socket; print(1)'], env=env, capture_output=True, text=True); print(r.returncode, r.stdout.strip())" 2>&1
[PSCustomObject]@{
    ExitCode = $LASTEXITCODE
    Output   = ($out | Out-String).Trim()
}
```

- **PASS**: `Detect (Read-Only)` reports `Status -eq 'PASS'`, the repaired repository command/test exits `0` on Windows without `WinError 10106`, and (if run) the smoke test ends with `0 1`.

## Rollback

No persistent OS state is modified; revert code changes with `git checkout -- <file>` if needed.

## Edge Cases

- Windows child processes always inherit the parent's environment block unless an explicit environment dictionary is passed; `ShellExecuteEx` (`UseShellExecute = $true`) still inherits the parent process environment and does **not** refresh from the Registry (only `explorer.exe` listens to `WM_SETTINGCHANGE`).
- In Node.js/Bun (`child_process.spawn(..., { env })`) and Go (`exec.Cmd.Env`), the exact same rule applies: always copy `SYSTEMROOT` (and `WINDIR`/`COMSPEC`/`TEMP`/`TMP`) into any custom child `env` on Windows.
