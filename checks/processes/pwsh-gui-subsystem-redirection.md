---
id: pwsh-gui-subsystem-redirection
category: processes
severity: medium
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (PowerShell, dual-mode GUI+CLI apps, Electron, Tauri, Rust/nsh)
symptoms:
  - "Running a Windows GUI-subsystem binary (`WINDOWS_GUI`, PE subsystem 2) with PowerShell redirection (`app.exe ... > out.json`) returns immediately with 0 bytes and empty `$LASTEXITCODE`"
  - "CLI subcommands on a desktop app work in `cmd /c` or when piped (`| Set-Content`), but silently produce empty output files under bare PowerShell `>` / `2>`"
---

# PowerShell Does Not Wait for `WINDOWS_GUI` Executables Under Bare Redirection

## Failure Mode

When a Windows executable is linked with the `WINDOWS_GUI` PE subsystem (`2`, e.g., Electron/Tauri/Rust `#![windows_subsystem = "windows"]` apps that also expose CLI subcommands), PowerShell treats direct invocation as an asynchronous GUI launch. Bare redirection (`& $exe subcmd > out.json`) returns immediately without waiting for process exit, leaving `out.json` empty (0 bytes) and `$LASTEXITCODE` unset/stale. Piping the command (`| Set-Content` / `| Out-String`), invoking via `cmd /c`, or using `Start-Process -Wait -PassThru -RedirectStandardOutput` forces PowerShell to wait for completion and capture both stdout and the true exit code.

## Detect (Read-Only)

```powershell
param([string]$ExePath)

if (-not $ExePath -or -not (Test-Path $ExePath)) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'Pass -ExePath pointing to a Windows .exe to inspect its PE subsystem' }
    return
}

$bytes = [IO.File]::ReadAllBytes((Resolve-Path $ExePath).Path)
$peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
$subsystem = [BitConverter]::ToUInt16($bytes, $peOffset + 24 + 68)
$label = switch ($subsystem) { 2 { 'WINDOWS_GUI' } 3 { 'WINDOWS_CUI' } default { "OTHER($subsystem)" } }

[PSCustomObject]@{
    Status    = if ($subsystem -eq 2) { 'FAIL' } else { 'PASS' }
    ExePath   = (Resolve-Path $ExePath).Path
    Subsystem = $label
    Note      = if ($subsystem -eq 2) { 'PowerShell bare > redirection will not wait; use pipeline, cmd /c, or Start-Process -Wait' } else { 'Console subsystem; PowerShell waits normally' }
}
```

- **PASS**: `Subsystem -eq 'WINDOWS_CUI'` (or caller scripts already use pipeline / `cmd /c` / `Start-Process -Wait`).
- **FAIL**: `Subsystem -eq 'WINDOWS_GUI'` and automation/docs invoke it in PowerShell with bare `>` / `2>` redirection.
- **SKIP**: No target `.exe` supplied.

## Fix

In PowerShell scripts, tests, and user-facing CLI docs targeting a `WINDOWS_GUI` binary, never use bare `>` / `2>` redirection. Use one of:

```powershell
# Option 1: Pipe through PowerShell (waits for exit and sets $LASTEXITCODE)
& $exePath report --json | Set-Content -Encoding utf8NoBOM out.json
$exitCode = $LASTEXITCODE

# Option 2: Run via cmd /c (waits for exit and propagates %ERRORLEVEL%)
cmd /c "`"$exePath`" report --json > out.json"
$exitCode = $LASTEXITCODE

# Option 3: Start-Process -Wait -PassThru with explicit stream redirection
$p = Start-Process -FilePath $exePath -ArgumentList @('report', '--json') -Wait -PassThru -NoNewWindow -RedirectStandardOutput out.json
$exitCode = $p.ExitCode
```

## Verify

```powershell
# Confirm the chosen invocation waits for exit and yields non-empty output + integer exit code
$sw = [Diagnostics.Stopwatch]::StartNew()
$out = & $exePath --version | Out-String
$code = $LASTEXITCODE
$sw.Stop()
[PSCustomObject]@{
    ExitCode   = $code
    OutputLen  = $out.Length
    ElapsedMs  = $sw.ElapsedMilliseconds
}
```

- **PASS**: `ExitCode` is an integer (not `$null`) and `OutputLen -gt 0` (for commands that write to stdout).

## Rollback

No system state is modified by this check; revert script changes if switching the binary back to `WINDOWS_CUI`.

## Edge Cases

- A `WINDOWS_GUI` binary that does not call `AttachConsole(ATTACH_PARENT_PROCESS)` or inherit redirected standard handles will still produce no console output on interactive terminals; handle redirection (pipeline or `Start-Process -RedirectStandardOutput`) supplies explicit pipe/file handles so stdout works reliably.
- See also `checks/processes/windows-console-window-flash.md` for why desktop apps choose `WINDOWS_GUI` in the first place.
