---
id: windows-detached-daemon-handle-inheritance
category: processes
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (dotnet, python, node, rust, zig, ai-agents)
symptoms:
  - "Caller calling `ReadToEnd()`, `subprocess.run(..., capture_output=True)`, or agent Bash tool hangs indefinitely after a CLI spawns a background daemon and exits"
  - "Parent test runner or CI step times out waiting for stdout/stderr EOF even though the short-lived CLI process has already terminated"
  - "`.NET` `Process.Start` or Win32 `CreateProcessW(..., bInheritHandles=TRUE)` leaks redirected pipe write handles into a long-lived background daemon"
---

# Detached Daemon Inheriting Stdout/Stderr Pipe Handles (`ReadToEnd` Deadlock)

## Failure Mode

When an AI coding agent, test runner, or parent process executes a CLI with redirected `stdout`/`stderr` pipes (`capture_output=True`, `RedirectStandardOutput = true`), and that CLI spawns a long-lived background daemon on Windows, **handle inheritance** (`CreateProcessW` with `bInheritHandles = TRUE` — the default in `.NET` `Process.Start` and naive Win32 wrappers) duplicates the caller's pipe write-ends into the daemon. Even after the CLI exits, the pipe stays open until the daemon exits, causing the caller's `ReadToEnd()` / agent tool call to hang forever.

## Detect (Read-Only)

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'Run inside a Git repository to audit daemon spawn sites' }
    return
}

$codeFiles = @(& git -C $repoRoot ls-files '*.py' '*.cs' '*.fs' '*.rs' '*.ts' '*.js' |
    ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
if ($codeFiles.Count -eq 0) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'No tracked source files found' }
    return
}

$pyInherit = @($codeFiles | Where-Object { $_ -match '\.py$' } |
    Select-String -Pattern 'subprocess\.Popen\(' |
    Where-Object { $_.Line -match 'close_fds\s*=\s*False' })
$win32Inherit = @($codeFiles | Select-String -Pattern 'CreateProcessW?\(' |
    Where-Object { $_.Line -match 'bInheritHandles\s*[:=]\s*(true|TRUE|1)' })

$status = if ($pyInherit.Count -gt 0 -or $win32Inherit.Count -gt 0) { 'FAIL' } else { 'PASS' }

[PSCustomObject]@{
    Status                 = $status
    PythonCloseFdsFalse    = $pyInherit.Count
    Win32InheritTrue       = $win32Inherit.Count
    Samples                = @($pyInherit + $win32Inherit | Select-Object -First 10 Path, LineNumber, Line)
}
```

- **PASS**: `Status -eq 'PASS'` (`PythonCloseFdsFalse -eq 0` AND `Win32InheritTrue -eq 0`).
- **FAIL**: `Status -eq 'FAIL'` (detached daemon spawners explicitly inherit handles).
- **SKIP**: `Status -eq 'SKIP'` (not inside a Git repository or no tracked source files).

## Fix

Ensure every background daemon spawned on Windows does **not** inherit the parent's stdout/stderr/stdin pipe handles:

- **Win32 / .NET (P/Invoke `CreateProcessW`)**: Do **not** rely on `.NET` `Process.Start` for detached daemons when the parent may have redirected pipes (`Process.Start` sets `bInheritHandles = TRUE`). Call `CreateProcessW` with `bInheritHandles = false` and `CREATE_NO_WINDOW` (note: do not combine `CREATE_NO_WINDOW` with `DETACHED_PROCESS`, as Windows ignores `CREATE_NO_WINDOW` when `DETACHED_PROCESS` is set).
- **Python**: Pass `stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW`.
- **Node.js / Bun**: Pass `{ detached: true, stdio: 'ignore', windowsHide: true }` and call `child.unref()`.
- **Rust**: Set `.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(CREATE_NO_WINDOW)`.

## Verify

1. **Re-run the repository audit** to confirm all flagged handle-inheriting spawn sites were remediated:

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$codeFiles = if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    @(& git -C $repoRoot ls-files '*.py' '*.cs' '*.fs' '*.rs' '*.ts' '*.js' |
        ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
} else { @() }
$pyInherit = @($codeFiles | Where-Object { $_ -match '\.py$' } |
    Select-String -Pattern 'subprocess\.Popen\(' |
    Where-Object { $_.Line -match 'close_fds\s*=\s*False' })
$win32Inherit = @($codeFiles | Select-String -Pattern 'CreateProcessW?\(' |
    Where-Object { $_.Line -match 'bInheritHandles\s*[:=]\s*(true|TRUE|1)' })
[PSCustomObject]@{
    RemainingPythonCloseFdsFalse = $pyInherit.Count
    RemainingWin32InheritTrue    = $win32Inherit.Count
}
```

2. **Exercise the repaired daemon-spawning CLI under redirected pipes** with a bounded timeout (replace `<CLI_COMMAND>` with the repository's actual command that spawns the background daemon; stdout capture must hit EOF as soon as the CLI exits, without waiting for the daemon):

```powershell
$psi = [Diagnostics.ProcessStartInfo]::new('<CLI_EXECUTABLE>', '<CLI_ARGS>')
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$sw = [Diagnostics.Stopwatch]::StartNew()
$p = [Diagnostics.Process]::Start($psi)
$outTask = $p.StandardOutput.ReadToEndAsync()
$errTask = $p.StandardError.ReadToEndAsync()
$exited = $p.WaitForExit(10000)
$eofClosed = $outTask.Wait(5000) -and $errTask.Wait(5000)
$sw.Stop()
[PSCustomObject]@{
    CliExited     = $exited
    PipesClosed   = $eofClosed
    ElapsedMs     = [int]$sw.ElapsedMilliseconds
    ExitCode      = if ($exited) { $p.ExitCode } else { $null }
}
```

- **PASS**: `RemainingPythonCloseFdsFalse -eq 0`, `RemainingWin32InheritTrue -eq 0`, AND the repaired CLI reports `CliExited -eq $true` and `PipesClosed -eq $true` (pipes reach EOF promptly while the spawned daemon stays running).

## Rollback

No persistent OS state is modified; revert code changes with `git checkout -- <file>` if needed.

## Edge Cases

- If a daemon needs to log diagnostics, redirect its output directly to a log file opened by the daemon itself (or passed via explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), never by inheriting the caller's anonymous pipe.
- On Windows, Named Pipe endpoint names (`\\.\pipe\<name>`) must be a single path segment without `\` or `/` separators inside `<name>`.
