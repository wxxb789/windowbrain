---
id: windows-fastfail-c0000409-and-wer-suppression
category: processes
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Rust >= 1.81, MSVC/UCRT, Win32 FFI callbacks, automated test runners)
symptoms:
  - "Process exits with `0xC0000409` (`-1073740791`, `STATUS_STACK_BUFFER_OVERRUN`) despite no stack overflow or heap corruption"
  - "Rust `extern \"system\"` Win32 callback (`WndProc`, timer, hook, COM vtable) panics and terminates immediately with `0xC0000409` (`panic in a function that cannot unwind`)"
  - "Crash produces zero Windows Error Reporting (`Event ID 1000`/`1001`) entries and zero `LocalDumps` files when launched from an agent or test runner"
  - "In-process SEH, VEH, or `SetUnhandledExceptionFilter` crash handler never fires before exit `0xC0000409`"
---

# Windows `0xC0000409` (`__fastfail`) Misdiagnosis & `SEM_NOGPFAULTERRORBOX` WER Suppression

## Failure Mode

On Windows 8/10/11, exit code `0xC0000409` (`-1073740791`, `STATUS_STACK_BUFFER_OVERRUN`) is rarely a classic stack buffer overflow (ordinary stack exhaustion exits `0xC00000FD` `STATUS_STACK_OVERFLOW`, and NT heap corruption exits `0xC0000374` `STATUS_HEAP_CORRUPTION`). Instead, the kernel reports `0xC0000409` for **any** `int 0x29` (`__fastfail(subcode)`) instruction, including:

1. **Rust `>= 1.81` nounwind ABI abort & MSVC `abort()` (`FAST_FAIL_FATAL_APP_EXIT = 7`)**: Rust's `std::sys::pal::windows::abort_internal()` and `ucrtbase!abort` execute `__fastfail(7)`. When a panic unwinds into a non-unwinding FFI boundary (`extern "system"` / `extern "C"` without `std::panic::catch_unwind`, such as a Win32 `WndProc`, timer, or COM vtable callback) or panics a second time inside `Drop` during unwinding, the runtime immediately triggers `__fastfail(7)`.
2. **In-process handlers cannot intercept `__fastfail`**: The kernel bypasses user-mode SEH, VEH, and `SetUnhandledExceptionFilter`. For `#![windows_subsystem = "windows"]` GUI binaries whose `STD_ERROR_HANDLE` is unbound, Rust's panic message is also dropped unless stderr is redirected to a file or pipe.
3. **Inherited `SEM_NOGPFAULTERRORBOX` (`0x0002`) silently disables WER and `LocalDumps`**: Test harnesses, CI agents, and Python/remote launchers frequently call `SetErrorMode(SEM_NOGPFAULTERRORBOX)` to suppress crash dialogs. Because the process error mode is inherited across `CreateProcessW` (unless `CREATE_DEFAULT_ERROR_MODE` is passed), the kernel skips launching `WerFault.exe` entirely—leaving **zero** `Application` Event ID `1000`/`1001` records and **zero** dumps under `LocalDumps`.

## Detect (Read-Only)

```powershell
# 1. Inspect kernel32 ErrorMode in both the current shell and its parent process.
#    Windows PowerShell 5.1 (powershell.exe) resets its own error mode on startup (clearing bit 0x2),
#    whereas pwsh 7 preserves the inherited parent error mode. Querying the parent process via
#    NtQueryInformationProcess(ProcessDefaultHardErrorMode = 12) detects inherited SEM_NOGPFAULTERRORBOX
#    consistently across both PowerShell 5.1 and PowerShell 7.
if (-not ('WinBrainKernel32ErrorMode' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WinBrainKernel32ErrorMode {
    [DllImport("kernel32.dll")]
    public static extern uint GetErrorMode();
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);
    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(
        IntPtr ProcessHandle,
        int ProcessInformationClass,
        out uint ProcessInformation,
        uint ProcessInformationLength,
        out uint ReturnLength);
}
'@
}
$errorMode = [WinBrainKernel32ErrorMode]::GetErrorMode()
$selfSemNoGpFault = [bool]($errorMode -band 0x2)

$parentPid = $null
$parentErrorMode = $null
$parentSemNoGpFault = $null
try {
    $selfProc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$PID" -ErrorAction SilentlyContinue
    if ($selfProc -and $selfProc.ParentProcessId) {
        $parentPid = [uint32]$selfProc.ParentProcessId
        $hParent = [WinBrainKernel32ErrorMode]::OpenProcess(0x1000, $false, $parentPid) # PROCESS_QUERY_LIMITED_INFORMATION
        if ($hParent -ne [IntPtr]::Zero) {
            try {
                $ntMode = [uint32]0
                $retLen = [uint32]0
                $ntStatus = [WinBrainKernel32ErrorMode]::NtQueryInformationProcess($hParent, 12, [ref]$ntMode, 4, [ref]$retLen)
                if ($ntStatus -eq 0) {
                    # Kernel stores bit 0 (SEM_FAILCRITICALERRORS) inverted; XOR 1 aligns with Win32 GetErrorMode(), bit 0x2 is SEM_NOGPFAULTERRORBOX
                    $parentErrorMode = $ntMode -bxor 0x1
                    $parentSemNoGpFault = [bool]($ntMode -band 0x2)
                }
            } finally {
                [void][WinBrainKernel32ErrorMode]::CloseHandle($hParent)
            }
        }
    }
} catch {
    # Parent process already exited or is inaccessible; fall back to current process GetErrorMode()
}
$semNoGpFault = $selfSemNoGpFault -or ($parentSemNoGpFault -eq $true)

# 2. Check WerSvc state and WER policy/LocalDumps registry keys
$werSvc = Get-Service -Name 'WerSvc' -ErrorAction SilentlyContinue
$werDisabledKeys = @()
foreach ($key in @(
    'HKCU:\Software\Microsoft\Windows\Windows Error Reporting',
    'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting',
    'HKCU:\Software\Policies\Microsoft\Windows\Windows Error Reporting',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting'
)) {
    if (Test-Path -LiteralPath $key) {
        $props = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($null -ne $props.Disabled -and [int]$props.Disabled -eq 1) {
            $werDisabledKeys += $key
        }
    }
}

# 3. Check recent Application Error (1000) events for 0xc0000409 (last 7 days)
$since = (Get-Date).AddDays(-7)
$recentFastFail = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Application'
    Id        = 1000
    StartTime = $since
} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match '0xc0000409' } |
    Select-Object -First 10 TimeCreated, @{ Name = 'Summary'; Expression = { ($_.Message -split "`r?`n" | Select-Object -First 4) -join ' | ' } })

# 4. If inside a Git repository with Rust sources, scan extern "system"/"C" callbacks lacking catch_unwind
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$unguardedFfi = @()
if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    $psi = New-Object Diagnostics.ProcessStartInfo 'git', ('-C "' + $repoRoot.Replace('"', '\"') + '" ls-files -z -- "*.rs"')
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $proc = [Diagnostics.Process]::Start($psi)
    $rawLs = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()
    $rsRelFiles = @($rawLs -split "`0" | Where-Object { $_ -ne '' })
    foreach ($rel in $rsRelFiles) {
        $f = Join-Path $repoRoot $rel
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $text = [IO.File]::ReadAllText($f)
        # Strip comments and string literals before scanning callback bodies so comments/imports cannot mask unguarded functions
        $masked = [regex]::Replace($text, '(?s)/\*.*?\*/|//[^\r\n]*|"(?:\\.|[^"\\])*"', { param($m) [regex]::Replace($m.Value, '[^\r\n]', ' ') })
        foreach ($fnMatch in [regex]::Matches($text, '\bextern\s+"(?:system|C)"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)')) {
            if ($masked[$fnMatch.Index] -eq ' ') { continue } # match was inside a comment or string literal
            $braceStart = -1
            for ($idx = $fnMatch.Index + $fnMatch.Length; $idx -lt $masked.Length; $idx++) {
                $ch = $masked[$idx]
                if ($ch -eq '{') { $braceStart = $idx; break }
                if ($ch -eq ';') { break } # extern declaration / type signature, not a callback definition
            }
            if ($braceStart -lt 0) { continue }
            $depth = 0
            $braceEnd = -1
            for ($idx = $braceStart; $idx -lt $masked.Length; $idx++) {
                if ($masked[$idx] -eq '{') { $depth++ }
                elseif ($masked[$idx] -eq '}') {
                    $depth--
                    if ($depth -eq 0) { $braceEnd = $idx; break }
                }
            }
            if ($braceEnd -lt 0) { continue }
            $bodyMasked = $masked.Substring($braceStart, $braceEnd - $braceStart + 1)
            if ($bodyMasked -notmatch '\bcatch_unwind\s*\(') {
                $lineNum = ([regex]::Matches($text.Substring(0, $fnMatch.Index), "`n")).Count + 1
                $unguardedFfi += [PSCustomObject]@{
                    Path       = $rel.Replace('\', '/')
                    Function   = $fnMatch.Groups[1].Value
                    LineNumber = $lineNum
                }
            }
        }
    }
}

$status = if ($semNoGpFault -or $werDisabledKeys.Count -gt 0 -or $unguardedFfi.Count -gt 0) { 'FAIL' } else { 'PASS' }

[PSCustomObject]@{
    Status                   = $status
    ErrorModeHex             = ('0x{0:X}' -f $errorMode)
    ParentPid                = $parentPid
    ParentErrorModeHex       = if ($null -ne $parentErrorMode) { ('0x{0:X}' -f $parentErrorMode) } else { $null }
    SemNoGpFaultInherited    = $semNoGpFault
    WerSvcStatus             = if ($werSvc) { "$($werSvc.Status) ($($werSvc.StartType))" } else { 'MISSING' }
    WerDisabledPolicyKeys    = $werDisabledKeys
    RecentC0000409EventCount = $recentFastFail.Count
    RecentC0000409Events     = $recentFastFail
    UnguardedRustFfiCount    = $unguardedFfi.Count
    UnguardedRustFfiSamples  = @($unguardedFfi | Select-Object -First 10)
}
```

- **PASS**: `Status -eq 'PASS'` (`SemNoGpFaultInherited -eq $false`, `WerDisabledPolicyKeys.Count -eq 0`, and `UnguardedRustFfiCount -eq 0`).
- **FAIL**: `Status -eq 'FAIL'` (current runner inherits `SEM_NOGPFAULTERRORBOX`, WER is disabled by registry/policy, or tracked Rust `extern "system"`/`extern "C"` callbacks lack `catch_unwind`).
- **SKIP**: Not applicable.

## Fix

1. **Wrap Rust `extern "system"` / `extern "C"` Win32 callbacks in `std::panic::catch_unwind`** (and avoid panicking inside `Drop`) so panics never cross a non-unwinding ABI boundary:

```rust
unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        handle_window_message(hwnd, msg, wparam, lparam)
    }));
    match result {
        Ok(res) => res,
        Err(_) => DefWindowProcW(hwnd, msg, wparam, lparam), // log via panic hook first
    }
}
```

2. **Capture the real panic backtrace and `__fastfail` subcode without Admin rights**:
   - Redirect `stderr` explicitly (especially for `#![windows_subsystem = "windows"]` GUI binaries) with `RUST_BACKTRACE=full`.
   - When launching a test child from a parent that sets `SEM_NOGPFAULTERRORBOX`, spawn the child with `CREATE_DEFAULT_ERROR_MODE` (`0x04000000`) or clear `SEM_NOGPFAULTERRORBOX` via `SetErrorMode` (and use `WerSetFlags(WER_FAULT_REPORTING_NO_UI)` if you only need to hide crash dialogs without suppressing WER/dumps).
   - Attach an out-of-process debugger or Sysinternals ProcDump (`procdump64.exe -accepteula -e -ma -w <target.exe> <dump-dir>`) to capture `int 0x29` and inspect `ExceptionInformation[0]` (`0x7` = `FAST_FAIL_FATAL_APP_EXIT`, `0x2` = `/GS` stack cookie, `0x3` = `CORRUPT_LIST_ENTRY`, `0xA` = CFG).

```powershell
# Non-admin: enable full Rust backtraces and redirect stderr to a file so GUI-subsystem panics are not dropped
$env:RUST_BACKTRACE = 'full'
# Example (replace <TARGET_EXE> and <ARGS>):
# & '<TARGET_EXE>' <ARGS> 2> (Join-Path $env:TEMP 'fastfail-stderr.log')
```

3. **Optional (Admin): enable WER `LocalDumps` for a specific crashing binary** (replace `<TARGET_EXE_NAME>`, e.g. `myapp.exe`):

```powershell
$exeName = '<TARGET_EXE_NAME>'
if ($exeName -eq '<TARGET_EXE_NAME>') { throw 'Replace <TARGET_EXE_NAME> with the actual binary filename (e.g. myapp.exe).' }
$dumpDir = Join-Path $env:LOCALAPPDATA 'CrashDumps'
if (-not (Test-Path -LiteralPath $dumpDir)) { New-Item -ItemType Directory -Path $dumpDir -Force | Out-Null }
$regPath = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$exeName"
$regNative = "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$exeName"
$bakDir = Join-Path $env:LOCALAPPDATA 'windowbrain\backups'
if (-not (Test-Path -LiteralPath $bakDir)) { New-Item -ItemType Directory -Path $bakDir -Force | Out-Null }
$safeName = ($exeName -replace '[^A-Za-z0-9._-]', '_')
$bakReg = Join-Path $bakDir ("localdumps-$safeName.reg")
$bakMarker = Join-Path $bakDir ("localdumps-$safeName.created")
if (-not (Test-Path -LiteralPath $bakReg) -and -not (Test-Path -LiteralPath $bakMarker)) {
    if (Test-Path -LiteralPath $regPath) {
        & reg.exe export $regNative $bakReg /y | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to back up existing LocalDumps key: $regNative" }
    } else {
        [IO.File]::WriteAllText($bakMarker, 'created-by-windowbrain', [Text.UTF8Encoding]::new($false))
    }
}
New-Item -Path $regPath -Force | Out-Null
New-ItemProperty -Path $regPath -Name 'DumpFolder' -Value $dumpDir -PropertyType ExpandString -Force | Out-Null
New-ItemProperty -Path $regPath -Name 'DumpType' -Value 2 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $regPath -Name 'DumpCount' -Value 5 -PropertyType DWord -Force | Out-Null
```

## Verify

1. **Confirm `Detect (Read-Only)` clears unguarded FFI sites** (`UnguardedRustFfiCount -eq 0`) and confirm `SemNoGpFaultInherited -eq $false` in the target launch environment (or confirm `CREATE_DEFAULT_ERROR_MODE` is passed by the test harness).
2. **Confirm `stderr` capture works for the crashing binary** (`RUST_BACKTRACE=full` writes panic lines to the redirected log) or, if step 3 was applied, confirm the `LocalDumps` key exists:

```powershell
$exeName = '<TARGET_EXE_NAME>'
if ($exeName -ne '<TARGET_EXE_NAME>') {
    Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$exeName" -ErrorAction SilentlyContinue |
        Select-Object DumpFolder, DumpType, DumpCount
}
```

- **PASS**: `UnguardedRustFfiCount -eq 0`, test launch environment does not silently suppress WER via `SEM_NOGPFAULTERRORBOX`, and (when `LocalDumps` is configured) `DumpFolder`, `DumpType -eq 2`, and `DumpCount -ge 1` are present.

## Rollback

```powershell
# Restore prior LocalDumps key (or delete it only if step 3 created it)
$exeName = '<TARGET_EXE_NAME>'
if ($exeName -ne '<TARGET_EXE_NAME>') {
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$exeName"
    $bakDir = Join-Path $env:LOCALAPPDATA 'windowbrain\backups'
    $safeName = ($exeName -replace '[^A-Za-z0-9._-]', '_')
    $bakReg = Join-Path $bakDir ("localdumps-$safeName.reg")
    $bakMarker = Join-Path $bakDir ("localdumps-$safeName.created")
    if (Test-Path -LiteralPath $bakReg) {
        if (Test-Path -LiteralPath $regPath) { Remove-Item -LiteralPath $regPath -Recurse -Force }
        & reg.exe import $bakReg | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to restore LocalDumps backup: $bakReg" }
        Remove-Item -LiteralPath $bakReg -Force
    } elseif (Test-Path -LiteralPath $bakMarker) {
        if (Test-Path -LiteralPath $regPath) { Remove-Item -LiteralPath $regPath -Recurse -Force }
        Remove-Item -LiteralPath $bakMarker -Force
    } else {
        Write-Warning "No windowbrain backup or creation marker found for $exeName; leaving $regPath untouched."
    }
}
Remove-Item Env:RUST_BACKTRACE -ErrorAction SilentlyContinue
```

- Revert source-code changes (`catch_unwind` wrappers) via `git checkout -- <file>`.

## Edge Cases

- Do **not** switch a Win32 OS callback (`WndProc`, `CallNextHookEx`, COM vtable) to `extern "system-unwind"` hoping to unwind through `user32.dll`/`ntdll.dll`: unwinding Rust panics across foreign Win32 frames is undefined behavior. Catch the panic at the callback boundary with `catch_unwind`, record it, and return a safe status code or trigger a controlled shutdown.
- `core::intrinsics::abort()` emits `ud2` (`0xC000001D` `STATUS_ILLEGAL_INSTRUCTION`), whereas `std::process::abort()`, `panic_cannot_unwind`, double-panic-in-`Drop`, and Rust OOM (`handle_alloc_error`) call `abort_internal()` -> `__fastfail(7)` -> `0xC0000409`.
- Even when WER `LocalDumps` is configured, it will **not** produce a dump if the parent process passed `SEM_NOGPFAULTERRORBOX` (`0x2`) down to the child. Out-of-process `procdump64 -e -ma` still captures `int 0x29` regardless of `ErrorMode`.
