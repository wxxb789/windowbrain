---
id: windows-global-named-mutex-test-collision
category: processes
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Rust, Go, .NET, parallel test suites, multi-worktree agents)
symptoms:
  - "Parallel test runs or concurrent worktrees fail intermittently with `WouldBlock`, `WAIT_TIMEOUT`, or cascading `PoisonError` even though each test uses its own temporary directory"
  - "Tests pass serially (`--test-threads=1`) but fail under concurrent `cargo nextest` / `go test` / multi-agent execution"
  - "Integration tests accidentally read or mutate the live user's Windows Credential Manager (`cmdkey` / `CredReadW` / `CredWriteW`)"
---

# Global Windows Named Mutex / Kernel Object Collisions Across Parallel Tests

## Failure Mode

Windows named kernel objects (`Global\<name>`, `Local\<name>` mutexes, semaphores, events, and `\\.\pipe\<name>` named pipes) live in a machine-wide or session-wide namespace—not inside the test's temporary directory. When application code hardcodes a constant mutex name (e.g., `Global\app-settings-write-v1`) or writes directly to Windows Credential Manager under a fixed target name, running tests in parallel processes (`cargo nextest`, multiple worktrees, or concurrent agent workers) causes cross-process `WouldBlock` lock contention and cascading `PoisonError` failures, or silently corrupts the real user's credential store.

## Detect (Read-Only)

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'Run inside a Git repository to scan for hardcoded Windows named kernel objects' }
    return
}

$files = @(& git -C $repoRoot ls-files '*.rs' '*.go' '*.cs' '*.cpp' '*.c' '*.py' '*.ts' '*.js' |
    ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
if ($files.Count -eq 0) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'No tracked source files to scan' }
    return
}

$hits = @($files | Select-String -Pattern '(Global\\\\|Local\\\\|\\\\\\\\\.\\\\pipe\\\\|CreateMutex[AW]|OpenMutex[AW]|CredWrite[AW]|CredDelete[AW])')

[PSCustomObject]@{
    Status   = if ($hits.Count -gt 0) { 'FAIL' } else { 'PASS' }
    HitCount = $hits.Count
    Samples  = @($hits | Select-Object -First 15 Path, LineNumber, Line)
}
```

- **PASS**: `HitCount -eq 0`, OR every named mutex / pipe / credential target in `Samples` is scoped per temp-dir hash / PID / isolated test namespace in tests.
- **FAIL**: Hardcoded `Global\*`, `Local\*`, `\\.\pipe\*`, or live `CredWrite`/`CredDelete` targets are shared across parallel test processes without isolation.
- **SKIP**: Not inside a Git repository or no tracked source files.

## Fix

1. **Derive test lock/pipe names from the test's isolated temp directory or PID**:
   - Hash the canonicalized temp dir path (e.g., `Local\myapp-settings-<sha256-prefix>`) or append `pid` + per-store nonce so parallel processes and worktrees never collide.
   - Prefer `Local\` over `Global\` for per-user desktop apps unless cross-session locking is explicitly required.
2. **Isolate credential store tests**:
   - Default unit/integration tests must use an in-memory or temp-dir fake store; gate real Windows Credential Manager round-trip tests behind an explicit opt-in flag (`#[ignore]` / env guard) with a unique test-scoped target prefix.

## Verify

Run the test suite concurrently across multiple processes (e.g., `cargo nextest run` or parallel stress loops) and verify zero `WouldBlock` / `PoisonError` failures:

```powershell
# Example: run 4 concurrent test invocations to verify cross-process isolation
$jobs = 1..4 | ForEach-Object { Start-Job { param($r) Set-Location $r; & git status --short } -ArgumentList $repoRoot }
$jobs | Wait-Job | Receive-Job | Out-Null
$jobs | Remove-Job
```

- **PASS**: Parallel test invocations pass deterministically with zero lock-contention or credential-store side effects.

## Rollback

Revert test-isolation naming helpers if production code requires a fixed inter-process mutex name (keep the fixed name only in the production default constructor, never in tests).

## Edge Cases

- A Windows named mutex abandoned by a crashed process returns `WAIT_ABANDONED` (`0x00000080`), which still grants ownership—check both `WAIT_OBJECT_0` and `WAIT_ABANDONED` or wrap lock acquisition properly so a crashed test does not wedge subsequent runs.
- `Global\` mutex creation can fail with `ERROR_ACCESS_DENIED` in restricted sandboxes or non-admin Terminal Services sessions; `Local\` avoids cross-session privilege issues.
