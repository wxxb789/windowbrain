---
id: windows-eperm-handle-lock-worktree-rename
category: paths-fs
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (git worktrees, Node.js/Bun fs APIs, rename-based atomic writes, AV/indexers)
symptoms:
  - "EPERM: operation not permitted, unlink '...' or EPERM: operation not permitted, rename '...'"
  - "git worktree remove fails with error: failed to delete '...': Permission denied or Access is denied"
  - "Atomic write (temp file + rename over destination) fails intermittently under parallel test workers"
  - "Node fs.rm / Python rmtree succeeds only after retrying or after an editor/indexer closes the file"
---

# Windows `EPERM` Handle Locks on `git worktree remove`, `rename`, and `unlink`

## Failure Mode

POSIX and Windows have opposite delete semantics:

- **POSIX**: `unlink()` removes the directory entry and an open file survives anonymously until its last descriptor closes. `rename()` atomically replaces the destination even while it is open.
- **Windows**: `DeleteFile` and `MoveFile`/`MoveFileEx` fail with `ERROR_ACCESS_DENIED (5)` or `ERROR_SHARING_VIOLATION (32)` unless every handle on the target was opened with `FILE_SHARE_DELETE`. libuv maps `5` to `EPERM` and `32` to `EBUSY`.

Three recurring triggers:

1. **Directory CWD locks**: a process whose current directory is inside a worktree holds an open directory handle. `git worktree remove` then cannot delete that directory; Git may unregister the worktree while leaving a half-deleted tree, or abort with `failed to delete '...': Permission denied`. Background agents (`node`, `pwsh`, `python`, `codex`, `claude`) are the usual owners.
2. **Transient scanner/AV/indexer handles**: Defender real-time scanning, Windows Search, cloud sync, and editor watchers open files briefly. Concurrent `unlink`/`rename` calls in different worker threads or processes race those handles and fail intermittently.
3. **Rename-over-open-destination**: an atomic-write helper that writes a temp file and calls `fs.rename` over a destination that another thread is reading fails with `EPERM`; `ReplaceFileW` is the Windows primitive that tolerates more sharing, and `MoveFileEx` still needs delete sharing on the destination.

`Remove-Item` and `git worktree remove --force` bypass dirty-file checks, not OS handle locks.

## Detect (Read-Only)

Replace `<TARGET_DIR>` with the worktree, directory, or file being deleted or renamed. When left as the placeholder, the current directory is used.

```powershell
$target = '<TARGET_DIR>'
if ($target -eq '<TARGET_DIR>') { $target = (Get-Location).Path }
$target = [IO.Path]::GetFullPath($target).TrimEnd('\')
$targetExists = Test-Path -LiteralPath $target

$repoRoot = $null
if ($targetExists) {
    $candidate = (& git -C $target rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -eq 0) { $repoRoot = $candidate }
}
if (-not $repoRoot) {
    $candidate = (& git rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -eq 0) { $repoRoot = $candidate }
}

$worktrees = @()
if ($repoRoot) {
    $worktrees = @(& git -C $repoRoot worktree list --porcelain 2>$null |
        Where-Object { $_ -like 'worktree *' } |
        ForEach-Object { $_.Substring('worktree '.Length) })
}
$targetKey = $target.Replace('/', '\').TrimEnd('\').ToLowerInvariant()
$targetRegistered = @($worktrees | Where-Object { $_.Replace('/', '\').TrimEnd('\').ToLowerInvariant() -eq $targetKey }).Count -gt 0

$escaped = ([regex]::Escape($target)).Replace('\\', '[\\/]') + '(?=$|[\\/"''\s]|\.(?![\w-]))'
$holders = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object {
        $_.ProcessId -ne $PID -and
        (($_.ExecutablePath -and $_.ExecutablePath -match $escaped) -or
         ($_.CommandLine -and $_.CommandLine -match $escaped))
    } |
    Select-Object -First 20 ProcessId, ParentProcessId, Name, ExecutablePath)

$nodeFiles = @()
if ($repoRoot) {
    $nodeFiles = @(& git -C $repoRoot ls-files '*.js' '*.mjs' '*.cjs' '*.jsx' '*.ts' '*.tsx' |
        ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path $_ })
}
$rmSites = @($nodeFiles | ForEach-Object { Select-String -LiteralPath $_ -Pattern '\.rm(?:Sync)?\(|^\s*(?:await\s+)?rm\(' })
$retryFiles = @($nodeFiles | ForEach-Object { Select-String -LiteralPath $_ -Pattern 'maxRetries' } | ForEach-Object { $_.Path } | Select-Object -Unique)
$riskyRm = @($rmSites | Where-Object { $retryFiles -notcontains $_.Path } | Select-Object -First 15 Path, LineNumber, Line)

$realtimeEnabled = $null
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $realtimeEnabled = -not [bool]$mp.DisableRealtimeMonitoring
} catch {
    $realtimeEnabled = $null
}

$status = if (-not $targetExists -and -not $repoRoot) {
    'SKIP'
} elseif ($holders.Count -gt 0 -or $riskyRm.Count -gt 0) {
    'FAIL'
} else {
    'PASS'
}

[PSCustomObject]@{
    Status                     = $status
    Target                     = $target
    TargetExists               = $targetExists
    TargetRegisteredAsWorktree = $targetRegistered
    HolderCount                = $holders.Count
    Holders                    = $holders
    RiskyRmCallSiteCount       = $riskyRm.Count
    RiskyRmCallSites           = $riskyRm
    RegisteredWorktreeCount    = $worktrees.Count
    DefenderRealtimeEnabled    = $realtimeEnabled
}
```

- **PASS**: `Status -eq 'PASS'` (`HolderCount -eq 0` and `RiskyRmCallSiteCount -eq 0`: nothing references the target directory and delete call sites retry on Windows).
- **FAIL**: `Status -eq 'FAIL'` (`HolderCount -gt 0` or `RiskyRmCallSiteCount -gt 0`).
- **SKIP**: `Status -eq 'SKIP'` (target does not exist and the current directory is not inside a Git repository).

## Fix

1. **Confirm and stop only the real holder** (never blanket-kill all `node`/`pwsh` processes; a version-manager junction can make an active tool look stale):

```powershell
$target = '<TARGET_DIR>'
$escaped = ([regex]::Escape($target)).Replace('\\', '[\\/]') + '(?=$|[\\/"''\s]|\.(?![\w-]))'
Get-CimInstance Win32_Process |
    Where-Object {
        $_.ProcessId -ne $PID -and
        (($_.ExecutablePath -and $_.ExecutablePath -match $escaped) -or
         ($_.CommandLine -and $_.CommandLine -match $escaped))
    } |
    Select-Object ProcessId, ParentProcessId, Name, CommandLine

# Stop-Process -Id <PID> -Force
```

For a process that only holds the directory as its CWD (no path in `CommandLine`), close or restart that agent session, or find the handle with Sysinternals `handle.exe <TARGET_DIR>` / Resource Monitor.

2. **Remove the worktree from outside it, after proving it is clean and unlocked** (the guard below refuses the caller's own CWD, the primary working tree, an unregistered path, a `git worktree lock`, and uncommitted or untracked files before any delete; set `$allowDirtyRemoval = $true` only after archiving uncommitted work, and the native `rmdir` fallback runs only after Git has unregistered the worktree):

```powershell
& {
    $target = [IO.Path]::GetFullPath('<TARGET_DIR>').TrimEnd('\')
    $allowDirtyRemoval = $false
    $repoRoot = (& git rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
        throw 'Run this fix inside the repository that owns the worktree.'
    }
    $current = [IO.Path]::GetFullPath((Get-Location).Path).TrimEnd('\')
    if ($current -ieq $target -or $current.StartsWith($target + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Current directory '$current' is inside '$target'; run this from outside the worktree."
    }

    $porcelain = @(& git -C $repoRoot worktree list --porcelain 2>$null)
    $stanzas = ($porcelain -join "`n") -split "`r?`n`r?`n"
    $targetKey = $target.Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    $primaryKey = $null
    $registered = $false
    $locked = $false
    foreach ($stanza in $stanzas) {
        $pathLine = @($stanza -split "`r?`n" | Where-Object { $_ -like 'worktree *' }) | Select-Object -First 1
        if (-not $pathLine) { continue }
        $pathKey = $pathLine.Substring('worktree '.Length).Replace('/', '\').TrimEnd('\').ToLowerInvariant()
        if (-not $primaryKey) { $primaryKey = $pathKey }
        if ($pathKey -eq $targetKey) {
            $registered = $true
            $locked = @($stanza -split "`r?`n" | Where-Object { $_ -like 'locked*' }).Count -gt 0
        }
    }
    if (-not $registered -or $targetKey -eq $primaryKey) {
        throw "'$target' is the primary working tree or not a registered linked worktree; refusing the recursive delete."
    }
    if ($locked) {
        throw "'$target' is protected by git worktree lock; unlock it deliberately with: git worktree unlock '$target'"
    }
    $dirty = @()
    if (Test-Path -LiteralPath $target) {
        $dirty = @(& git -C $target status --porcelain --untracked-files=normal 2>$null)
        if ($LASTEXITCODE -ne 0) {
            throw "Cannot read worktree status of '$target'; close the holder found in step 1 and re-run."
        }
    }
    if ($dirty.Count -gt 0 -and -not $allowDirtyRemoval) {
        throw "'$target' has $($dirty.Count) uncommitted or untracked entries; commit, stash, or archive them, or opt in with `$allowDirtyRemoval = `$true after backing them up."
    }

    for ($attempt = 1; $attempt -le 10; $attempt++) {
        if (-not (Test-Path -LiteralPath $target)) { break }
        if ($allowDirtyRemoval) {
            & git -C $repoRoot worktree remove --force $target
        } else {
            & git -C $repoRoot worktree remove $target
        }
        if ($LASTEXITCODE -eq 0) { break }
        Start-Sleep -Milliseconds (100 * $attempt)
    }

    $stillRegistered = @(& git -C $repoRoot worktree list --porcelain 2>$null |
        Where-Object { $_ -like 'worktree *' } |
        Where-Object { $_.Substring('worktree '.Length).Replace('/', '\').TrimEnd('\').ToLowerInvariant() -eq $targetKey }).Count -gt 0
    if (Test-Path -LiteralPath $target) {
        if ($stillRegistered) {
            throw "git worktree remove still fails for '$target' while it remains registered; stop the holder found in step 1 and re-run."
        }
        cmd.exe /c "rmdir /s /q `"$target`""
    }
    & git worktree prune
}
```

3. **Make Node delete/replace paths retry-aware**:

```javascript
import { rm } from 'node:fs/promises';

await rm(target, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
```

`fs.rm` retries on `EPERM`, `EBUSY`, and `EACCES`; `fs.unlink` and `fs.rename` do not accept `maxRetries` and need an explicit wrapper:

```javascript
const RETRYABLE = new Set(['EPERM', 'EBUSY', 'EACCES']);

export async function withWindowsRetry(fn, attempts = 10) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await fn();
    } catch (error) {
      if (!RETRYABLE.has(error.code) || attempt === attempts) throw error;
      await new Promise((resolve) => setTimeout(resolve, 50 * attempt));
    }
  }
}
```

4. **Stop holding the destination open across an atomic replace**: close readers before `fs.rename`, retry the rename with backoff, or use a helper backed by `ReplaceFileW` when the destination exists.

## Verify

```powershell
$target = '<TARGET_DIR>'
$escaped = ([regex]::Escape($target)).Replace('\\', '[\\/]') + '(?=$|[\\/"''\s]|\.(?![\w-]))'
$holders = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object {
        $_.ProcessId -ne $PID -and
        (($_.ExecutablePath -and $_.ExecutablePath -match $escaped) -or
         ($_.CommandLine -and $_.CommandLine -match $escaped))
    })
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$targetKey = $target.Replace('/', '\').TrimEnd('\').ToLowerInvariant()
$registered = if ($LASTEXITCODE -eq 0 -and $repoRoot) {
    @(& git -C $repoRoot worktree list --porcelain 2>$null |
        Where-Object { $_ -like 'worktree *' } |
        Where-Object { $_.Substring('worktree '.Length).Replace('/', '\').TrimEnd('\').ToLowerInvariant() -eq $targetKey }).Count -gt 0
} else { $false }

[PSCustomObject]@{
    TargetExists         = Test-Path -LiteralPath $target
    RemainingHolders     = $holders.Count
    RegisteredAsWorktree = $registered
}
```

- **PASS**: `TargetExists -eq $false` AND `RemainingHolders -eq 0` AND `RegisteredAsWorktree -eq $false`.

## Rollback

```powershell
# Re-create a removed worktree
git worktree add '<PATH>' '<BRANCH>'

# Revert retry/rename code changes
git checkout -- '<FILE>'
```

- Process termination and directory deletion are not reversible; confirm the exact target and PID list before executing `Fix`.

## Edge Cases

- `Get-CimInstance Win32_Process` exposes the executable path and command line, not the PEB current directory. A CWD-only holder is invisible here; use `handle.exe <TARGET_DIR>`, Resource Monitor, or close the owning agent session.
- Defender/EDR and Windows Search locks are transient; backoff retries usually clear them. A persistent lock requires a Defender exclusion for the worktree root (admin; see `devdrive-defender-policy-and-cpu-caps`).
- SMB shares, OneDrive, and ReFS volumes add oplocks/leases and slower release; use longer retry budgets and exclude synced directories from worktree roots.
- Never use Git Bash `rm -rf` on directories containing pnpm/junction reparse points; use `cmd /c rmdir /s /q` (see `orphan-processes-and-junction-rm`).
- `git worktree remove --force` only bypasses uncommitted-changes protection, not Windows handle locks.
- The removal guard refuses a locked worktree (`git worktree unlock` first) and a worktree with any `git status --porcelain` entry; the `cmd.exe /c rmdir /s /q` fallback is reachable only when Git already unregistered the worktree and left a half-deleted tree behind (long paths, handle locks released mid-delete).
- `Fix` step 2 is a single `& { ... }` block so any `throw` aborts the whole snippet. PowerShell executes blank-line-delimited chunks separately for piped (`-Command -`) or pasted input; without the wrapper a `throw` ends only its own chunk and the `git worktree remove` / `cmd.exe /c rmdir /s /q` chunks still run against the rejected directory.
- Long paths can make `git worktree remove` fail mid-delete and leave an unregistered half-tree (see `long-paths`); delete the remainder natively and run `git worktree prune`.
- POSIX containers and WSL filesystems inside `ext4` do not share these semantics; the same code can pass there and fail only on NTFS.
