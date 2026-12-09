---
id: nonlogin-path-missing-winget-mise
category: toolchain-mcp
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (WinGet-installed mise, headless agent workers, scheduled tasks, SSH sessions)
symptoms:
  - "mise : The term 'mise' is not recognized as the name of a cmdlet, function, script file, or operable program"
  - "Headless worker or scheduled task cannot resolve mise.exe although mise --version works in an interactive terminal"
  - 'where.exe mise returns nothing in a non-login subprocess while %LOCALAPPDATA%\Microsoft\WinGet\Links\mise.exe exists'
  - "mise exec -- <tool> fails in CI/agent daemons launched before mise was installed"
---

# WinGet `mise` Link Missing from Non-Login Process `PATH`

## Failure Mode

WinGet installs `jdx.mise` under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\jdx.mise_<source>_<hash>\mise\bin\mise.exe` and exposes `mise.exe` through `%LOCALAPPDATA%\Microsoft\WinGet\Links`, a per-user directory that WinGet appends to the **User** `PATH`.

Windows never merges registry `PATH` at process creation. Every process inherits an environment snapshot from its parent:

1. A service started by the Service Control Manager, a scheduled task, an SSH/CI runner, or a long-lived agent daemon captures `PATH` at start time. If mise was installed later, that snapshot has no `WinGet\Links` entry, so `mise` is unresolvable in every child it spawns.
2. A process running as `SYSTEM` or another service account does not read the interactive user's `PATH` at all; only Machine `PATH` applies.
3. Interactive terminals launched from Explorer receive a refreshed snapshot, so `mise` works there while headless workers fail with `'mise' is not recognized`.

This is distinct from shim ordering and `mise activate` profile behavior: the launcher itself is missing, so `mise exec`, `mise which`, and `mise reshim` all fail before any shim resolution happens. See `mise-path-shim-drift` for shim ordering and `interactive-shell-path-bleed-and-mise-cache-lock` for profile-driven `PATH` inflation.

## Detect (Read-Only)

```powershell
$miseCandidates = @(
    (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\mise.exe')
    (Join-Path $env:LOCALAPPDATA 'Programs\mise\bin\mise.exe')
    (Join-Path $env:USERPROFILE '.local\bin\mise.exe')
    (Join-Path $env:USERPROFILE '.cargo\bin\mise.exe')
    (Join-Path $env:USERPROFILE 'scoop\shims\mise.exe')
)
$packagesRoot = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
if (Test-Path -LiteralPath $packagesRoot) {
    $miseCandidates += @(Get-ChildItem -LiteralPath $packagesRoot -Directory -Filter 'jdx.mise*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'mise\bin\mise.exe' })
}
$installed = @($miseCandidates | Where-Object { Test-Path -LiteralPath $_ } |
    ForEach-Object { (Resolve-Path -LiteralPath $_).Path } | Select-Object -Unique)

$splitPath = {
    param([AllowNull()][string]$Value)
    @($Value -split ';' | ForEach-Object { $_.Trim().TrimEnd('\') } | Where-Object { $_ })
}
$userEntries = & $splitPath ([Environment]::GetEnvironmentVariable('Path', 'User'))
$machineEntries = & $splitPath ([Environment]::GetEnvironmentVariable('Path', 'Machine'))
$processEntries = & $splitPath $env:PATH
$persistedLower = @(($userEntries + $machineEntries) | ForEach-Object { $_.ToLowerInvariant() })
$processLower = @($processEntries | ForEach-Object { $_.ToLowerInvariant() })

$resolved = @(Get-Command mise -All -ErrorAction SilentlyContinue |
    ForEach-Object { $_.Source } | Where-Object { $_ })
$resolvedDirs = @($resolved | ForEach-Object { (Split-Path -Parent $_).TrimEnd('\') } | Select-Object -Unique)
$persistedHasLauncher = @($resolvedDirs | Where-Object { $persistedLower -contains $_.ToLowerInvariant() }).Count -gt 0
$processHasLauncher = @($resolvedDirs | Where-Object { $processLower -contains $_.ToLowerInvariant() }).Count -gt 0
$winGetLinks = (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links').TrimEnd('\')

$status = if ($installed.Count -eq 0 -and $resolved.Count -eq 0) {
    'SKIP'
} elseif ($resolved.Count -eq 0 -or -not $persistedHasLauncher) {
    'FAIL'
} else {
    'PASS'
}

[PSCustomObject]@{
    Status                   = $status
    ResolvedMise             = $resolved
    InstalledOnDisk          = $installed
    PersistedPathHasLauncher = $persistedHasLauncher
    ProcessPathHasLauncher   = $processHasLauncher
    UserPathHasWinGetLinks   = @($userEntries | Where-Object { $_.Trim().TrimEnd('\') -eq $winGetLinks }).Count -gt 0
}
```

- **PASS**: `Status -eq 'PASS'` (`mise` resolves AND the directory of the resolved launcher is present in User or Machine `PATH`, so future non-login children can resolve it).
- **FAIL**: `Status -eq 'FAIL'` (`mise.exe` exists on disk but `Get-Command mise` fails, or it resolves only through a `PATH` entry that is not persisted in User/Machine `PATH`).
- **SKIP**: `Status -eq 'SKIP'` (no `mise.exe` in the inspected install roots and no `mise` command).

## Fix

1. **Persist the launcher directory in User `PATH` through the registry** (idempotent; deduplicates the entry and moves it to the front so the WinGet link wins over stale duplicates). The snippet reads the raw value with `DoNotExpandEnvironmentNames` and writes it back as `RegistryValueKind.ExpandString`, so existing `%USERPROFILE%`-style tokens and the `REG_EXPAND_SZ` type survive; it then broadcasts `WM_SETTINGCHANGE` so Explorer and newly spawned shells re-read the environment:

```powershell
& {
    $miseExe = (Get-Command mise -ErrorAction SilentlyContinue).Source
    if (-not $miseExe) {
        $miseCandidates = @(
            (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\mise.exe')
            (Join-Path $env:LOCALAPPDATA 'Programs\mise\bin\mise.exe')
            (Join-Path $env:USERPROFILE '.local\bin\mise.exe')
            (Join-Path $env:USERPROFILE '.cargo\bin\mise.exe')
            (Join-Path $env:USERPROFILE 'scoop\shims\mise.exe')
        )
        $packagesRoot = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
        if (Test-Path -LiteralPath $packagesRoot) {
            $miseCandidates += @(Get-ChildItem -LiteralPath $packagesRoot -Directory -Filter 'jdx.mise*' -ErrorAction SilentlyContinue |
                ForEach-Object { Join-Path $_.FullName 'mise\bin\mise.exe' })
        }
        $miseExe = $miseCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    if (-not $miseExe) {
        throw 'mise.exe not found; install it first: winget install --id jdx.mise --exact'
    }

    $launcherDir = (Split-Path -Parent $miseExe).TrimEnd('\')
    $isLauncher = {
        param([string]$Entry)
        ([Environment]::ExpandEnvironmentVariables($Entry)).Trim().TrimEnd('\') -ieq $launcherDir
    }
    $environment = Get-Item -LiteralPath 'HKCU:\Environment' -ErrorAction SilentlyContinue
    $rawUserPath = if ($environment) {
        [string]$environment.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } else { '' }
    $rawParts = @($rawUserPath -split ';' | Where-Object { $_.Trim() })
    $existing = @($rawParts | Where-Object { & $isLauncher $_ })
    $kept = @($rawParts | Where-Object { -not (& $isLauncher $_) })
    $lead = if ($existing.Count -gt 0) { $existing[0] } else { $launcherDir }
    [Microsoft.Win32.Registry]::SetValue(
        'HKEY_CURRENT_USER\Environment',
        'Path',
        ((@($lead) + $kept) -join ';'),
        [Microsoft.Win32.RegistryValueKind]::ExpandString
    )

    if (-not ('Wb.EnvironmentBroadcast' -as [type])) {
        Add-Type -Namespace Wb -Name EnvironmentBroadcast -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, IntPtr wParam, string lParam, uint flags, uint timeout, out IntPtr result);
'@
    }
    $broadcastResult = [IntPtr]::Zero
    [void][Wb.EnvironmentBroadcast]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [IntPtr]::Zero, 'Environment', 0x0002, 5000, [ref]$broadcastResult)

    $env:PATH = (@($launcherDir) + @($env:PATH -split ';' | Where-Object { $_.Trim() -and -not (& $isLauncher $_) })) -join ';'
}
```

2. **Restart the parent that holds the stale snapshot**: agent daemons, scheduled tasks, SSH sessions, and service hosts must be restarted (or re-logged-in) before their children see the new `PATH`. Services running as `SYSTEM` cannot see a User `PATH` entry; for those, invoke `mise.exe` by absolute path or install it machine-wide.

3. **Agent invocation rule for already-running workers**: call the launcher by absolute path instead of bare `mise`:

```powershell
$miseExe = (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\mise.exe')
& $miseExe exec -- node --version
```

## Verify

```powershell
$mise = Get-Command mise -ErrorAction SilentlyContinue
$sourceDir = if ($mise) { (Split-Path -Parent $mise.Source).TrimEnd('\') } else { $null }
$persisted = @((([Environment]::GetEnvironmentVariable('Path', 'User') + ';' + [Environment]::GetEnvironmentVariable('Path', 'Machine')) -split ';') |
    Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() })
$versionExit = $null
$version = $null
if ($mise) {
    $version = (& $mise.Source --version 2>$null | Out-String).Trim()
    $versionExit = $LASTEXITCODE
}
[PSCustomObject]@{
    MiseSource         = if ($mise) { $mise.Source } else { $null }
    MiseVersion        = $version
    MiseVersionExit    = $versionExit
    LauncherPersisted  = [bool]($sourceDir -and ($persisted -contains $sourceDir.ToLowerInvariant()))
}
```

- **PASS**: `MiseVersionExit -eq 0` AND `LauncherPersisted -eq $true`.

## Rollback

```powershell
& {
    $launcherDir = '<LAUNCHER_DIR>'
    $isLauncher = {
        param([string]$Entry)
        ([Environment]::ExpandEnvironmentVariables($Entry)).Trim().TrimEnd('\') -ieq $launcherDir
    }
    $environment = Get-Item -LiteralPath 'HKCU:\Environment' -ErrorAction SilentlyContinue
    $rawUserPath = if ($environment) {
        [string]$environment.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } else { '' }
    $newRaw = @($rawUserPath -split ';' | Where-Object { $_.Trim() -and -not (& $isLauncher $_) }) -join ';'
    if ($newRaw) {
        [Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\Environment', 'Path', $newRaw, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } else {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        if ($key) {
            $key.DeleteValue('Path', $false)
            $key.Close()
        }
    }

    if (-not ('Wb.EnvironmentBroadcast' -as [type])) {
        Add-Type -Namespace Wb -Name EnvironmentBroadcast -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, IntPtr wParam, string lParam, uint flags, uint timeout, out IntPtr result);
'@
    }
    $broadcastResult = [IntPtr]::Zero
    [void][Wb.EnvironmentBroadcast]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [IntPtr]::Zero, 'Environment', 0x0002, 5000, [ref]$broadcastResult)
}
```

- Re-run `Detect (Read-Only)` and confirm the launcher directory is no longer reported.

## Edge Cases

- Machine `PATH` is evaluated before User `PATH`; a machine-installed `mise.exe` silently wins over the WinGet link. Confirm with `Get-Command mise -All`.
- `Fix` and `Rollback` keep `HKCU:\Environment\Path` as `REG_EXPAND_SZ` and preserve `%USERPROFILE%`-style tokens by reading with `DoNotExpandEnvironmentNames`; a third-party tool that rewrites the same value through `[Environment]::SetEnvironmentVariable(..., 'User')` demotes it to `REG_SZ` and expands those tokens.
- WinGet `Links` is per-user. Another account, an SSH session authenticated as a different user, or a container does not inherit it.
- `mise activate` in `$PROFILE` does not help non-interactive workers; profiles are not loaded. Add the launcher directory to the persisted `PATH` instead.
- `Fix` and `Rollback` are single `& { ... }` blocks so a failing statement (including the `throw` when `mise.exe` is absent) halts the whole snippet under `-File`, `-Command -`, and interactive paste instead of running the remaining blank-line-delimited chunks.
- WinGet repairs and in-place upgrades can delete `WinGet\Links\mise.exe`; see `winget-inplace-upgrade-corrupts-mise-shims`.
- Locations not covered by the candidate list (custom `MISE_DATA_DIR`, alternate package roots) require adding the actual launcher directory manually.
