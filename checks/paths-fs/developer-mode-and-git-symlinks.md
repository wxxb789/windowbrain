---
id: developer-mode-and-git-symlinks
category: paths-fs
severity: medium
requires_admin: true
shell: powershell
reversible: true
applies_to: Windows 10/11 (Git symlinks, pnpm/npm, skill/dotfile installers)
symptoms:
  - 'A required privilege is not held by the client (os error 1314) when creating symlinks'
  - Git checks out symlinks as plain text files containing the target path instead of real symlinks
  - Tools fall back to slow directory copies instead of symlinks
---

# Windows Developer Mode & Git `core.symlinks`

## Failure Mode

By default, Windows restricts `CreateSymbolicLink` (`SeCreateSymbolicLinkPrivilege`) to elevated Administrator processes. Without Developer Mode enabled, unprivileged AI coding agents, package managers, and `git checkout` either fail with `os error 1314` (`ERROR_PRIVILEGE_NOT_HELD`) or silently materialize Git symlinks as plain-text stub files containing the target path string.

## Detect (Read-Only)

```powershell
$devKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
$devMode = (Get-ItemProperty -Path $devKey -Name AllowDevelopmentWithoutDevLicense -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
$hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
$gitSymlinks = if ($hasGit) { (git config --global --get core.symlinks 2>$null) } else { 'NO_GIT' }

# Non-destructive symlink capability probe in $env:TEMP
$probeDir = Join-Path $env:TEMP ("wb-symlink-probe-" + [guid]::NewGuid().ToString('N').Substring(0,8))
$canSymlink = $false
try {
  New-Item -ItemType Directory -Path $probeDir -Force | Out-Null
  $target = Join-Path $probeDir 'target.txt'
  $link   = Join-Path $probeDir 'link.txt'
  Set-Content -Path $target -Value 'ok' -NoNewline
  New-Item -ItemType SymbolicLink -Path $link -Target $target -ErrorAction Stop | Out-Null
  $canSymlink = (Get-Item $link).LinkType -eq 'SymbolicLink'
} catch {
  $canSymlink = $false
} finally {
  if (Test-Path $probeDir) { Remove-Item -Path $probeDir -Recurse -Force -ErrorAction SilentlyContinue }
}

[PSCustomObject]@{
  DeveloperModeReg   = $devMode
  CanCreateSymlink   = $canSymlink
  Git_CoreSymlinks   = $gitSymlinks
}
```

- **PASS**: `CanCreateSymlink -eq $true` AND (`git` not installed OR `Git_CoreSymlinks -eq 'true'`).
- **FAIL**: `CanCreateSymlink -eq $false` OR (`git` installed and `Git_CoreSymlinks -ne 'true'`).

## Fix

Split by privilege level:

1. **Admin (enable Windows Developer Mode if `DeveloperModeReg -ne 1`)**:
```powershell
$devKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
if (-not (Test-Path $devKey)) { New-Item -Path $devKey -Force | Out-Null }
Set-ItemProperty -Path $devKey -Name 'AllowDevelopmentWithoutDevLicense' -Value 1 -Type DWord
```

2. **Non-admin (enable Git symlink support)**:
```powershell
if (Get-Command git -ErrorAction SilentlyContinue) {
  git config --global core.symlinks true
}
```

## Verify

Re-run the `Detect (Read-Only)` command block in a **non-elevated** shell.
- **PASS**: `DeveloperModeReg` is `1`, `CanCreateSymlink` is `$true`, and `Git_CoreSymlinks` is `'true'`.

## Rollback

```powershell
# Admin: disable Developer Mode
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name 'AllowDevelopmentWithoutDevLicense' -Value 0 -Type DWord

# User: unset git core.symlinks
if (Get-Command git -ErrorAction SilentlyContinue) {
  git config --global --unset core.symlinks
}
```

## Edge Cases

- Managed enterprise policies (`AllowDevelopmentWithoutDevLicense` controlled by GPO/Intune) may override local registry edits; if the probe still returns `CanCreateSymlink = $false`, treat symlinks as unavailable on that host and configure tools to use junctions or copies.
- Existing Git checkouts that already materialized symlinks as plain-text files need `git checkout -- <symlink-path>` (or a fresh worktree) after enabling `core.symlinks true`.
