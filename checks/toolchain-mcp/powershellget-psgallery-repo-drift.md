---
id: powershellget-psgallery-repo-drift
category: toolchain-mcp
severity: low
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (PowerShellGet, PSResourceGet, Update-Module, topgrade on managed/proxy hosts)
symptoms:
  - "`Update-Module` or `topgrade` (PowerShell Modules Update) fails with: `Install-Package: Unable to find repository 'https://www.powershellgallery.com/api/v2'. Use Get-PSRepository to see all available repositories.`"
  - "`Get-InstalledModule` shows a raw URL (`https://www.powershellgallery.com/api/v2`) in the `Repository` column instead of a registered repository name"
---

# PowerShellGet `PSGallery` Removal Leaves Stale Module Source Metadata (`Update-Module` Failure)

## Failure Mode

When a machine policy or proxy configuration unregisters `PSGallery` and replaces it with a private/proxy repository in `PSRepositories.xml`, previously installed modules (such as `Microsoft.WinGet.Client`) still retain `Repository = PSGallery` and `RepositorySourceLocation = https://www.powershellgallery.com/api/v2` inside their `PSGetModuleInfo.xml`. Because `PSGallery` is no longer registered, `Get-InstalledModule` substitutes the raw URL for the repository name, and `Update-Module` passes that URL to `Install-Package -Source`, which fails with `Unable to find repository 'https://www.powershellgallery.com/api/v2'`.

## Detect (Read-Only)

```powershell
$repos = @(Get-PSRepository -ErrorAction SilentlyContinue)
$repoNames = @($repos | ForEach-Object { $_.Name })
$orphaned = @(Get-InstalledModule -ErrorAction SilentlyContinue | Where-Object {
    $_.Repository -notin $repoNames
} | Select-Object Name, Version, Repository)

[PSCustomObject]@{
    Status          = if ($orphaned.Count -gt 0) { 'FAIL' } else { 'PASS' }
    RegisteredRepos = $repoNames
    OrphanedModules = $orphaned
}
```

- **PASS**: `OrphanedModules.Count -eq 0`.
- **FAIL**: One or more installed PowerShell modules reference an unregistered repository name or raw URL.
- **SKIP**: `PowerShellGet` is not installed.

## Fix

Re-install the affected modules from the currently registered repository (confirm the target repository name from `RegisteredRepos` first) so their `PSGetModuleInfo.xml` points to the active source:

```powershell
param([Parameter(Mandatory)][string]$TargetRepository)

$repoNames = @(Get-PSRepository -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
if ($TargetRepository -notin $repoNames) {
    throw "Repository '$TargetRepository' is not registered. Available: $($repoNames -join ', ')"
}

$orphaned = @(Get-InstalledModule -ErrorAction SilentlyContinue | Where-Object { $_.Repository -notin $repoNames })
foreach ($m in $orphaned) {
    Install-Module -Name $m.Name -Repository $TargetRepository -Scope CurrentUser -Force
}
```

## Verify

Re-run `Detect (Read-Only)` and confirm `OrphanedModules.Count -eq 0`.

- **PASS**: `Status -eq 'PASS'` and `Update-Module -WhatIf` completes without `Unable to find repository`.

## Rollback

If `PSGallery` should be restored instead of migrating modules to the proxy repository, run `Register-PSRepository -Default` (only where host policy permits).

## Edge Cases

- `PowerShellGet` (`PSRepositories.xml`) and `Microsoft.PowerShell.PSResourceGet` (`PSResourceRepository.xml`) maintain separate repository registries; check `Get-PSResourceRepository` as well if using `Update-PSResource`.
- Do not blindly run `Register-PSRepository -Default` on policy-managed hosts where `PSGallery` was intentionally replaced by a proxy feed—policy scripts may overwrite it again.
