---
id: pwsh-dotnet-cwd-and-tar-drive-letter
category: shell-encoding
severity: medium
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (PowerShell .NET File APIs, Git Bash GNU tar)
symptoms:
  - '[IO.File]::WriteAllText or [IO.File]::ReadAllText in PowerShell reads/writes the wrong directory after Set-Location'
  - 'GNU tar in Git Bash fails with "Cannot connect to C: resolve failed" when given a Windows drive-letter path'
---

# PowerShell `.NET` Current-Directory Divergence & GNU `tar` Drive-Letter Trap

## Failure Mode

Two subtle Windows path-resolution traps silently corrupt or fail file operations in agent scripts:
1. **PowerShell `.NET` current-directory divergence**: `Set-Location` (`cd`, `Push-Location`) updates PowerShell's provider location, **not** `[System.Environment]::CurrentDirectory`. Calling `.NET` static APIs with relative paths (such as `[System.IO.File]::WriteAllText('out.txt', ...)`) reads or writes relative to the process's initial startup directory instead of the current PowerShell working directory.
2. **GNU `tar` in Git Bash treats `<drive>:` as a remote host**: Passing `C:\path\archive.tar` or `C:/path/archive.tar` to MSYS2/Git Bash GNU `tar` triggers remote-host syntax (`host:file`), failing with `Cannot connect to C: resolve failed` unless `--force-local` (or `TAR_OPTIONS=--force-local`) is set, or Windows' built-in `C:\Windows\System32\tar.exe` (bsdtar) is used.

## Detect (Read-Only)

```powershell
$psCwd   = (Get-Location).ProviderPath
$netCwd  = [System.Environment]::CurrentDirectory
$winTar  = (Get-Command tar -ErrorAction SilentlyContinue | Select-Object -First 1).Source
$bash    = Get-Command bash -ErrorAction SilentlyContinue
$bashTar = if ($bash) { (& $bash.Source -c 'command -v tar; tar --version 2>/dev/null | head -n 1' 2>$null) -join ' | ' } else { 'NO_BASH' }

[PSCustomObject]@{
  PS_ProviderPath   = $psCwd
  DotNet_Cwd        = $netCwd
  CwdDiverged       = ($psCwd -ne $netCwd)
  Pwsh_TarPath      = $winTar
  GitBash_TarInfo   = $bashTar
}
```

- **PASS**: scripts always pass resolved absolute paths to `.NET` file APIs, and Git Bash `tar` invocations pass `--force-local` (or use `System32\tar.exe` / POSIX `/c/...` paths).
- **FAIL**: `CwdDiverged -eq $true` while a script uses relative paths with `[IO.File]` APIs, OR Git Bash GNU `tar` fails on `C:\...` paths.

## Fix

1. **Always resolve absolute paths before `.NET` file APIs in PowerShell**:
```powershell
$absPath = Join-Path (Get-Location).ProviderPath 'output.txt'
[System.IO.File]::WriteAllText($absPath, $content, [System.Text.UTF8Encoding]::new($false))
```

2. **Avoid GNU `tar` remote-host errors on Windows paths in Git Bash**:
```bash
TAR_OPTIONS=--force-local tar -cf C:/path/to/archive.tar -C C:/path/to/src .
# Or invoke Windows built-in bsdtar directly:
/c/Windows/System32/tar.exe -cf C:/path/to/archive.tar -C C:/path/to/src .
```

## Verify

```powershell
# Verify resolved path is rooted and independent of [Environment]::CurrentDirectory
$resolved = Join-Path (Get-Location).ProviderPath 'probe.txt'
[System.IO.Path]::IsPathRooted($resolved)

# Verify Windows bsdtar is available
Test-Path "$env:SystemRoot\System32\tar.exe"
```

- **PASS**: `[System.IO.Path]::IsPathRooted($resolved)` is `$true`, and Git Bash `tar --force-local` or `System32\tar.exe` succeeds on drive-letter paths.

## Rollback

No persistent host state is modified; remove any temporary `TAR_OPTIONS` export if set in the shell.

## Edge Cases

- Calling `[System.Environment]::CurrentDirectory = (Get-Location).ProviderPath` manually in a shared PowerShell runspace can surprise concurrent threads or modules; resolving each path via `Join-Path (Get-Location).ProviderPath` (or `Resolve-Path`) is safer.
- Setting `TAR_OPTIONS=--force-local` in Git Bash affects GNU `tar` only; Windows `System32\tar.exe` (libarchive/bsdtar) ignores `TAR_OPTIONS` and handles drive letters natively.
