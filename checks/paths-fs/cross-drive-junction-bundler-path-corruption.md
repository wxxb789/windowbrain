---
id: cross-drive-junction-bundler-path-corruption
category: paths-fs
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Bun, Node.js, pnpm, multi-drive Dev Drive / CI `C:` + `D:`)
symptoms:
  - "Bundler (Bun / esbuild / Node) fails on Windows with nonexistent double-drive paths like `C:\\D:\\a\\...`"
  - "Tests pass when `TEMP` and repo are on the same drive, but fail in multi-drive CI (`C:` temp + `D:` workspace) or secondary Dev Drive setups when resolving modules through a directory junction"
---

# Cross-Drive Junctions Corrupt Bundler Relative Paths Into Double-Drive Paths (`C:\D:\...`)

## Failure Mode

When a repository lives on one drive (e.g., a secondary Dev Drive or GitHub Actions `D:`) and a test fixture, scratch directory, or `TEMP` lives on another drive (`C:`), creating a Windows directory junction (`mklink /J`) pointing across drives breaks relative-path math in bundlers like Bun/esbuild. Because no valid relative path exists between two Windows drive roots, metadata keys (e.g., Bun build metafiles) emit hybrid paths such as `../../.../D:/a/...`. Calling `path.resolve(baseDir, metaKey)` on a `C:` base directory then folds that into an invalid, nonexistent double-drive path (`C:\D:\a\...`), causing module resolution and packaging self-tests to fail.

## Detect (Read-Only)

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$repoDrive = if ($LASTEXITCODE -eq 0 -and $repoRoot) { [IO.Path]::GetPathRoot((Resolve-Path $repoRoot).Path) } else { $null }
$tempDrive = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($env:TEMP))

$sameDrive = if ($repoDrive) { $repoDrive.Equals($tempDrive, [StringComparison]::OrdinalIgnoreCase) } else { $true }

[PSCustomObject]@{
    Status    = if (-not $sameDrive) { 'FAIL' } else { 'PASS' }
    RepoRoot  = $repoRoot
    RepoDrive = $repoDrive
    TempPath  = $env:TEMP
    TempDrive = $tempDrive
    SameDrive = $sameDrive
}
```

- **PASS**: `SameDrive -eq $true` (or no cross-drive junctions are created during builds/tests).
- **FAIL**: `SameDrive -eq $false` (`TEMP` is on a different drive than the repo root, risking cross-drive junction path corruption in bundlers and test fixtures).
- **SKIP**: Not inside a Git repository.

## Fix

1. **Keep `TEMP`/`TMP` and test scratch directories on the same volume as the repository** (see `checks/perf-defender/devdrive-same-volume-caches.md`).
2. **In build/test code that resolves bundler metafile keys or junction targets**:
   - Canonicalize paths with `fs.realpathSync` before computing `path.relative`, and guard against drive-letter prefixes embedded after `../` segments before calling `path.resolve`.
   - In CI (`windows-latest` where `RUNNER_TEMP` is on `D:` or `C:`), create fixture directories under the same drive as `GITHUB_WORKSPACE` (e.g., `path.join(process.env.GITHUB_WORKSPACE, '..', '.tmp')`) rather than `os.tmpdir()` if they junction into `node_modules`.

## Verify

Re-run `Detect (Read-Only)` and confirm `SameDrive -eq $true`, or run the affected bundler self-test with `TEMP` set to a directory on the same drive as the repository.

- **PASS**: `SameDrive -eq $true` and bundler metafile resolution emits zero double-drive paths (`[A-Za-z]:\\[A-Za-z]:\\`).

## Rollback

Restore `TEMP`/`TMP` to `%LOCALAPPDATA%\Temp` if you moved it solely for a one-off test run.

## Edge Cases

- `mklink /J` invoked from Git Bash via `cmd /c` can also fail with `The filename, directory name, or volume label syntax is incorrect` if MSYS2 rewrites `/J` or POSIX slashes are passed; always pass native Windows backslash paths and scope `MSYS_NO_PATHCONV=1` or run from `pwsh`.
