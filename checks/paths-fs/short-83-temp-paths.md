---
id: short-83-temp-paths
category: paths-fs
severity: medium
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (GitHub Windows runners, path-comparing tests, Python/Rust/Node)
symptoms:
  - Path equality assertions fail because TEMP contains an 8.3 short name (e.g., RUNNER~1 or USERNA~1)
  - Tests pass locally on Windows but fail in GitHub Actions windows-latest with mismatched paths
  - ReFS Dev Drive TEMP directories cause intermittent Directory.Move Access Denied errors in tests
---

# Windows 8.3 Short Paths (`TEMP`) & Path Canonicalization

## Failure Mode

Windows volumes with 8.3 short-name generation enabled (including GitHub Actions `windows-latest` runners, where `TEMP` is `C:\Users\RUNNER~1\AppData\Local\Temp`) expose two spellings for the same directory: the 8.3 short alias (`RUNNER~1`) and the full long path (`runneradmin`).
- Tools/APIs return a mix of short and long spellings (`os.path.abspath` preserves `RUNNER~1`; `os.path.realpath` or `fs::canonicalize` expands it to `runneradmin` or `\\?\C:\...`).
- Tests or code comparing raw path strings fail only on short-name hosts or CI runners.
- Separately, pointing `TEMP`/`TMP` at a ReFS Dev Drive can trigger intermittent `Directory.Move` `Access Denied` flakes in some .NET/file-watcher tests.

## Detect (Read-Only)

```powershell
$tempRaw  = $env:TEMP
$tmpRaw   = $env:TMP
$tempLong = if (Test-Path $tempRaw) { (Get-Item -LiteralPath $tempRaw).FullName } else { $tempRaw }
$hasTilde = ($tempRaw -match '~\d') -or ($tmpRaw -match '~\d')
$drive    = if ($tempLong -match '^([A-Za-z]):') { $Matches[1] } else { $null }
$fsType   = if ($drive) { (Get-Volume -DriveLetter $drive -ErrorAction SilentlyContinue).FileSystem } else { 'UNKNOWN' }

[PSCustomObject]@{
  TEMP_Raw          = $tempRaw
  TEMP_Long         = $tempLong
  Has83ShortPath    = $hasTilde
  TEMP_FileSystem   = $fsType
}
```

- **PASS**: `Has83ShortPath -eq $false` AND path-comparing code/tests canonicalize both sides (and `TEMP_FileSystem` is not causing `Directory.Move` failures).
- **FAIL**: `Has83ShortPath -eq $true` while tests/tools compare uncanonicalized paths, OR `Directory.Move` access-denied flakes occur on a ReFS `TEMP` volume.

## Fix

1. **In code and tests (portable root fix)**: always normalize both sides to one canonical spelling before comparing paths:
   - Python: `os.path.realpath(p)` (resolves 8.3 short names on Python 3.10+ on Windows) or `Path(p).resolve()`.
   - Rust: `std::fs::canonicalize` (strip `\\?\` prefix consistently if comparing display paths).
   - PowerShell: `(Get-Item -LiteralPath $p).FullName` or `[System.IO.Path]::GetFullPath($p)`.

2. **Reproduce CI 8.3 short-path bugs locally** before pushing:
```powershell
# Find or create a short alias dir (on an NTFS volume with 8.3 enabled) and run tests under it
$shortTmp = (cmd.exe /c "for %I in (`"$env:TEMP`") do @echo %~sI").Trim()
$env:TEMP = $shortTmp
$env:TMP  = $shortTmp
# Run your path-sensitive test suite in this shell
```

3. **If ReFS `TEMP` triggers `Directory.Move` access-denied flakes in a test run**, scope `TEMP`/`TMP` to an NTFS directory for that shell:
```powershell
$ntfsTmp = Join-Path $env:LOCALAPPDATA 'Temp'
$env:TEMP = $ntfsTmp
$env:TMP  = $ntfsTmp
```

## Verify

```powershell
# Confirm canonical resolution eliminates 8.3 mismatch
$shortTmp = (cmd.exe /c "for %I in (`"$env:TEMP`") do @echo %~sI").Trim()
(Get-Item -LiteralPath $shortTmp).FullName -eq (Get-Item -LiteralPath $env:TEMP).FullName
```

- **PASS**: canonicalization returns `$true` and path-sensitive tests pass under both short and long `TEMP`.

## Rollback

Shell-scoped `$env:TEMP` / `$env:TMP` changes expire automatically when the shell exits.

## Edge Cases

- `cmd /c for %I in (...) do @echo %~sI` only returns a `~1` name if the underlying NTFS volume has 8.3 name creation enabled (`fsutil 8dot3name query <drive>:`). On volumes with 8.3 disabled, test canonicalization explicitly via a symlink/junction or CI.
- Rust `std::fs::canonicalize` prepends the verbatim prefix `\\?\`, which breaks downstream tools that do not accept extended-length paths; strip `\\?\` when passing paths to external CLIs.
- **Mixed-runtime `/tmp` divergence across shells**: On Windows, `/tmp` does **not** point to a single shared directory across runtimes—Git Bash/MSYS2 maps `/tmp` to `%TEMP%`, WSL maps `/tmp` to the Linux distro's ext4/tmpfs, and some embedded POSIX bash engines provision an ephemeral per-invocation `/tmp` that vanishes between tool calls. Never pass state across separate shell/tool invocations via `/tmp/...`; write cross-step artifacts under an explicit Windows-rooted directory (e.g., a dedicated subdir of `$env:TEMP` or `$env:LOCALAPPDATA` translated with `cygpath`/`wslpath` as needed) or keep write-and-read steps in one shell invocation.
