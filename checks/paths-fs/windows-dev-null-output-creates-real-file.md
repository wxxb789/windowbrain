---
id: windows-dev-null-output-creates-real-file
category: paths-fs
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Go, Rust, C/C++, native Windows compilers/linkers, Git)
symptoms:
  - "`go build -o /dev/null`, `rustc -o /dev/null`, `clang -o /dev/null`, or `gcc -o /dev/null` creates a real `./dev/null` binary file (often 10-50+ MB) inside the repository"
  - "`git add -A` stages and pushes an unexpected `dev/null` or `<subdir>/dev/null` binary artifact into a commit or PR"
  - "Native Windows CLI fails with `The system cannot find the path specified` or writes a literal `dev\\null` file when passed `/dev/null` as an output path argument"
---

# Windows `-o /dev/null` Writes a Real `dev\null` File Instead of `NUL`

## Failure Mode

Shell redirection (`> /dev/null`) is interpreted by Git Bash/MSYS2 and mapped to Windows' null device (`NUL`). By contrast, passing `/dev/null` as an **option value** (`go build -o /dev/null`, `rustc -o /dev/null`, `clang -o /dev/null`, `curl -o /dev/null` in some native builds, or Python/PowerShell `ProcessStartInfo` args) hands the path directly to Win32 file APIs. On Windows:

1. `/dev/null` is **not** a reserved null device name (`NUL` is). Win32 treats `/dev/null` as `\dev\null` on the current drive or creates a literal `dev\null` file/directory inside the working directory when normalized by toolchains.
2. Compile-check commands like `go build -o /dev/null ./...` or `gcc -o /dev/null foo.c` silently emit a real multi-megabyte executable at `dev/null` (or `<package>/dev/null`). Subsequent `git add -A` sweeps the binary into commits and PRs.

## Detect (Read-Only)

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'Run inside a Git repository to scan for accidental dev/null artifacts and scripts' }
    return
}

# 1. Find any tracked or untracked literal dev/null file inside the repo working tree
$devNullArtifacts = @(Get-ChildItem -LiteralPath $repoRoot -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Name -ieq 'null' -and
        $_.Directory.Name -ieq 'dev' -and
        $_.FullName -notmatch '[\\/]\.git[\\/]'
    } |
    Select-Object -First 20 FullName, @{ Name = 'SizeMB'; Expression = { [math]::Round($_.Length / 1MB, 2) } })

# 2. Scan tracked scripts, workflows, Makefiles, and Go/Rust/C build wrappers for -o /dev/null
$psi = New-Object Diagnostics.ProcessStartInfo 'git', ('-C "' + $repoRoot.Replace('"', '\"') + '" ls-files -z -- "*.sh" "*.ps1" "*.psm1" "*.py" "*.yml" "*.yaml" "Makefile" "*.mk" "Justfile" "*.json"')
$psi.RedirectStandardOutput = $true
$psi.UseShellExecute = $false
$psi.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
$proc = [Diagnostics.Process]::Start($psi)
$rawLs = $proc.StandardOutput.ReadToEnd()
$proc.WaitForExit()
$textFiles = @($rawLs -split "`0" | Where-Object { $_ -ne '' } |
    ForEach-Object { Join-Path $repoRoot $_ } |
    Where-Object { Test-Path -LiteralPath $_ })

$offendingCalls = @()
if ($textFiles.Count -gt 0) {
    $offendingCalls = @(Select-String -LiteralPath $textFiles -Pattern '(?:\b(?:go\s+build|rustc|clang(?:\+\+)?|g(?:cc|\+\+)|cc|ld)\b[^\r\n]*-o\s*=?\s*/dev/null|-o\s+/dev/null)' |
        Where-Object { $_.Line -notmatch '\bcurl\b' -and $_.Line -notmatch '^\s*#' } |
        Select-Object -First 20 Path, LineNumber, Line)
}

$status = if ($devNullArtifacts.Count -gt 0 -or $offendingCalls.Count -gt 0) { 'FAIL' } else { 'PASS' }

[PSCustomObject]@{
    Status                = $status
    RepoRoot              = $repoRoot
    DevNullArtifactCount  = $devNullArtifacts.Count
    DevNullArtifacts      = $devNullArtifacts
    OffendingCommandCount = $offendingCalls.Count
    OffendingCommands     = $offendingCalls
}
```

- **PASS**: `Status -eq 'PASS'` (`DevNullArtifactCount -eq 0` AND `OffendingCommandCount -eq 0`).
- **FAIL**: `Status -eq 'FAIL'` (one or more accidental `dev/null` files exist in the working tree OR tracked build scripts pass `-o /dev/null` to native compilers/linkers).
- **SKIP**: `Status -eq 'SKIP'` (not inside a Git repository).

## Fix

1. **Remove any accidental `dev/null` artifact** (and remove the empty `dev` directory only if it contains nothing else; if already tracked by Git, unstage/remove it via `git rm`):

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) { throw 'Run inside the target Git repository.' }
$repoRootFull = [IO.Path]::GetFullPath($repoRoot).TrimEnd('\', '/')

$artifacts = @(Get-ChildItem -LiteralPath $repoRoot -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Name -ieq 'null' -and
        $_.Directory.Name -ieq 'dev' -and
        $_.FullName -notmatch '[\\/]\.git[\\/]'
    })

foreach ($file in $artifacts) {
    $fullPath = [IO.Path]::GetFullPath($file.FullName)
    $rel = $fullPath.Substring($repoRootFull.Length + 1).Replace('\', '/')
    & git -C $repoRoot ls-files --error-unmatch -- $rel 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        & git -C $repoRoot rm -- $rel
    } else {
        Remove-Item -LiteralPath $file.FullName -Force
    }
    $parent = $file.Directory.FullName
    if ((Test-Path -LiteralPath $parent) -and @(Get-ChildItem -LiteralPath $parent -Force).Count -eq 0) {
        Remove-Item -LiteralPath $parent -Force
    }
}
```

2. **Replace `-o /dev/null` compile-checks with portable, cross-platform commands** that never emit a working-tree binary:
   - **Go**: use `go build ./...` without `-o` (Go discards package build output when building multiple packages or use `go vet ./...` / `go test -run '^$' ./...` to compile packages and tests without running them). If a single `main` package must discard output, write to a temp file (`$out = Join-Path ([IO.Path]::GetTempPath()) 'go-check.exe'; go build -o $out .`) and delete it in `finally`, rather than `-o NUL` (some linkers fail on `NUL` seek/truncate calls).
   - **Rust**: use `cargo check` instead of `rustc -o /dev/null`.
   - **C / C++ (`clang`, `gcc`)**: use `-fsyntax-only` for syntax/type checks, or `-o NUL` on native Windows (or a temp file under `$env:TEMP` deleted in `finally` if the linker requires seekable output).
   - **Python / PowerShell cross-platform null device**: use `os.devnull` in Python (`'nul'` on Windows, `'/dev/null'` on POSIX) and `$null` (or `NUL` for native CLI paths) in PowerShell.

## Verify

Re-run `Detect (Read-Only)` and confirm:
- `DevNullArtifactCount -eq 0`
- `OffendingCommandCount -eq 0`
- `git status --short` shows no untracked `dev/` or `dev/null` entries.

## Rollback

- If a tracked `dev/null` file was removed by mistake (rare), restore it with `git checkout HEAD -- <relpath>`.
- Revert script edits with `git checkout -- <script-path>`.

## Edge Cases

- **Do not assume `-o NUL` works for every Windows linker**: `NUL` is a character device, not a seekable file. Compilers/linkers that `lseek`, `ftruncate`, memory-map, or atomic-rename their output fail on `NUL`; prefer `cargo check`, `go test -run '^$'`, `-fsyntax-only`, or a throwaway path inside `$env:TEMP`.
- **Do not create a literal file named `nul` on Windows**: Win32 treats `NUL` (case-insensitive, with or without extension) as a reserved device name; if a tool ever creates one via `\\?\` paths, deleting it requires the extended-length prefix (`cmd.exe /c "del \\?\<full-path>\nul"`).
- **MSYS2 path conversion does not save native `-o /dev/null` everywhere**: Git Bash converts `/dev/null` to `nul` only under specific MSYS2 heuristics, and does not run at all when commands execute from PowerShell, `cmd.exe`, Python `subprocess`, or embedded Bash engines.
