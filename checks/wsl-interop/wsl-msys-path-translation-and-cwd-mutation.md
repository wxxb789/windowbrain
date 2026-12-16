---
id: wsl-msys-path-translation-and-cwd-mutation
category: wsl-interop
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Git Bash / MSYS2, WSL2, git worktrees, agent scratch scripts)
symptoms:
  - "Passing a Git Bash/MSYS path (`/c/...`, `/d/...`) into `wsl.exe` fails `git clone` or `cd` with `No such file or directory`"
  - "After a failed `cd` or `git clone` inside a `wsl.exe` wrapper without `set -e`, subsequent `git` commands execute in the caller's session CWD and mutate the primary repo checkout"
  - "`uv run`, `git`, or Windows tools invoked from WSL fail when given `/mnt/<drive>/...` paths instead of Windows paths"
---

# MSYS `/c/...` Path Passed to `wsl.exe` Failing `git clone` & Mutating Primary Checkout

## Failure Mode

Windows developers and AI agents routinely bridge three incompatible path namespaces on the same machine:

- **Win32**: `C:\Users\name\repo` (or `C:/Users/name/repo`)
- **MSYS2 / Git Bash**: `/c/Users/name/repo`
- **WSL2**: `/mnt/c/Users/name/repo` (or custom `/etc/wsl.conf` `[automount] root`)

Two high-impact failure modes occur at this boundary:

1. **Silent primary-checkout corruption**: A script running in Git Bash builds a scratch path or source repo path in MSYS format (`/c/...` or `/d/...`) and passes it into `wsl.exe`. Inside WSL, `/c/...` does not exist, so `git clone /c/... "$scratch"` or `cd "$scratch"` fails. Because `wsl.exe` inherits the caller's Windows working directory (translated to `/mnt/<drive>/...`), any subsequent `git checkout`, `git add`, or `git commit` in a script lacking `set -eu` and `git -C "$scratch"` executes directly inside the **primary repository checkout**—detaching `HEAD` or committing untracked scratch files.
2. **Hardcoded `/mnt/<drive>` vs custom automount roots**: Even when scripts hand-translate `/c/...` -> `/mnt/c/...` with `sed`, hosts with custom `[automount] root = /` in `/etc/wsl.conf` break hardcoded `/mnt/` rewrites. Always translate dynamically with `cygpath -w` (MSYS -> Win32) and `wslpath -u` / `wslpath -w` (Win32 <-> WSL).

## Detect (Read-Only)

```powershell
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'wsl.exe not installed' }
    return
}

# Discover installed WSL distributions dynamically (do not hardcode a distro name)
$distroLines = ((& wsl.exe --list --verbose 2>&1) -replace "`0", '') -split "`r?`n" | Where-Object { $_.Trim() }
$defaultLine = $distroLines | Where-Object { $_ -match '^\s*\*' } | Select-Object -First 1
$defaultDistro = if ($defaultLine) { ($defaultLine -replace '^\s*\*\s*', '').Split(' ', [StringSplitOptions]::RemoveEmptyEntries)[0] } else { '' }
if (-not $defaultDistro) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'No WSL distributions registered' }
    return
}

# 1. Verify wslpath round-trip dynamically against the current working directory
$cwdWin = (Get-Location).ProviderPath
$cwdWsl = (& wsl.exe -d $defaultDistro -e wslpath -u $cwdWin 2>$null | Out-String).Trim()
$roundTripWin = if ($cwdWsl) { (& wsl.exe -d $defaultDistro -e wslpath -w $cwdWsl 2>$null | Out-String).Trim() } else { '' }
$wslPathOk = ($LASTEXITCODE -eq 0) -and [bool]$cwdWsl -and ($roundTripWin.TrimEnd('\') -ieq $cwdWin.TrimEnd('\'))

# 2. Check WSL automount root prefix (detect custom /etc/wsl.conf root vs default /mnt/)
$wslConf = (& wsl.exe -d $defaultDistro -e sh -c 'test -r /etc/wsl.conf && cat /etc/wsl.conf || true' 2>$null | Out-String)
$automountRoot = '/mnt/'
if ($wslConf -match '(?ms)^\[automount\]\r?\n(.*?)(?=^\[|\z)' -and $Matches[1] -match '(?m)^\s*root\s*=\s*(\S+)') {
    $automountRoot = $Matches[1].Trim().Trim('"', "'")
}

# 3. Audit tracked shell scripts inside a Git repo for wsl.exe invocations passing raw MSYS /<drive>/ paths
#    (skip when /etc/wsl.conf sets [automount] root = /, where /<drive>/ is a valid WSL automount path)
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
$unsafeWslScripts = @()
$normalizedAutomountRoot = '/' + $automountRoot.Trim('/')
if ($LASTEXITCODE -eq 0 -and $repoRoot -and ($normalizedAutomountRoot -ne '/')) {
    $psi = New-Object Diagnostics.ProcessStartInfo 'git', ('-C "' + $repoRoot.Replace('"', '\"') + '" ls-files -z -- "*.sh"')
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $proc = [Diagnostics.Process]::Start($psi)
    $rawLs = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()
    $shRelFiles = @($rawLs -split "`0" | Where-Object { $_ -ne '' })
    foreach ($rel in $shRelFiles) {
        $f = Join-Path $repoRoot $rel
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $lines = [IO.File]::ReadAllLines($f)
        for ($i = 0; $i -lt $lines.Length; $i++) {
            $line = $lines[$i]
            if ($line -match '^\s*#') { continue }
            $rootPrefixRegex = [regex]::Escape($normalizedAutomountRoot)
            if ($line -match '\bwsl(?:\.exe)?\b' -and $line -match "(?<!$rootPrefixRegex)/[a-zA-Z]/") {
                $unsafeWslScripts += [PSCustomObject]@{
                    Path       = $rel.Replace('\', '/')
                    LineNumber = $i + 1
                    Line       = $line.Trim()
                }
            }
        }
    }
}

$status = if ((-not $wslPathOk) -or $unsafeWslScripts.Count -gt 0) { 'FAIL' } else { 'PASS' }

[PSCustomObject]@{
    Status               = $status
    DefaultDistro        = $defaultDistro
    CwdWin               = $cwdWin
    CwdWsl               = $cwdWsl
    WslPathRoundTripOk   = $wslPathOk
    AutomountRoot        = $automountRoot
    UnsafeWslScriptCount = $unsafeWslScripts.Count
    UnsafeWslScripts     = @($unsafeWslScripts | Select-Object -First 15)
}
```

- **PASS**: `Status -eq 'PASS'` (`WslPathRoundTripOk -eq $true` AND `UnsafeWslScriptCount -eq 0`).
- **FAIL**: `Status -eq 'FAIL'` (`wslpath` round-trip failed OR tracked `.sh` scripts pass raw MSYS `/<drive>/...` paths to `wsl.exe`).
- **SKIP**: `Status -eq 'SKIP'` (`wsl.exe` is not installed).

## Fix

1. **Translate paths dynamically at the boundary—never pass raw MSYS `/<drive>/...` paths to `wsl.exe`**:
   - From **Git Bash / MSYS2** into **WSL**: convert MSYS -> Win32 with `cygpath -w`, then Win32 -> WSL with `wsl.exe -d <Distro> -e wslpath -u` (or pass the Win32 path to `wsl.exe ... -e bash -s -- "$win_src"` and run `wslpath -u "$1"` inside WSL; use `-e`, not `--`, so WSL does not pass Windows backslashes through a login shell first).
   - From **PowerShell** into **WSL**: pass `(Get-Item -LiteralPath $p).FullName` (Win32) and run `wslpath -u "$1"` inside WSL.
   - From **WSL** into **Windows executables** (`uv.exe`, `git.exe`, `pwsh.exe`): convert with `wslpath -w "$linux_path"`.

```bash
# Safe Git Bash -> WSL bridge: fail closed, translate dynamically, and isolate CWD with --cd /tmp and git -C
# Disable MSYS2 argument conversion per-command so --cd /tmp is not rewritten to Windows %TEMP%
# Set WSL_DISTRO from `wsl.exe --list --quiet` (or use DefaultDistro discovered in Detect)
set -euo pipefail
SRC_REPO="${SRC_REPO:-$(git rev-parse --show-toplevel)}"
COMMON_GIT_DIR="$(git -C "$SRC_REPO" rev-parse --path-format=absolute --git-common-dir)"
test -n "$SRC_REPO" && test -n "$COMMON_GIT_DIR"
WSL_DISTRO="${WSL_DISTRO:-$(wsl.exe --list --quiet 2>/dev/null | tr -d '\0\r' | awk 'NF{print $1; exit}')}"
test -n "$WSL_DISTRO"
win_git_dir="$(cygpath -w "$COMMON_GIT_DIR")"
head_sha="$(git -C "$SRC_REPO" rev-parse HEAD)"
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' wsl.exe -d "$WSL_DISTRO" --cd /tmp -e bash -s -- "$win_git_dir" "$head_sha" <<'EOF'
set -euo pipefail
git_dir_wsl="$(wslpath -u "$1")"
head_sha="$2"
scratch="$(mktemp -d /tmp/wsl-work.XXXXXX)"
trap 'rm -rf "$scratch"' EXIT
git clone -- "$git_dir_wsl" "$scratch/repo"
git -C "$scratch/repo" checkout --detach "$head_sha"
git -C "$scratch/repo" status --short
EOF
```

2. **Pass `--cd /tmp` (or `--cd ~`) to `wsl.exe` for scratch work** so even if an error occurred before `cd`, WSL never starts inside the host's primary Git repository checkout.
3. **Always pair `set -euo pipefail` with explicit `git -C "$scratch"`** on every Git invocation inside scratch scripts.

## Verify

```powershell
$distroLines = ((& wsl.exe --list --verbose 2>&1) -replace "`0", '') -split "`r?`n" | Where-Object { $_.Trim() }
$defaultLine = $distroLines | Where-Object { $_ -match '^\s*\*' } | Select-Object -First 1
$distro = if ($defaultLine) { ($defaultLine -replace '^\s*\*\s*', '').Split(' ', [StringSplitOptions]::RemoveEmptyEntries)[0] } else { throw 'No default WSL distribution found.' }
$cwdWin = (Get-Location).ProviderPath
$probeScript = (@'
set -euo pipefail
src_wsl="$(wslpath -u "$1")"
test -d "$src_wsl"
printf 'PWD=%s SRC_WSL=%s\n' "$PWD" "$src_wsl"
# trailing comment absorbs the CRLF appended by PowerShell piped stdin
'@) -replace "`r`n", "`n"
$probe = $probeScript | wsl.exe -d $distro --cd /tmp -e bash -s -- $cwdWin 2>&1 | Out-String
$matched = $probe -match '(?m)^PWD=/tmp SRC_WSL=/'

[PSCustomObject]@{
    Distro   = $distro
    ExitCode = $LASTEXITCODE
    Matched  = $matched
    Output   = $probe.Trim()
}
```

- **PASS**: `ExitCode -eq 0`, `Matched -eq $true` (`Output` matches `(?m)^PWD=/tmp SRC_WSL=/`), AND re-running `Detect (Read-Only)` reports `Status -eq 'PASS'`.

## Rollback

No persistent host or WSL configuration is modified; revert any updated shell scripts with `git checkout -- <script-path>`.

## Edge Cases

- **Use `wsl.exe -e bash -s -- "$win_path"`, not `wsl.exe -- bash -s -- "$win_path"`**: without `-e` (`--exec`), `wsl.exe` passes the command line through the distro's default shell before launching `bash`, which strips unescaped backslashes (`C:\Users\...` -> `C:Users...`) and breaks `wslpath -u "$1"`.
- **Scope `MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'` per `wsl.exe` call from Git Bash / MSYS2**: otherwise MSYS2 auto-converts `--cd /tmp` into the host's Windows `%TEMP%` path before `wsl.exe` starts, breaking Linux `/tmp` CWD isolation (do not set `MSYS_NO_PATHCONV=1` globally; see `runtime-crlf-jq-and-msys-pathconv`).
- **Do not pass `--cd /c/...` to `wsl.exe`**: `wsl.exe --cd` interprets Linux paths starting with `/` inside the distro (or Windows paths like `C:\...` on the host); passing an MSYS `/c/...` path to `--cd` fails immediately.
- **Linked Windows worktrees inside WSL**: a Windows-created linked worktree writes a `.git` pointer file containing a Win32 path (`gitdir: C:/.../.git/worktrees/<name>`), which Linux `git clone` cannot follow directly. Resolve `--git-common-dir` and `HEAD` on the Windows side, clone that common Git dir, and check out the exact commit (`checkout --detach "$head_sha"`) as shown in `Fix`.
- **Avoid invoking `wslpath -u` on a path that starts with `-` or contains backslashes inside unquoted double-quoted shell strings**: pass the Windows path via positional parameter (`bash -s -- "$win_path"`) rather than interpolating into `bash -lc "..."` (see `wsl-nested-quoting-and-mnt-io`).
- **Keep heavy Linux builds off `/mnt/<drive>`**: cloning from `"$git_dir_wsl"` into `mktemp -d /tmp/...` (ext4) solves both path-isolation safety and 9P `/mnt/<drive>` I/O latency in one step.
