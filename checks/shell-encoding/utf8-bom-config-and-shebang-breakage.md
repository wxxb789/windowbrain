---
id: utf8-bom-config-and-shebang-breakage
category: shell-encoding
severity: high
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (PowerShell 5.1, Notepad, JSON/YAML/TOML configs, Python/CI gates, shell scripts)
symptoms:
  - "YAML/TOML/JSON config parser or CI gate silently misses top-level keys (false green) because file starts with UTF-8 BOM (`EF BB BF` / `U+FEFF`)"
  - "Python `json.loads(Path(...).read_text(encoding='utf-8'))` fails with `JSONDecodeError: Unexpected UTF-8 BOM`"
  - "Shell or Python script fails under Git Bash / WSL / Linux with `\\357\\273\\277#!/usr/bin/env: No such file or directory`"
  - "Frontmatter parser rejects Markdown file starting with `---` because `EF BB BF` precedes line 1"
---

# UTF-8 BOM (`EF BB BF`) Silently Breaking Config Parsers, Gates, and Shebangs

## Failure Mode

Windows PowerShell 5.1 (`Out-File -Encoding UTF8`, `Set-Content -Encoding UTF8`, `Export-Csv -Encoding UTF8`) and several Windows editors write a **UTF-8 Byte Order Mark (`0xEF 0xBB 0xBF`, Unicode `U+FEFF`)** at byte 0 of every file. PowerShell 7+ switched `-Encoding utf8` to UTF-8 without BOM, but Windows PowerShell 5.1 (`powershell.exe`) still emits a BOM by default.

When cross-platform tools read BOM-prefixed files on Windows or Linux CI:

1. **Silent config-gate false greens**: Python `Path.read_text(encoding="utf-8")` preserves `U+FEFF` as the first character of line 1. Line-based config checkers, YAML/TOML/INI key matchers, and Markdown frontmatter parsers fail to match top-level keys (`registries:`, `---`)—either rejecting valid files or silently skipping enforcement checks and exiting `0`.
2. **Strict JSON & shebang failures**: `json.loads` raises `Unexpected UTF-8 BOM`, and Unix/WSL/Git Bash kernels fail to recognize `#!` at byte 0 when bytes `0..2` are `EF BB BF`.

## Detect (Read-Only)

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
    [PSCustomObject]@{ Status = 'SKIP'; Reason = 'Run inside a Git repository to scan tracked text/config files for UTF-8 BOM' }
    return
}

# Scan tracked config, script, source, and Markdown files (excluding PowerShell 5.1 .ps1/.psm1/.psd1 where non-ASCII may intentionally require BOM)
$extensions = @(
    '.json', '.jsonc', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf', '.env',
    '.npmrc', '.py', '.sh', '.bash', '.zsh', '.md', '.txt', '.go', '.rs', '.js', '.ts', '.mjs', '.cjs'
)
$exactNames = @('.npmrc', '.gitignore', '.gitattributes', '.editorconfig', 'Makefile', 'Dockerfile', 'Justfile')

$bomFiles = @()
$psi = New-Object Diagnostics.ProcessStartInfo 'git', ('-C "' + $repoRoot.Replace('"', '\"') + '" ls-files -z')
$psi.RedirectStandardOutput = $true
$psi.UseShellExecute = $false
$psi.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
$proc = [Diagnostics.Process]::Start($psi)
$rawLs = $proc.StandardOutput.ReadToEnd()
$proc.WaitForExit()
$trackedRel = @($rawLs -split "`0" | Where-Object { $_ -ne '' })
foreach ($rel in $trackedRel) {
    $path = Join-Path $repoRoot $rel
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $name = [IO.Path]::GetFileName($path)
    $ext = [IO.Path]::GetExtension($path).ToLowerInvariant()
    if (($extensions -notcontains $ext) -and ($exactNames -notcontains $name)) { continue }
    $fs = $null
    try {
        $fs = [IO.File]::OpenRead($path)
        if ($fs.Length -lt 3) { continue }
        $buf = New-Object byte[] 3
        $read = $fs.Read($buf, 0, 3)
        if ($read -eq 3 -and $buf[0] -eq 0xEF -and $buf[1] -eq 0xBB -and $buf[2] -eq 0xBF) {
            $bomFiles += $rel.Replace('\', '/')
        }
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

$ps51Present = [bool](Get-Command powershell.exe -ErrorAction SilentlyContinue)
$ps7Present  = [bool](Get-Command pwsh.exe -ErrorAction SilentlyContinue)
$currentPsIs51 = ($PSVersionTable.PSEdition -eq 'Desktop')

$status = if ($bomFiles.Count -gt 0) { 'FAIL' } else { 'PASS' }

[PSCustomObject]@{
    Status         = $status
    CurrentShell   = "$($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
    CurrentIsPS51  = $currentPsIs51
    Pwsh7Installed = $ps7Present
    PS51Installed  = $ps51Present
    BomFileCount   = $bomFiles.Count
    BomFiles       = @($bomFiles | Select-Object -First 25)
}
```

- **PASS**: `Status -eq 'PASS'` (`BomFileCount -eq 0` across tracked non-PowerShell config, script, source, and Markdown files).
- **FAIL**: `Status -eq 'FAIL'` (`BomFileCount -gt 0`).
- **SKIP**: `Status -eq 'SKIP'` (not inside a Git repository).

## Fix

1. **Strip UTF-8 BOM bytes (`EF BB BF`) in place from the affected tracked files** (preserving existing file bytes, uncommitted edits, and line endings without re-encoding; records the exact modified paths under `$env:LOCALAPPDATA\windowbrain\backups\utf8-bom` so `Rollback` restores only the 3-byte BOM without discarding working-tree changes):

```powershell
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) { throw 'Run inside the target Git repository.' }
$repoRootFull = [IO.Path]::GetFullPath($repoRoot).TrimEnd('\', '/')
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $repoKey = ([BitConverter]::ToString($sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($repoRootFull.ToLowerInvariant()))) -replace '-', '').Substring(0, 16)
} finally {
    $sha256.Dispose()
}
$manifestDir = Join-Path $env:LOCALAPPDATA 'windowbrain\backups\utf8-bom'
$manifestPath = Join-Path $manifestDir ($repoKey + '.paths')
$modified = New-Object Collections.Generic.List[string]

$targets = @('<relpath-1>', '<relpath-2>') # replace with paths reported in BomFiles
foreach ($rel in $targets) {
    if ($rel -like '<relpath-*') { throw 'Replace placeholder paths with actual files from BomFiles.' }
    $full = Join-Path $repoRoot $rel
    $bytes = [IO.File]::ReadAllBytes($full)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $stripped = New-Object byte[] ($bytes.Length - 3)
        [Array]::Copy($bytes, 3, $stripped, 0, $stripped.Length)
        [IO.File]::WriteAllBytes($full, $stripped)
        [void]$modified.Add($rel.Replace('\', '/'))
    }
}

if ($modified.Count -gt 0) {
    if (-not (Test-Path -LiteralPath $manifestDir)) { New-Item -ItemType Directory -Path $manifestDir -Force | Out-Null }
    $existing = if (Test-Path -LiteralPath $manifestPath) { @([IO.File]::ReadAllLines($manifestPath, [Text.UTF8Encoding]::new($false))) } else { @() }
    $merged = @($existing + $modified | Where-Object { $_ -ne '' } | Select-Object -Unique)
    [IO.File]::WriteAllLines($manifestPath, [string[]]$merged, [Text.UTF8Encoding]::new($false))
}
```

2. **Prevent future BOM writes in PowerShell scripts**:
   - Prefer **PowerShell 7+ (`pwsh.exe`)** where `-Encoding utf8` defaults to UTF-8 without BOM (`utf8NoBOM`).
   - In scripts that may run under Windows PowerShell 5.1, write explicitly with `[IO.File]::WriteAllText($absPath, $content, [Text.UTF8Encoding]::new($false))` instead of `Set-Content -Encoding UTF8` or `Out-File -Encoding UTF8`.
3. **Harden Python config/gate readers against BOM false-greens**:
   - Read config files with `encoding="utf-8-sig"` (or explicitly reject leading `\ufeff` and exit non-zero in strict repo gates) instead of silently failing to match keys under `encoding="utf-8"`.

```python
from pathlib import Path

# Option A: tolerate BOM safely in parsers
text = Path("config.yaml").read_text(encoding="utf-8-sig")

# Option B: fail closed in strict lint/policy gates
raw = Path("config.yaml").read_bytes()
if raw.startswith(b"\xef\xbb\xbf"):
    raise SystemExit("config.yaml must not contain a UTF-8 BOM")
```

## Verify

Re-run `Detect (Read-Only)` and confirm:
- `Status -eq 'PASS'`
- `BomFileCount -eq 0`

## Rollback

```powershell
# Prepend the 3-byte UTF-8 BOM (EF BB BF) back onto only the exact files modified by Fix
# without touching uncommitted working-tree edits or line endings.
$repoRoot = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) { throw 'Run inside the target Git repository.' }
$repoRootFull = [IO.Path]::GetFullPath($repoRoot).TrimEnd('\', '/')
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $repoKey = ([BitConverter]::ToString($sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($repoRootFull.ToLowerInvariant()))) -replace '-', '').Substring(0, 16)
} finally {
    $sha256.Dispose()
}
$manifestPath = Join-Path $env:LOCALAPPDATA ("windowbrain\backups\utf8-bom\" + $repoKey + '.paths')
if (-not (Test-Path -LiteralPath $manifestPath)) {
    Write-Warning "No windowbrain UTF-8 BOM rollback manifest found at $manifestPath."
} else {
    $bom = [byte[]]@(0xEF, 0xBB, 0xBF)
    $paths = @([IO.File]::ReadAllLines($manifestPath, [Text.UTF8Encoding]::new($false)) | Where-Object { $_ -ne '' })
    foreach ($rel in $paths) {
        $full = Join-Path $repoRoot $rel
        if (-not (Test-Path -LiteralPath $full)) { continue }
        $bytes = [IO.File]::ReadAllBytes($full)
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { continue }
        $restored = New-Object byte[] ($bytes.Length + 3)
        [Array]::Copy($bom, 0, $restored, 0, 3)
        [Array]::Copy($bytes, 0, $restored, 3, $bytes.Length)
        [IO.File]::WriteAllBytes($full, $restored)
    }
    Remove-Item -LiteralPath $manifestPath -Force
}
```

## Edge Cases

- **Windows PowerShell 5.1 `.ps1`/`.psm1` files with non-ASCII characters**: PowerShell 5.1 interprets BOM-less `.ps1` scripts using the system ANSI codepage (e.g., CP1252/CP936) rather than UTF-8. That is why `Detect` intentionally excludes `.ps1`/`.psm1`/`.psd1` files; keep UTF-8 BOM on PowerShell 5.1 scripts that contain non-ASCII string literals, or restrict those scripts to ASCII/PowerShell 7+.
- **Do not confuse BOM (`EF BB BF`) with console codepage (`chcp 65001` / `PYTHONUTF8=1`)**: `PYTHONUTF8=1` (see `utf8-console`) sets Python's default text encoding to `utf-8`, NOT `utf-8-sig`; it does **not** strip a file's leading UTF-8 BOM.
- **Line-oriented regex/substring gates**: Even after fixing BOM handling, avoid parsing YAML/TOML/JSON with naive line regexes—equivalent valid syntax (quoted keys like `"registries":`, extra whitespace) can still produce false greens; use a real parser (`yaml.safe_load`, `tomllib`, `json.loads`).
