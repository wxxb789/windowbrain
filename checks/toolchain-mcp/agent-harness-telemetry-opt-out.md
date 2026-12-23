---
id: agent-harness-telemetry-opt-out
category: toolchain-mcp
severity: medium
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Claude Code, Codex, OMP, OpenCode, Pi, DeepSeek Harness / dsh, Orca, Herdr, Paseo, AI coding harnesses)
symptoms:
  - "AI coding harnesses or desktop workspace managers send usage analytics, OTLP traces, crash/error reports, or background update/manifest checks without explicit opt-out"
  - "Telemetry opt-out set only in an interactive shell profile is ignored by GUI-launched desktop apps (Orca, Paseo) and `-NoProfile` / non-interactive agent subprocesses"
  - "Codex (`[analytics]`/`[feedback]`), Claude Code (`DISABLE_TELEMETRY`), OMP (`telemetry.otlpExportEnabled`), or Herdr (`manifest_check`) still default to telemetry or remote check-ins enabled"
  - "Non-telemetry outbound privacy features remain enabled: OMP Auto QA (`dev.autoqa` / `dev.autoqaConsent: granted` posting to `qa.omp.sh`), OpenCode session sharing (`share` not `disabled`), or DeepSeek Harness (`dsh`) unredacted session-log OTLP/request uploads (`DSH_TELEMETRY_DISABLED`, `session-log-deepseek`)"
---

# AI Agent Harness & Desktop Tool Telemetry Audit and Opt-Out

## Failure Mode

Modern AI coding harnesses and terminal/workspace managers each implement their own telemetry, feedback, error-reporting, or remote-check switches across environment variables and per-tool config files:
- **Process / User environment variables**: `DO_NOT_TRACK=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `CLAUDE_CODE_ENABLE_TELEMETRY=0`, `ORCA_TELEMETRY_DISABLED=1`, `ORCA_DIAGNOSTICS_DISABLED=1`, `OPENCODE_DISABLE_AUTOUPDATE=1`, `DSH_TELEMETRY_DISABLED=1`, `DSH_TELEMETRY_MODE=DISABLED`, `PI_AUTO_QA=0`. On Windows, setting these only in `$PROFILE` or `.bashrc` leaves GUI apps and `-NoProfile` child processes unguarded; they must be persisted in `HKCU:\Environment` (`User` scope).
- **Per-tool config files**:
  - **Claude Code** (`%USERPROFILE%\.claude\settings.json`): `env` block keys (`DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`, `DISABLE_BUG_COMMAND`, `DISABLE_FEEDBACK_COMMAND`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `CLAUDE_CODE_ENABLE_TELEMETRY`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY`, `DO_NOT_TRACK`).
  - **Codex** (`%USERPROFILE%\.codex\config.toml`): `[analytics] enabled = false` and `[feedback] enabled = false`.
  - **Oh My Pi (OMP)** (`%USERPROFILE%\.omp\agent\config.yml`): `telemetry.otlpExportEnabled: false`, plus `dev.autoqa: false` and `dev.autoqaConsent: denied` (prevents `report_issue` from uploading Auto QA JSON reports to `qa.omp.sh`).
  - **OpenCode** (`$OPENCODE_CONFIG_DIR`, else `$XDG_CONFIG_HOME\opencode`, else `%USERPROFILE%\.config\opencode`; `opencode.json` overlaid by `opencode.jsonc`): `"share": "disabled"` and `"update": "disable"` (OpenCode V2 schema; legacy V1 `"autoupdate"` is deprecated and removed for pure-V2 cleanliness).
  - **DeepSeek Harness (`dsh`)** (`%USERPROFILE%\.dsh\cordis.patch.yml` + env): `DSH_TELEMETRY_DISABLED=1` and `DSH_TELEMETRY_MODE=DISABLED` hard-disable unredacted OTLP session-log export; explicitly disable `session-telemetry-otel` (`disabled: true`) and pin `session-log-deepseek` (`enabled: false`) in `cordis.patch.yml`.
  - **Herdr** (`%USERPROFILE%\.config\herdr\config.toml` or `%APPDATA%\herdr\config.toml`): `[update] version_check = false` and `manifest_check = false`.
  - **Orca**: respects `DO_NOT_TRACK=1`, `ORCA_TELEMETRY_DISABLED=1`, and `ORCA_DIAGNOSTICS_DISABLED=1` (takes precedence over profile `telemetry.optedIn` once restarted).
  - **Paseo / Pi**: no built-in cloud telemetry; honor `DO_NOT_TRACK=1` (and `PI_SKIP_VERSION_CHECK=1` if desired).

> **Operator prompt required before Fix**: Ask the user explicitly whether they want to disable telemetry across all detected harnesses/tools before applying any mutations.

## Detect (Read-Only)

```powershell
$expectedUserEnv = [ordered]@{
    DO_NOT_TRACK                             = '1'
    ORCA_TELEMETRY_DISABLED                  = '1'
    ORCA_DIAGNOSTICS_DISABLED                = '1'
    DISABLE_TELEMETRY                        = '1'
    DISABLE_ERROR_REPORTING                  = '1'
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
    CLAUDE_CODE_ENABLE_TELEMETRY             = '0'
    OPENCODE_DISABLE_AUTOUPDATE              = '1'
    DSH_TELEMETRY_DISABLED                   = '1'
    DSH_TELEMETRY_MODE                       = 'DISABLED'
    PI_AUTO_QA                               = '0'
}

$missingEnv = @()
foreach ($k in $expectedUserEnv.Keys) {
    $actual = [Environment]::GetEnvironmentVariable($k, 'User')
    if ($actual -ne $expectedUserEnv[$k]) {
        $missingEnv += [PSCustomObject]@{ Name = $k; Actual = $actual; Expected = $expectedUserEnv[$k] }
    }
}

$configGaps = [Collections.Generic.List[object]]::new()

# 1. Claude Code
$claudeSettings = Join-Path $env:USERPROFILE '.claude\settings.json'
if (Test-Path -LiteralPath $claudeSettings) {
    try {
        $c = Get-Content -LiteralPath $claudeSettings -Raw | ConvertFrom-Json
        $cEnv = $c.env
        $need = @{ DISABLE_TELEMETRY = '1'; DISABLE_ERROR_REPORTING = '1'; CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'; CLAUDE_CODE_ENABLE_TELEMETRY = '0' }
        foreach ($k in $need.Keys) {
            $v = if ($cEnv) { $cEnv.$k } else { $null }
            if ([string]$v -ne $need[$k]) {
                $configGaps.Add([PSCustomObject]@{ Tool = 'claude'; File = $claudeSettings; Key = "env.$k"; Actual = $v; Expected = $need[$k] })
            }
        }
    } catch {
        $configGaps.Add([PSCustomObject]@{ Tool = 'claude'; File = $claudeSettings; Key = '<parse-error>'; Actual = $_.Exception.Message; Expected = 'valid JSON' })
    }
}

# 2. Codex
$codexConfig = Join-Path $env:USERPROFILE '.codex\config.toml'
if (Test-Path -LiteralPath $codexConfig) {
    $raw = Get-Content -LiteralPath $codexConfig -Raw
    if ($raw -notmatch '(?ms)^\[analytics\]\s*.*?^\s*enabled\s*=\s*false\b') {
        $configGaps.Add([PSCustomObject]@{ Tool = 'codex'; File = $codexConfig; Key = '[analytics].enabled'; Actual = 'unset/true'; Expected = 'false' })
    }
    if ($raw -notmatch '(?ms)^\[feedback\]\s*.*?^\s*enabled\s*=\s*false\b') {
        $configGaps.Add([PSCustomObject]@{ Tool = 'codex'; File = $codexConfig; Key = '[feedback].enabled'; Actual = 'unset/true'; Expected = 'false' })
    }
}

# 3. Oh My Pi (OMP)
$ompConfig = Join-Path $env:USERPROFILE '.omp\agent\config.yml'
if (Test-Path -LiteralPath $ompConfig) {
    $raw = Get-Content -LiteralPath $ompConfig -Raw
    if ($raw -notmatch '(?ms)^telemetry:\s*\r?\n\s+otlpExportEnabled:\s*false\b') {
        $configGaps.Add([PSCustomObject]@{ Tool = 'omp'; File = $ompConfig; Key = 'telemetry.otlpExportEnabled'; Actual = 'unset/true'; Expected = 'false' })
    }
    if ($raw -notmatch '(?ms)^dev:\s*(?:\r?\n[ \t]+[^\r\n]+)*?\r?\n[ \t]+autoqa:\s*false\b') {
        $configGaps.Add([PSCustomObject]@{ Tool = 'omp'; File = $ompConfig; Key = 'dev.autoqa'; Actual = 'unset/true'; Expected = 'false' })
    }
    if ($raw -match '(?m)^\s*autoqaConsent:\s*granted\b') {
        $configGaps.Add([PSCustomObject]@{ Tool = 'omp'; File = $ompConfig; Key = 'dev.autoqaConsent'; Actual = 'granted'; Expected = 'denied' })
    }
}

# 4. OpenCode (V2 schema: opencode.json overlaid by opencode.jsonc; both parsed as JSONC)
$opencodeDir = if (-not [string]::IsNullOrWhiteSpace($env:OPENCODE_CONFIG_DIR)) {
    $env:OPENCODE_CONFIG_DIR
} elseif (-not [string]::IsNullOrWhiteSpace($env:XDG_CONFIG_HOME)) {
    Join-Path $env:XDG_CONFIG_HOME 'opencode'
} else {
    Join-Path $env:USERPROFILE '.config\opencode'
}
$opencodeCandidates = @(@(
    (Join-Path $opencodeDir 'opencode.json'),
    (Join-Path $opencodeDir 'opencode.jsonc')
) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
if ($opencodeCandidates.Count -gt 0) {
    $ocEffShare = $null; $ocEffShareFile = $opencodeCandidates[-1]
    $ocEffUpdate = $null; $ocEffUpdateFile = $opencodeCandidates[-1]
    $ocParsedAny = $false
    foreach ($opencodeConfig in $opencodeCandidates) {
        try {
            $ocRaw = Get-Content -LiteralPath $opencodeConfig -Raw
            if ([string]::IsNullOrWhiteSpace($ocRaw)) {
                $configGaps.Add([PSCustomObject]@{ Tool = 'opencode'; File = $opencodeConfig; Key = '<parse-error>'; Actual = '<empty>'; Expected = 'valid JSON/JSONC object' })
                continue
            }
            $ocClean = [regex]::Replace(
                $ocRaw,
                '"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/',
                { param($m) if ($m.Value.StartsWith('"')) { $m.Value } else { '' } }
            )
            $ocClean = [regex]::Replace(
                $ocClean,
                '"(?:\\.|[^"\\])*"|,\s*(?=[}\]])',
                { param($m) if ($m.Value.StartsWith('"')) { $m.Value } else { '' } }
            ).Trim()
            if (-not $ocClean.StartsWith('{')) {
                $configGaps.Add([PSCustomObject]@{ Tool = 'opencode'; File = $opencodeConfig; Key = '<parse-error>'; Actual = 'non-object or empty JSON/JSONC'; Expected = 'valid JSON/JSONC object' })
                continue
            }
            $oc = $ocClean | ConvertFrom-Json
            if ($null -eq $oc -or $oc.PSObject.TypeNames[0] -ne 'System.Management.Automation.PSCustomObject') {
                $configGaps.Add([PSCustomObject]@{ Tool = 'opencode'; File = $opencodeConfig; Key = '<parse-error>'; Actual = 'non-object JSON/JSONC'; Expected = 'valid JSON/JSONC object' })
                continue
            }
            $ocParsedAny = $true
            $shareProp = $oc.PSObject.Properties | Where-Object { $_.Name -ceq 'share' } | Select-Object -First 1
            if ($null -ne $shareProp) {
                $ocEffShare = $shareProp.Value; $ocEffShareFile = $opencodeConfig
            }
            $updateProp = $oc.PSObject.Properties | Where-Object { $_.Name -ceq 'update' } | Select-Object -First 1
            if ($null -ne $updateProp) {
                $ocEffUpdate = $updateProp.Value; $ocEffUpdateFile = $opencodeConfig
            }
            $legacyProp = $oc.PSObject.Properties | Where-Object { $_.Name -ceq 'autoupdate' } | Select-Object -First 1
            if ($null -ne $legacyProp) {
                $configGaps.Add([PSCustomObject]@{ Tool = 'opencode'; File = $opencodeConfig; Key = 'autoupdate'; Actual = $legacyProp.Value; Expected = '<removed (use V2 update="disable")>' })
            }
        } catch {
            $configGaps.Add([PSCustomObject]@{ Tool = 'opencode'; File = $opencodeConfig; Key = '<parse-error>'; Actual = $_.Exception.Message; Expected = 'valid JSON/JSONC object' })
        }
    }
    if ($ocParsedAny) {
        if ($ocEffShare -isnot [string] -or $ocEffShare -cne 'disabled') {
            $configGaps.Add([PSCustomObject]@{ Tool = 'opencode'; File = $ocEffShareFile; Key = 'share'; Actual = $ocEffShare; Expected = 'disabled' })
        }
        if ($ocEffUpdate -isnot [string] -or $ocEffUpdate -cne 'disable') {
            $configGaps.Add([PSCustomObject]@{ Tool = 'opencode'; File = $ocEffUpdateFile; Key = 'update'; Actual = $ocEffUpdate; Expected = 'disable' })
        }
    }
}

# 5. Herdr
$herdrCandidates = @(
    (Join-Path $env:USERPROFILE '.config\herdr\config.toml'),
    (Join-Path $env:APPDATA 'herdr\config.toml')
) | Where-Object { Test-Path -LiteralPath $_ }
foreach ($hf in $herdrCandidates) {
    $raw = Get-Content -LiteralPath $hf -Raw
    if ($raw -notmatch '(?ms)^\[update\]\s*.*?^\s*manifest_check\s*=\s*false\b') {
        $configGaps.Add([PSCustomObject]@{ Tool = 'herdr'; File = $hf; Key = '[update].manifest_check'; Actual = 'unset/true'; Expected = 'false' })
    }
}

$status = if ($missingEnv.Count -eq 0 -and $configGaps.Count -eq 0) { 'PASS' } else { 'FAIL' }

[PSCustomObject]@{
    Status         = $status
    MissingEnvVars = $missingEnv
    ConfigGaps     = @($configGaps)
}
```

- **PASS**: `Status -eq 'PASS'` (`MissingEnvVars.Count -eq 0` AND `ConfigGaps.Count -eq 0`).
- **FAIL**: One or more Windows User-scope telemetry opt-out variables or detected harness config files lack explicit opt-out settings. Present the table to the user and **ask for confirmation** before running Fix.
- **SKIP**: User explicitly prefers to keep telemetry enabled.

## Fix

Apply only after the user confirms they want telemetry disabled (if dotfiles are managed by `chezmoi` or another config manager, update the source templates first and apply rather than hand-editing generated targets):

1. **Persist User-scope opt-out environment variables** (covers GUI apps like Orca/Paseo, `-NoProfile` shells, and child processes):

```powershell
$telemetryOptOut = [ordered]@{
    DO_NOT_TRACK                             = '1'
    ORCA_TELEMETRY_DISABLED                  = '1'
    ORCA_DIAGNOSTICS_DISABLED                = '1'
    DISABLE_TELEMETRY                        = '1'
    DISABLE_ERROR_REPORTING                  = '1'
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
    CLAUDE_CODE_ENABLE_TELEMETRY             = '0'
    OPENCODE_DISABLE_AUTOUPDATE              = '1'
    DSH_TELEMETRY_DISABLED                   = '1'
    DSH_TELEMETRY_MODE                       = 'DISABLED'
    PI_AUTO_QA                               = '0'
}
foreach ($k in $telemetryOptOut.Keys) {
    [Environment]::SetEnvironmentVariable($k, $telemetryOptOut[$k], 'User')
    Set-Item -Path "Env:$k" -Value $telemetryOptOut[$k]
}
```

2. **Disable per-tool config switches** for each installed harness:
   - **Claude Code** (`%USERPROFILE%\.claude\settings.json`): set `env.DISABLE_TELEMETRY="1"`, `env.DISABLE_ERROR_REPORTING="1"`, `env.DISABLE_BUG_COMMAND="1"`, `env.DISABLE_FEEDBACK_COMMAND="1"`, `env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1"`, `env.CLAUDE_CODE_ENABLE_TELEMETRY="0"`, `env.CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY="1"`, `env.DO_NOT_TRACK="1"`.
   - **Codex** (`%USERPROFILE%\.codex\config.toml`): add `[analytics]\nenabled = false` and `[feedback]\nenabled = false`.
   - **OMP** (`%USERPROFILE%\.omp\agent\config.yml`): add `telemetry:\n  otlpExportEnabled: false` and `dev:\n  autoqa: false\n  autoqaConsent: denied`.
   - **OpenCode** (`$OPENCODE_CONFIG_DIR`, else `$XDG_CONFIG_HOME\opencode`, else `%USERPROFILE%\.config\opencode`): ensure the merged `opencode.json` -> `opencode.jsonc` config sets `"share": "disabled"` and `"update": "disable"` (if both files exist, `opencode.jsonc` overrides `opencode.json`), and remove deprecated V1 `"autoupdate"` from every existing file.
   - **DeepSeek Harness (`dsh`)** (`%USERPROFILE%\.dsh\cordis.patch.yml`): disable `session-telemetry-otel` (`disabled: true`) and pin `session-log-deepseek` (`config: { enabled: false }`).
   - **Herdr** (`config.toml`): under `[update]`, set `version_check = false` and `manifest_check = false`.
   - **Orca**: restart Orca so it inherits `DO_NOT_TRACK=1` / `ORCA_TELEMETRY_DISABLED=1` / `ORCA_DIAGNOSTICS_DISABLED=1` (and optionally toggle telemetry off in Orca Settings).

## Verify

Re-run `Detect (Read-Only)` in a fresh shell.

- **PASS**: `Status -eq 'PASS'` (`MissingEnvVars.Count -eq 0` AND `ConfigGaps.Count -eq 0`).

## Rollback

Remove the User-scope environment variables from `HKCU:\Environment`:

```powershell
$keys = @(
    'DO_NOT_TRACK', 'ORCA_TELEMETRY_DISABLED', 'ORCA_DIAGNOSTICS_DISABLED',
    'DISABLE_TELEMETRY', 'DISABLE_ERROR_REPORTING',
    'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CLAUDE_CODE_ENABLE_TELEMETRY',
    'OPENCODE_DISABLE_AUTOUPDATE',
    'DSH_TELEMETRY_DISABLED', 'DSH_TELEMETRY_MODE', 'PI_AUTO_QA'
)
foreach ($k in $keys) {
    Remove-ItemProperty -Path 'HKCU:\Environment' -Name $k -ErrorAction SilentlyContinue
    Remove-Item -Path "Env:$k" -ErrorAction SilentlyContinue
}
```

Then revert the per-tool config keys modified in Fix step 2 (via your dotfile manager/VCS or by removing/restoring the edited keys in each harness's config file, including restoring OpenCode's `share`/`update` or any removed legacy keys if desired).

## Edge Cases

- Already-running GUI apps (such as Orca or Paseo) do not pick up `HKCU:\Environment` changes until restarted.
- Setting `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` also suppresses Claude Code's built-in auto-updater and non-essential startup checks; manage upgrades via your package manager (`mise`, `winget`, `npm`) instead.
- `OPENCODE_DISABLE_AUTOUPDATE=1` disables OpenCode's background version/update check; manage OpenCode upgrades via your package manager.
- Never hand-edit live SQLite profile databases of running Electron apps (e.g., Orca `profile-state.db`) to flip opt-in flags; use the app's env vars (`ORCA_TELEMETRY_DISABLED=1`, `DO_NOT_TRACK=1`) or Settings UI.
