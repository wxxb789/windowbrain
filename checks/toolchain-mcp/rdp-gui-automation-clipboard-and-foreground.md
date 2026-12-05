---
id: rdp-gui-automation-clipboard-and-foreground
category: toolchain-mcp
severity: medium
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (RDP desktop sessions, native GUI acceptance harnesses, UIA/SendInput tests)
symptoms:
  - "Native GUI tests fail over RDP with `CLIPBOARD_TEXT_READ_FAILED` right after writing to the clipboard; clipboard owner/opener is `msrdc.exe` or `rdpclip.exe` / `rdpclipcdv.exe`"
  - "GUI automation aborts with `FOREGROUND_PERMISSION_DENIED` or `SESSION_NOT_ACTIVE` when the user minimizes, switches away from, or disconnects the RDP client window"
  - "Clipboard backup/restore guards abort with `CLIPBOARD_CONTAINS_NON_TEXT` when an image or file list sits on the remote clipboard"
---

# RDP Clipboard Sync Contention (`rdpclip` / `msrdc`) & Minimized-Window Foreground Loss

## Failure Mode

Running native Windows GUI acceptance tests (UIA, `SendInput`, clipboard round-trips, focus assertions) inside an active RDP session hits three Windows-specific environment traps:
1. **Bidirectional clipboard sync race**: As soon as a test writes text to the clipboard, the RDP clipboard monitor (`rdpclip.exe` / `rdpclipcdv.exe` / `msrdc.exe`) opens the clipboard to sync with the client machine and can overwrite or clear the clipboard sequence multiple times, causing `CLIPBOARD_TEXT_READ_FAILED` or stale pastes.
2. **Minimized/disconnected RDP stops rendering and foreground grants**: Minimizing or disconnecting the RDP client window puts the remote desktop session into a non-rendering state where `SetForegroundWindow` fails (`FOREGROUND_PERMISSION_DENIED`) and UIA/input hooks stall (`SESSION_NOT_ACTIVE`).
3. **Non-text clipboard payloads**: Test harnesses that snapshot/restore plain-text clipboard contents abort (`CLIPBOARD_CONTAINS_NON_TEXT`) if the remote clipboard holds a screenshot or file drop list.

## Detect (Read-Only)

```powershell
Add-Type -AssemblyName System.Windows.Forms
$isRdp = [System.Windows.Forms.SystemInformation]::TerminalServerSession
$rdpClip = @(Get-Process -Name 'rdpclip', 'rdpclipcdv' -ErrorAction SilentlyContinue | Select-Object Name, Id)
$hasNonTextClip = (-not [System.Windows.Forms.Clipboard]::ContainsText()) -and (
    [System.Windows.Forms.Clipboard]::ContainsImage() -or
    [System.Windows.Forms.Clipboard]::ContainsFileDropList()
)

[PSCustomObject]@{
    Status         = if ($isRdp -and ($rdpClip.Count -gt 0 -or $hasNonTextClip)) { 'FAIL' } else { 'PASS' }
    IsRdpSession   = $isRdp
    RdpClipProcs   = $rdpClip
    HasNonTextClip = $hasNonTextClip
}
```

- **PASS**: Not an RDP session, OR `RdpClipProcs.Count -eq 0` and `HasNonTextClip -eq $false`.
- **FAIL**: Running GUI clipboard/focus automation over RDP while `rdpclip`/`rdpclipcdv` is actively syncing or the clipboard holds non-text data.
- **SKIP**: Not running native Windows desktop GUI automation.

## Fix

Before launching a clipboard- or focus-sensitive GUI test suite over RDP:

1. **Pause RDP clipboard sync for the test run** (save process paths first so you can relaunch them immediately afterward):

```powershell
$savedRdpClip = @(Get-Process -Name 'rdpclip', 'rdpclipcdv' -ErrorAction SilentlyContinue | ForEach-Object { $_.Path } | Where-Object { $_ })
Get-Process -Name 'rdpclip', 'rdpclipcdv' -ErrorAction SilentlyContinue | Stop-Process -Force
```

2. **Ensure the RDP client window stays open, unminimized, and unlocked** for the duration of the run (ask the user before starting).
3. **If `HasNonTextClip -eq $true`**, ask the user to copy plain text (or confirm clearing the clipboard) rather than silently discarding their image/file clipboard data.

## Verify

Re-run `Detect (Read-Only)` and confirm `RdpClipProcs.Count -eq 0` and `HasNonTextClip -eq $false` before starting the GUI suite.

- **PASS**: `Status -eq 'PASS'`.

## Rollback

Immediately after the GUI suite finishes (in a `finally` block), restart the saved `rdpclip` / `rdpclipcdv` process so host-to-remote copy/paste resumes:

```powershell
foreach ($exe in $savedRdpClip) {
    if (Test-Path $exe) { Start-Process -FilePath $exe }
}
# Fallback if path was not captured:
if (-not (Get-Process -Name 'rdpclip', 'rdpclipcdv' -ErrorAction SilentlyContinue)) {
    if (Test-Path "$env:SystemRoot\System32\rdpclip.exe") { Start-Process "$env:SystemRoot\System32\rdpclip.exe" }
}
```

## Edge Cases

- Stopping `rdpclip`/`rdpclipcdv` disables local↔remote clipboard copy/paste until restarted (or until RDP reconnects); always restore it in a `finally` block.
- See also `checks/toolchain-mcp/display-viewport-dpi-precondition.md` for RDP work-area / DPI clamping.
