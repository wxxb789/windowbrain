---
id: windows-ipv6-v6only-loopback
category: processes
severity: medium
requires_admin: false
shell: powershell
reversible: true
applies_to: Windows 10/11 (Elixir/Erlang, Node.js, Go, Python local dev servers and health checks)
symptoms:
  - "Local server listens on `[::]:<port>` (IPv6 wildcard), but `curl http://127.0.0.1:<port>/healthz` fails with exit 7 / HTTP `000` while `http://[::1]:<port>/healthz` returns `200`"
  - "Port readiness probes checking `127.0.0.1` time out even though `netstat -ano` shows the port `LISTENING` on `[::]`"
---

# Windows Default `IPV6_V6ONLY=1` Rejects `127.0.0.1` Against `[::]` Listeners

## Failure Mode

Unlike Linux (where `net.ipv6.bindv6only=0` by default makes a `[::]` dual-stack socket accept both IPv6 and IPv4-mapped `127.0.0.1` connections), Windows enables `IPV6_V6ONLY=1` by default on `AF_INET6` sockets. A local server or release build that binds `[::]:<port>` without explicitly clearing `IPV6_V6ONLY` accepts `[::1]` only and refuses `127.0.0.1` with `ECONNREFUSED`. Health checks, Playwright/browser harnesses, and agents probing `127.0.0.1` then hang until timeout even though the server is healthy on `[::1]`.

## Detect (Read-Only)

```powershell
param([int]$Port = 0)

if ($Port -le 0) {
    $v6Only = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -in @('::', '::1') } |
        Select-Object -First 20 LocalAddress, LocalPort, OwningProcess)
    [PSCustomObject]@{
        Status        = 'SKIP'
        Reason        = 'Pass -Port <port> to test IPv4 vs IPv6 loopback reachability on a specific listener'
        IPv6Listeners = $v6Only
    }
    return
}

$listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, OwningProcess)
$hasV6 = ($listeners | Where-Object { $_.LocalAddress -in @('::', '::1') }).Count -gt 0
$hasV4 = ($listeners | Where-Object { $_.LocalAddress -in @('0.0.0.0', '127.0.0.1') }).Count -gt 0

function Test-LoopbackTcp([string]$Addr, [int]$P) {
    $client = [Net.Sockets.TcpClient]::new([Net.IPAddress]::Parse($Addr).AddressFamily)
    try {
        $ar = $client.BeginConnect([Net.IPAddress]::Parse($Addr), $P, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(500)) { $client.EndConnect($ar); return $true }
        return $false
    } catch { return $false } finally { $client.Dispose() }
}

$v4Ok = Test-LoopbackTcp '127.0.0.1' $Port
$v6Ok = Test-LoopbackTcp '::1' $Port

[PSCustomObject]@{
    Status    = if ($v6Ok -and -not $v4Ok) { 'FAIL' } else { 'PASS' }
    Port      = $Port
    V4Open    = $v4Ok
    V6Open    = $v6Ok
    HasV4Bind = $hasV4
    HasV6Bind = $hasV6
    Listeners = $listeners
}
```

- **PASS**: Both `V4Open` and `V6Open` match expectations, or the service explicitly binds `127.0.0.1` (`V4Open -eq $true`).
- **FAIL**: `V6Open -eq $true` AND `V4Open -eq $false` (`[::]` / `[::1]` listener unreachable from `127.0.0.1`).
- **SKIP**: No `-Port` supplied.

## Fix

Choose one of:

1. **Bind explicit IPv4 loopback on local dev/test servers** (recommended for cross-OS determinism and firewall safety):
   - Phoenix / Cowboy / Bandit: set `ip: {127, 0, 0, 1}` (not `::`).
   - Node / Python / Go: bind `127.0.0.1:<port>` instead of `::` or `0.0.0.0`.
2. **Or explicitly disable `IPV6_V6ONLY`** in socket options if dual-stack `[::]` is required (`setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, 0)` / Erlang `{ipv6_v6only, false}`).
3. **In health checks / clients**: probe the exact address family the server binds (`http://127.0.0.1:<port>` vs `http://[::1]:<port>`), rather than relying on `localhost` DNS resolution order.

## Verify

Re-run `Detect (Read-Only)` with `-Port <port>` and confirm `V4Open -eq $true` (or that the client probes `[::1]` consistently).

- **PASS**: `Status -eq 'PASS'` and `V4Open -eq $true`.

## Rollback

Revert the server bind address or socket option change in project configuration.

## Edge Cases

- `localhost` on Windows resolves to `::1` before `127.0.0.1` in many runtimes, while `curl`/`127.0.0.1` hardcodes IPv4—causing tests using `localhost` and tests using `127.0.0.1` to disagree on the same port.
- Binding `[::]` (wildcard) on Windows also exposes the port on non-loopback interfaces unless restricted by Windows Firewall; prefer `127.0.0.1` or `::1` for local-only dev servers (see `checks/toolchain-mcp/local-agent-proxy-public-firewall-exposure.md`).
