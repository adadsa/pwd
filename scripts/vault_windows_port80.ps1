<#
.SYNOPSIS
    让 http://password 直接访问 WSL 里的密码库（URL 不写端口号）。

.DESCRIPTION
    vault 只绑 WSL 的 127.0.0.1:8900；WSL2 是 NAT，Windows 只能经 localhost 转发
    （wslrelay）到达，连不上 WSL 的 IP。同时 Windows 的 80 已被 wslrelay /
    com.docker.backend 占用（WSL 里 blm-nginx 发布了 0.0.0.0:80），所以无法在
    127.0.0.1:80 再监听。

    做法：netsh portproxy 在「宿主网卡 IP:80」监听 -> 127.0.0.1:8900，
    hosts 写 "<宿主IP> password"。

    **安全写入 hosts**：先备份，再写临时文件，校验行数与内容后才替换；
    任何一步失败都保留原文件。2026-12-01 的旧版直接用 Set-Content 覆盖，
    在读取异常时把 hosts 截成了 0 字节（已从卷影副本恢复），故重写。

.PARAMETER ListenAddress
    监听地址。默认自动挑「非 VPN/隧道、且有默认网关」的 IPv4（通常是 WiFi 网卡）；
    也可以用 -ListenAddress 192.168.11.194 明确指定。

.PARAMETER Port
    WSL 里 vault 的端口，默认 8900（与 systemd user 单元一致）。

.PARAMETER HostsName
    hosts 里的名字，默认 password。

.PARAMETER DryRun
    只打印将要做的改动，不动 portproxy / hosts。

.PARAMETER Remove
    回滚：删除 portproxy 80 规则与 hosts 条目（hosts 先备份）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\vault_windows_port80.ps1 -DryRun
    powershell -ExecutionPolicy Bypass -File .\vault_windows_port80.ps1
    powershell -ExecutionPolicy Bypass -File .\vault_windows_port80.ps1 -Remove

.NOTES
    需要管理员权限。@author 国华
#>
[CmdletBinding()]
param(
    [string]$ListenAddress = "",
    [int]$Port = 8900,
    [string]$HostsName = "password",
    [switch]$DryRun,
    [switch]$Remove
)

$ErrorActionPreference = "Stop"
$Tab = [char]9
$HostsPath = Join-Path $env:WINDIR "System32\drivers\etc\hosts"

function Assert-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "[ERROR] Administrator required. Run PowerShell as Administrator." -ForegroundColor Red
        exit 1
    }
}

function Get-DefaultListenAddress {
    $bad = 'TAP|VPN|WireGuard|Tailscale|OpenVPN|Loopback|Hyper-V|Kernel Debug|WAN Miniport'
    $addrs = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.IPAddress -notlike '127.*' -and
        $_.IPAddress -notlike '169.254.*' -and
        $_.PrefixOrigin -ne 'WellKnown' -and
        $_.InterfaceAlias -notmatch $bad
    }
    # 优先带默认网关的网卡（排除隧道）
    $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric
    foreach ($r in $routes) {
        $hit = $addrs | Where-Object { $_.InterfaceIndex -eq $r.InterfaceIndex } | Select-Object -First 1
        if ($hit) { return $hit.IPAddress }
    }
    $fallback = $addrs | Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $fallback) { throw "No usable IPv4 address found; pass -ListenAddress explicitly." }
    return $fallback
}

function Remove-PortRule([string]$addr) {
    try { netsh interface portproxy delete v4tov4 listenaddress=$addr listenport=80 | Out-Null } catch { }
}

function Get-HostsLines {
    if (-not (Test-Path -LiteralPath $HostsPath)) { return @() }
    # 用 -Raw 读全文再切行，避免 Get-Content 逐行失败时返回空导致覆盖
    $raw = [System.IO.File]::ReadAllText($HostsPath)
    return @($raw -split "`r?`n")
}

function Save-Hosts([string[]]$lines) {
    $original = Get-HostsLines
    if ($original.Count -gt 0 -and $lines.Count -lt 1) { throw "Refusing to write empty hosts" }
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backup = "$HostsPath.bak-$stamp"
    Copy-Item -LiteralPath $HostsPath -Destination $backup -Force
    $tmp = "$HostsPath.new"
    $text = (($lines | Where-Object { $null -ne $_ }) -join "`r`n") + "`r`n"
    [System.IO.File]::WriteAllText($tmp, $text, (New-Object System.Text.UTF8Encoding($false)))
    $written = [System.IO.File]::ReadAllText($tmp)
    if ($written.Length -lt 50) { throw "Sanity check failed: new hosts too small ($($written.Length) bytes)" }
    Move-Item -LiteralPath $tmp -Destination $HostsPath -Force
    Write-Host ("   backed up: $backup")
}

function Upsert-HostsName([string]$addr, [string]$name) {
    $lines = Get-HostsLines
    $pattern = '^\s*[^#].*\s+' + [regex]::Escape($name) + '\s*$'
    $found = $false
    $out = foreach ($line in $lines) {
        if ($line -match $pattern) { $found = $true; $addr + $Tab + $name } else { $line }
    }
    if (-not $found) { $out = @($out) + ($addr + $Tab + $name) }
    if ($DryRun) {
        Write-Host ("   [dry-run] would set: {0}{1}{2} (total {3} lines)" -f $addr, $Tab, $name, @($out).Count)
        return
    }
    Save-Hosts @($out)
    Write-Host ("   hosts updated: {0}{1}{2}" -f $addr, $Tab, $name)
}

function Remove-HostsName([string]$name) {
    $lines = Get-HostsLines
    $pattern = '^\s*[^#].*\s+' + [regex]::Escape($name) + '\s*$'
    $out = @($lines | Where-Object { $_ -notmatch $pattern })
    if ($DryRun) {
        Write-Host ("   [dry-run] would remove entries named {0}" -f $name)
        return
    }
    if ($out.Count -lt $lines.Count) { Save-Hosts $out; Write-Host ("   hosts entry removed: {0}" -f $name) }
}

Assert-Admin

if ($Remove) {
    Write-Host "== remove portproxy rules on :80 =="
    $rules = netsh interface portproxy show v4tov4 | Select-String '^\s*(\d+\.\d+\.\d+\.\d+)\s+80\s'
    foreach ($m in $rules) {
        if ($DryRun) { Write-Host ("   [dry-run] would delete {0}:80" -f $m.Matches[0].Groups[1].Value) }
        else { Remove-PortRule $m.Matches[0].Groups[1].Value }
    }
    Remove-HostsName $HostsName
    Write-Host "done."
    exit 0
}

if (-not $ListenAddress) { $ListenAddress = Get-DefaultListenAddress }

Write-Host "== 1/4 target =="
Write-Host ("   listen  http://{0}:80" -f $ListenAddress)
Write-Host ("   forward 127.0.0.1:{0} (vault in WSL)" -f $Port)
Write-Host ("   hosts   {0}{1}{2}" -f $ListenAddress, $Tab, $HostsName)

Write-Host ""
Write-Host "== 2/4 probe vault in WSL =="
try {
    $probe = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 ("http://127.0.0.1:{0}/api/status" -f $Port)
    Write-Host ("   OK: {0}" -f $probe.Content)
} catch {
    Write-Host ("[ERROR] 127.0.0.1:{0} unreachable. In WSL: systemctl --user status vault" -f $Port) -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "== 3/4 portproxy =="
if ($DryRun) {
    Write-Host ("   [dry-run] would add: listen {0}:80 -> 127.0.0.1:{1}" -f $ListenAddress, $Port)
} else {
    Remove-PortRule $ListenAddress
    netsh interface portproxy add v4tov4 listenaddress=$ListenAddress listenport=80 connectaddress=127.0.0.1 connectport=$Port | Out-Null
    $check = netsh interface portproxy show v4tov4 | Select-String ($ListenAddress + '\s+80')
    if (-not $check) { Write-Host "[ERROR] portproxy not applied" -ForegroundColor Red; exit 1 }
    Write-Host ("   OK: {0}" -f $check.Line.Trim())
}

Write-Host ""
Write-Host "== 4/4 hosts =="
Upsert-HostsName $ListenAddress $HostsName

if ($DryRun) { Write-Host "`n(dry-run finished, nothing changed)"; exit 0 }

Write-Host ""
Write-Host "== verify =="
Start-Sleep -Seconds 1
try {
    $res = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 ("http://{0}:80/api/status" -f $ListenAddress)
    Write-Host ("   {0}:80 -> {1}" -f $ListenAddress, $res.Content)
    $res2 = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 ("http://{0}:80/api/status" -f $HostsName)
    Write-Host ("   http://{0} -> {1}" -f $HostsName, $res2.Content)
    Write-Host ""
    Write-Host ("[OK] open http://{0}" -f $HostsName) -ForegroundColor Green
} catch {
    Write-Host ("[WARN] portproxy set but local 80 probe failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    Write-Host "   fallback: point connectaddress at the WSL IP (changes on WSL restart)"
    Write-Host "     in WSL:  ip -4 -o addr show eth0"
    Write-Host ("     netsh interface portproxy delete v4tov4 listenaddress={0} listenport=80" -f $ListenAddress)
    Write-Host ("     netsh interface portproxy add v4tov4 listenaddress={0} listenport=80 connectaddress=<WSL_IP> connectport={1}" -f $ListenAddress, $Port)
}
Write-Host ""
Write-Host "NOTE: Windows Firewall blocks inbound 80 by default - keep it that way." 
Write-Host "      Do NOT add an allow rule for 80, or the logged-in Vault page becomes reachable from the whole LAN."
