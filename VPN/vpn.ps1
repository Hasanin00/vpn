param([string]$Action = 'start')

$ErrorActionPreference = 'SilentlyContinue'
$Pack = Split-Path -Parent $MyInvocation.MyCommand.Path
$Xray = Join-Path $Pack 'xray.exe'
$LogDir = Join-Path $Pack 'logs'
$PidFile = Join-Path $Pack 'xray.pid'
$StateFile = Join-Path $Pack 'state.json'
$ProxyAddr = '127.0.0.1:10809'
$RegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$LogFile = Join-Path $LogDir 'vpn.log'

function Write-Log([string]$msg) {
    $line = "{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
}

function Show-Balloon([string]$text, [int]$seconds = 4) {
    $ws = New-Object -ComObject WScript.Shell
    [void]$ws.Popup($text, $seconds, 'VPN', 64)
}

function Refresh-Proxy {
    try {
        if (-not ('Native.WinInet' -as [type])) {
            Add-Type -Namespace 'Native' -Name 'WinInet' -MemberDefinition @'
[DllImport("wininet.dll", SetLastError = true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
'@
        }
        [void][Native.WinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
        [void][Native.WinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
    } catch { }
}

function Set-SystemProxy([bool]$enable) {
    if ($enable) {
        Set-ItemProperty -Path $RegPath -Name ProxyEnable -Value 1 -Type DWord
        Set-ItemProperty -Path $RegPath -Name ProxyServer -Value $ProxyAddr -Type String
        Set-ItemProperty -Path $RegPath -Name ProxyOverride -Value '<local>;localhost;127.*;10.*;192.168.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*' -Type String
    } else {
        Set-ItemProperty -Path $RegPath -Name ProxyEnable -Value 0 -Type DWord
    }
    Refresh-Proxy
}

function Stop-Xray {
    if (Test-Path $PidFile) {
        $oldPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($oldPid) {
            $p = Get-Process -Id ([int]$oldPid) -ErrorAction SilentlyContinue
            if ($p -and $p.Path -eq $Xray) { Stop-Process -Id $p.Id -Force }
        }
        Remove-Item $PidFile -Force
    }
    Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Xray } | Stop-Process -Force
}

function Test-Port([int]$port, [int]$timeoutMs = 3000) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        try {
            $c = New-Object Net.Sockets.TcpClient
            $c.Connect('127.0.0.1', $port)
            if ($c.Connected) { $c.Close(); return $true }
        } catch { }
        Start-Sleep -Milliseconds 150
    }
    return $false
}

function Test-Url([string]$url, [int]$maxTime = 7) {
    $out = & (Join-Path $env:SystemRoot 'System32\curl.exe') -sS -o NUL -m $maxTime -x "http://$ProxyAddr" -w '%{http_code}' $url 2>$null
    $code = ("$out").Trim()
    if ($code -eq '204') { return $true }
    if ($code -eq '200' -and $url -notmatch 'generate_204') { return $true }
    return $false
}

if ($Action -eq 'stop') {
    Stop-Xray
    Set-SystemProxy $false
    Remove-Item $StateFile -Force
    Write-Log 'VPN stopped by user'
    Show-Balloon "VPN выключен.`nСистемный прокси отключён." 3
    exit 0
}

# --- start ---
Stop-Xray
# Xray должен искать geoip.dat/geosite.dat рядом с xray.exe, а не в профиле пользователя
$env:VPN_ASSETS = $Pack
$manifest = Get-Content (Join-Path $Pack 'nodes.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$chosen = $null
foreach ($node in $manifest) {
    $cfgPath = Join-Path (Join-Path $Pack 'configs') $node.file
    if (-not (Test-Path $cfgPath)) { continue }
    $xlog = Join-Path $LogDir 'xray.log'
    $proc = Start-Process -FilePath $Xray -ArgumentList @('run', '-c', "`"$cfgPath`"") -WindowStyle Hidden -PassThru -RedirectStandardOutput $xlog -RedirectStandardError (Join-Path $LogDir 'xray.err.log')
    Set-Content -Path $PidFile -Value $proc.Id -Encoding ASCII
    if (-not (Test-Port 10809 2500)) { Stop-Xray; continue }
    $ok1 = Test-Url 'https://www.google.com/generate_204' 6
    if (-not $ok1) { Write-Log ("node {0} {1}: google FAIL" -f $node.n, $node.title); Stop-Xray; continue }
    $ok2 = Test-Url 'https://www.youtube.com/' 9
    if (-not $ok2) { Write-Log ("node {0} {1}: youtube FAIL" -f $node.n, $node.title); Stop-Xray; continue }
    $chosen = $node
    break
}

if ($null -eq $chosen) {
    Stop-Xray
    Set-SystemProxy $false
    Write-Log 'START FAILED: no working nodes'
    Show-Balloon "Не удалось подключиться: ни один узел не ответил.`nПроверьте интернет и попробуйте снова." 5
    exit 1
}

Set-SystemProxy $true
$chosen | ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8
Write-Log ("STARTED node {0} {1} ({2}:{3})" -f $chosen.n, $chosen.title, $chosen.host, $chosen.port)
Show-Balloon ("VPN подключён.`nУзел: {0}`nСайты открываются через защищённый канал." -f $chosen.title) 4
exit 0
