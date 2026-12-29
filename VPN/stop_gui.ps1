$ErrorActionPreference = 'SilentlyContinue'
& (Join-Path $PSScriptRoot 'vpn.ps1') stop
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like '*vpn_gui.py*' } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force
}
