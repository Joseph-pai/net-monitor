# Stop the network monitor service (Windows)
$ErrorActionPreference = 'SilentlyContinue'
$root = $PSScriptRoot
if (-not $root) {
  $root = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$serverJs = Join-Path $root 'server.js'
$pidFile = Join-Path $root 'data\server.pid'

$found = @()
$byCmd = Get-CimInstance Win32_Process | Where-Object {
  $_.CommandLine -and $_.CommandLine.Contains($serverJs)
}
if ($byCmd) {
  $found += @($byCmd)
}

if (Test-Path $pidFile) {
  $savedId = Get-Content $pidFile -TotalCount 1
  $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $savedId"
  if ($proc -and $proc.CommandLine -and $proc.CommandLine.Contains($serverJs)) {
    $found += $proc
  }
}

$ids = @($found | Select-Object -ExpandProperty ProcessId -Unique)

if ($ids.Count -eq 0) {
  Write-Host 'Service is not running.'
  Remove-Item $pidFile -ErrorAction SilentlyContinue
  exit 0
}

foreach ($procId in $ids) {
  Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
}

Start-Sleep -Seconds 1
Remove-Item $pidFile -ErrorAction SilentlyContinue
Write-Host 'Service stopped.'