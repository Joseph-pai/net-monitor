# 啟動網路監控服務（Windows）：於背景下執行 server.js，就緒後開啟網頁
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$url  = 'http://127.0.0.1:7788'

function Test-Up {
  try {
    return (Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200
  } catch {
    return $false
  }
}

if (Test-Up) {
  Start-Process $url
  exit 0
}

$node = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
if (-not $node) {
  Write-Host '找不到 Node.js，請先安裝：https://nodejs.org'
  exit 1
}

$data = Join-Path $root 'data'
New-Item -ItemType Directory -Force -Path $data | Out-Null

$serverJs = Join-Path $root 'server.js'
$proc = Start-Process -FilePath $node `
  -ArgumentList ('"{0}"' -f $serverJs) `
  -WorkingDirectory $root `
  -WindowStyle Hidden `
  -RedirectStandardOutput (Join-Path $data 'win.out.log') `
  -RedirectStandardError  (Join-Path $data 'win.err.log') `
  -PassThru

$proc.Id | Set-Content -Path (Join-Path $data 'server.pid')

for ($i = 0; $i -lt 40; $i++) {
  Start-Sleep -Milliseconds 500
  if (Test-Up) { break }
}

if (-not (Test-Up)) {
  Write-Host '啟動失敗，請查看 data\win.err.log'
  exit 1
}

Start-Process $url
Write-Host "網路監控已啟動：$url"
