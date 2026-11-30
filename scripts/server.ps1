# Alert triage platform service manager (start / restart / stop)
# Usage: powershell -File scripts\server.ps1 [-Restart] [-Stop] [-Port 8090]
param([switch]$Restart,[switch]$Stop,[int]$Port=8090)
$ErrorActionPreference='SilentlyContinue'
# Sandbox may inject BOTH HTTPS_PROXY and https_proxy; .NET env dict is case-insensitive
# -> Start-Process throws "duplicate key". Normalize: drop lowercase variants.
foreach($n in @('http_proxy','https_proxy','all_proxy','no_proxy')){
  $v = [Environment]::GetEnvironmentVariable($n,'Process')
  if ($v) {
    [Environment]::SetEnvironmentVariable($n.ToUpper(), $v, 'Process')
    [Environment]::SetEnvironmentVariable($n, $null, 'Process')
  }
}
$root = Split-Path -Parent $PSScriptRoot   # project root (this file lives in scripts/)
$py = 'C:\Users\b1gpig\.workbuddy\binaries\python\versions\3.13.12\python.exe'
if (-not (Test-Path $py)) { $py = 'python' }
function Get-Listener($p){ Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1 }
function Stop-Server($p){
  $c = Get-Listener $p
  if ($c) { Stop-Process -Id $c.OwningProcess -Force -Confirm:$false; Write-Host "[OK] stopped (pid $($c.OwningProcess), port $p)"; Start-Sleep 1 }
  else { Write-Host "[--] no listener on port $p" }
}
function Start-Server($p){
  $c = Get-Listener $p
  if ($c) { Write-Host "[--] already running on port $p (pid $($c.OwningProcess))"; return }
  $log  = Join-Path $root 'data\server.log'
  $loge = Join-Path $root 'data\server.log.err'
  $proc = Start-Process -FilePath $py `
      -ArgumentList '-m','uvicorn','app.main:app','--host','127.0.0.1','--port',"$p",'--app-dir','.' `
      -WorkingDirectory $root -WindowStyle Hidden `
      -RedirectStandardOutput $log -RedirectStandardError $loge -PassThru
  Write-Host "[..] starting pid $($proc.Id) on http://127.0.0.1:$p ..."
  $ok=$false
  foreach($i in 1..24){
    Start-Sleep -Milliseconds 500
    $code = & curl.exe -s --noproxy '*' -o NUL -w '%{http_code}' "http://127.0.0.1:$p/api/batches" 2>$null
    if ("$code" -eq '200'){ $ok=$true; break }
  }
  if ($ok) { Write-Host "[OK] READY  http://127.0.0.1:$p  (log: $log)" }
  else     { Write-Host "[XX] not responding after 12s, check $loge" }
}
if ($Stop)    { Stop-Server $Port; exit }
if ($Restart) { Stop-Server $Port; Start-Server $Port; exit }
Start-Server $Port
