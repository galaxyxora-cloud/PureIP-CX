param([string]$Core='',[switch]$Integration,[switch]$LiveRead,[switch]$ExitIP,[switch]$Quality,[switch]$Standalone)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
& .\tools\compile.ps1 tests
& .\build\suite.exe
if($LASTEXITCODE){throw 'Unit test failed'}
& .\tools\compile.ps1 capture
& .\build\capture.exe check
if($LASTEXITCODE){throw 'Interaction test failed'}
& .\tools\compile.ps1 trace
& .\build\trace.exe offline
if($LASTEXITCODE){throw 'Probe parser tests failed'}
if($ExitIP){
 & .\build\trace.exe live
 if($LASTEXITCODE){throw 'Live exit check failed'}
}
if($Quality){
 & .\build\trace.exe quality
 if($LASTEXITCODE){throw 'Live quality check failed'}
}
if($LiveRead){
 & .\tools\compile.ps1 probe
 & .\build\probe.exe
 if($LASTEXITCODE){throw 'Read-only check failed'}
}
if($Standalone -or $Integration){
 & node.exe tests\vpn.cjs
 if($LASTEXITCODE){throw 'Standalone VPN integration test failed'}
 if(!$Integration){
  & .\build\trace.exe standalone
  if($LASTEXITCODE){throw 'Standalone TLS integration test failed'}
 }
}
if($Integration){
 if(!$Core){
  $client=Get-Process -Name 'clash-verge' -ErrorAction SilentlyContinue | Where-Object {$_.Path} | Select-Object -First 1
  if($client){$Core=Join-Path (Split-Path -Parent $client.Path) 'verge-mihomo.exe'}
 }
 if(!$Core -or !(Test-Path -LiteralPath $Core)){throw 'Please specify the local path of verge-mihomo.exe with -Core'}
 & .\build\trace.exe fixture $Core
 if($LASTEXITCODE){throw 'Local TLS fixture failed'}
 $csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
 & $csc /nologo /codepage:65001 /out:build\Client.exe tests\Client.cs
 if($LASTEXITCODE){throw 'Fixture client failed'}
 & node.exe tests\integration.cjs $Core
 if($LASTEXITCODE){throw 'Isolated integration test failed'}
}
