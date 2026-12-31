param([ValidateSet('app','probe','tests','capture','icon','setup','trace','setupcheck','independent')][string]$Target='app',[switch]$Native)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
$fw=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$Compact=!$Native -and [bool](Test-Path -LiteralPath "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe")
if($Compact -or !(Test-Path -LiteralPath "$fw\csc.exe")){$fw=Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319'}
$refs=@('/r:System.Xaml.dll','/r:System.Web.Extensions.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll','/r:System.IO.Compression.dll')
foreach($lib in 'WindowsBase','PresentationCore','PresentationFramework'){$refs+="/r:$fw\WPF\$lib.dll"}
$base=@('src\Version.cs','src\Models.cs','src\Catalog.cs','src\VpnDiscovery.cs','src\LocalProxy.cs','src\VpnBook.cs','src\ProcessTree.cs','src\Engine.cs','src\Rules.cs','src\Overlay.cs','src\Terminal.cs','src\Independent.cs','src\ExitTest.cs','src\Quality.cs','src\DnsChannel.cs','src\DnsHttp.cs')
$base+=@('src\IndependentRunner.cs','src\AppRelay.cs','src\RelayRequest.cs','src\CaptureRules.cs','src\RouterComponent.cs','src\CaptureSession.cs')
if(!(Test-Path -LiteralPath 'build')){New-Item -ItemType Directory -Path build|Out-Null}
$version=[regex]::Match([IO.File]::ReadAllText((Resolve-Path 'src\Version.cs').Path),'const string Value="(\d+\.\d+\.\d+)"').Groups[1].Value
if(!$version){throw 'Missing product version'}
if($Target -eq 'app' -or $Target -eq 'setup'){
 $manifest=[IO.File]::ReadAllText((Resolve-Path 'assets\app.manifest').Path).Replace('version="1.0.0.0"',('version="'+$version+'.0"'))
 [IO.File]::WriteAllText((Join-Path (Get-Location).Path "build\$Target.manifest"),$manifest,[Text.UTF8Encoding]::new($false))
}
$flags=@('/nologo','/optimize+','/codepage:65001','/platform:anycpu','/warn:4')
switch($Target){
 trace {$src=@(Get-ChildItem src -Filter '*.cs'|ForEach-Object FullName)+'tests\TraceProbe.cs';$out='build\trace.exe';$flags+='/main:PureIP.TraceProbe';$flags+='/define:TRACEPROBE'}
 setupcheck {$src=@('src\Version.cs','tools\Setup.cs');$out='build\setupcheck.exe';$flags+=@('/define:SETUPTEST','/resource:assets\PureIP.ico,PureIP.ico','/resource:assets\Controls.xaml,Controls.xaml','/resource:纯净ip配置器.exe,PureIP.App')}
 setup {$src=@('src\Version.cs','tools\Setup.cs');$out='纯净ip配置器-安装.exe';$flags+=@('/target:winexe',"/win32manifest:build\$Target.manifest",'/win32icon:assets\PureIP.ico','/resource:assets\PureIP.ico,PureIP.ico','/resource:assets\Controls.xaml,Controls.xaml','/resource:纯净ip配置器.exe,PureIP.App')}
 probe {$src=$base+'tests\Probe.cs';$out='build\probe.exe'}
 tests {$src=$base+@('tests\Suite.cs','tests\VpnTests.cs','tests\IndependentTests.cs');$out='build\suite.exe'}
 independent {$src=$base+'tests\RouteFixture.cs';$out='build\routecheck.exe';$flags+='/define:ROUTE_FIXTURE'}
 icon {$src=@('tools\Icon.cs','src\Brand.cs');$out='build\icon.exe'}
 capture {$src=@(Get-ChildItem src -Filter '*.cs'|ForEach-Object FullName)+'tests\Capture.cs';$out='build\capture.exe';$flags+='/main:PureIP.Capture'}
 app {$src=@(Get-ChildItem src -Filter '*.cs'|ForEach-Object FullName);$out='纯净ip配置器.exe';$flags+=@('/target:winexe',"/win32manifest:build\$Target.manifest",'/win32icon:assets\PureIP.ico')}
}
if(($Target -eq 'app') -or ($Target -eq 'capture')){
 Get-ChildItem assets -File |Where-Object {$_.Extension -in '.xaml','.ico','.png'}|ForEach-Object {$flags+="/resource:$($_.FullName),$($_.Name)"}
}
if($Compact){$flags=$flags -replace 'platform:anycpu','platform:x86'}
if(!$Native){$flags+='/define:SOFTWARE'}
& "$fw\csc.exe" @flags @refs "/out:$out" @src
if($LASTEXITCODE){throw 'Build failed'}
Write-Output "Built $out"
