param()
$ErrorActionPreference='Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
 $version=[regex]::Match([IO.File]::ReadAllText((Resolve-Path 'src\Version.cs').Path),'const string Value="(\d+\.\d+\.\d+)"').Groups[1].Value
 if(!$version){throw 'Missing product version'}
 $dir=Join-Path (Get-Location).Path ("dist\v"+$version)
 if(Test-Path -LiteralPath $dir){throw "Version directory already exists. Preserve existing checksums or choose a new version. $dir"}
 & .\tools\compile.ps1 app
 & .\tools\compile.ps1 setup
 & .\tools\compile.ps1 setupcheck
 & .\build\setupcheck.exe
 if($LASTEXITCODE){throw 'Installer validation failed'}
 $exe=Get-Item -LiteralPath '.\纯净ip配置器.exe'
 $setup=Get-Item -LiteralPath '.\纯净ip配置器-安装.exe'
 foreach($binary in @($exe,$setup)){
  if($binary.VersionInfo.FileVersion -ne "$version.0" -or $binary.VersionInfo.ProductVersion -ne $version){throw "Version mismatch in $($binary.Name)"}
 }
 $stage=Join-Path (Resolve-Path 'build').Path ('package-'+[Guid]::NewGuid().ToString('N'))
 New-Item -Path $stage -ItemType Directory | Out-Null
 $base="PureIP-CX-$version"
 $setupFile=Join-Path $stage "$base-Setup.exe"
 $portableFile=Join-Path $stage "$base-Portable.zip"
 Copy-Item -LiteralPath $setup.FullName -Destination $setupFile
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 Add-Type -AssemblyName System.IO.Compression
 $zip=[IO.Compression.ZipFile]::Open($portableFile,[IO.Compression.ZipArchiveMode]::Create,[Text.Encoding]::UTF8)
 try{
  [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$exe.FullName,$exe.Name,[IO.Compression.CompressionLevel]::Optimal) | Out-Null
 }finally{$zip.Dispose()}
 $check=[IO.Compression.ZipFile]::OpenRead($portableFile)
 try{
  if($check.Entries.Count -ne 1 -or $check.Entries[0].FullName -cne $exe.Name){throw 'Unexpected ZIP contents'}
  $stream=$check.Entries[0].Open()
  try{$hash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash}finally{$stream.Dispose()}
  if($hash -ne (Get-FileHash -LiteralPath $exe.FullName).Hash){throw 'Portable verification failed'}
 }finally{$check.Dispose()}
 $lines=foreach($file in @($setupFile,$portableFile)){
   $h=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
   $h+'  '+[IO.Path]::GetFileName($file)
 }
 [IO.File]::WriteAllText((Join-Path $stage 'SHA256SUMS.txt'),($lines -join ([char]10))+[char]10,[Text.UTF8Encoding]::new($false))
 if(!(Test-Path -LiteralPath 'dist')){New-Item -Path 'dist' -ItemType Directory | Out-Null}
 New-Item -Path $dir -ItemType Directory | Out-Null
 foreach($file in @("$base-Setup.exe","$base-Portable.zip","SHA256SUMS.txt")){
  Copy-Item -LiteralPath (Join-Path $stage $file) -Destination (Join-Path $dir $file)
 }
 Write-Output "Release $version ready in $dir"
 $lines
}finally{Pop-Location}
