# Builds the Microsoft Store package from the tested preview folder: the manifest filled from packaging/store.json and
# the version in core/include/horus/update.h, the icons, then MakeAppx. Unsigned: the Store signs it.
# Usage: tools/make-msix.ps1 -Source preview/HorusShield -Out msix/HorusShield.msix
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$store = Get-Content (Join-Path $root 'packaging/store.json') -Raw | ConvertFrom-Json
$m = [regex]::Match((Get-Content (Join-Path $root 'core/include/horus/update.h') -Raw), 'kVersion = "(\d+)\.(\d+)\.(\d+)"')
if (-not $m.Success) { throw 'kVersion not found' }
$version = "$($m.Groups[1]).$($m.Groups[2]).$($m.Groups[3]).0"   # the Store requires the fourth part to be 0
$stage = Join-Path ([IO.Path]::GetTempPath()) "horus-msix-$PID"
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item $Source $stage -Recurse
Copy-Item (Join-Path $root 'packaging/Assets') (Join-Path $stage 'Assets') -Recurse
$xml = Get-Content (Join-Path $root 'packaging/AppxManifest.xml') -Raw
foreach ($k in 'identityName', 'publisher', 'publisherDisplayName') {
  $v = [Security.SecurityElement]::Escape($store.$k)
  $xml = $xml.Replace('${' + $k + '}', $v)
}
$xml = $xml.Replace('${version}', $version)
if ($xml -match '\$\{') { throw 'An unfilled value is left in the manifest' }
[IO.File]::WriteAllText((Join-Path $stage 'AppxManifest.xml'), $xml, (New-Object Text.UTF8Encoding $false))
$kit = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $kit) { throw 'makeappx.exe not found' }
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
& $kit.FullName pack /o /h SHA256 /d $stage /p $Out
if ($LASTEXITCODE -ne 0) { throw "makeappx failed ($LASTEXITCODE)" }
Remove-Item $stage -Recurse -Force
Write-Host "msix: $Out, version $version, identity $($store.identityName), publisher $($store.publisherDisplayName)"
