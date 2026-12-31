# CI only: makes the virtual machine with a stand-in for the Windows file, and checks that it is closed off. It has no Windows inside.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI only' }
$vb = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
$dl = Join-Path $env:USERPROFILE 'Downloads'; New-Item -ItemType Directory -Force $dl | Out-Null
$iso = Join-Path $dl 'win.iso'; $f = [IO.File]::Create($iso); $f.Close(); & fsutil sparse setflag $iso; $f = [IO.File]::OpenWrite($iso); $f.SetLength(4GB); $f.Close()
function Step($d) { $ErrorActionPreference = 'Continue'; powershell -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\host\lab.ps1" $d 2>&1 | Out-String | Write-Host }
function Info { (& $vb showvminfo horus-lab --machinereadable) -join "`n" }
Step make; $i = Info; $i -split "`n" | Select-String '^(nic\d|clipboard|draganddrop|firmware|memory|cpus|usb|xhci|VMState)=|SATA' | Write-Host
foreach ($want in 'nic1="nat"', 'clipboard="disabled"', 'draganddrop="disabled"') { if ($i -notmatch [regex]::Escape($want)) { throw "after make: $want" } }
if ($i -match 'SharedFolder') { throw 'a shared folder' }
& $vb controlvm horus-lab poweroff; Start-Sleep 5   # there is no Windows inside to shut itself down
Step cut; $i = Info
if ($i -match '(?m)^nic\d="(?!none)') { throw 'the network was not cut' }
if ($i -notmatch '="before-malware"') { throw 'no snapshot' }
Start-Sleep 60   # the screen needs a moment after the start
Step picture; if (-not (Get-ChildItem "$PSScriptRoot\host\results" -Filter *.png)) { throw 'no picture' }
if ((Info) -notmatch '="samples-ready"') { throw 'no copy at the first picture' }
Step clean; if ((Info) -notmatch 'CurrentSnapshotName="samples-ready"') { throw 'did not go back' }
if ((Info) -match '(?m)^nic\d="(?!none)') { throw 'the network came back' }
Write-Host 'LAB HOST SELF-TEST OK'
exit 0
