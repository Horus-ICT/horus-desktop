# CI only: makes the virtual machine with a stand-in for the Windows file, and checks that it is closed off. It is never started.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI only' }
$vb = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
$dl = Join-Path $env:USERPROFILE 'Downloads'; New-Item -ItemType Directory -Force $dl | Out-Null
$iso = Join-Path $dl 'win.iso'; $f = [IO.File]::Create($iso); $f.Close(); & fsutil sparse setflag $iso; $f = [IO.File]::OpenWrite($iso); $f.SetLength(4GB); $f.Close()
function Step($d) { powershell -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\host\lab.ps1" $d 2>&1 | Out-String | Write-Host }
function Info { (& $vb showvminfo horus-lab --machinereadable) -join "`n" }
Step make; $i = Info; $i -split "`n" | Select-String '^(nic\d|clipboard|draganddrop|firmware|memory|cpus|usb|xhci|VMState)=|SATA' | Write-Host
foreach ($want in 'nic1="nat"', 'clipboard="disabled"', 'draganddrop="disabled"') { if ($i -notmatch [regex]::Escape($want)) { throw "after make: $want" } }
if ($i -match 'SharedFolder') { throw 'a shared folder' }
Step cut; $i = Info
if ($i -match '(?m)^nic\d="(?!none)') { throw 'the network was not cut' }
if ($i -notmatch '="before-malware"') { throw 'no snapshot' }
Step clean; if ((Info) -match '(?m)^nic\d="(?!none)') { throw 'the network came back' }
Write-Host 'LAB HOST SELF-TEST OK'
exit 0
