# Shared by the lab scripts. Everything lives in C:\lab inside the virtual machine.
$ErrorActionPreference = 'Stop'
$Lab = 'C:\lab'
$Zips = Join-Path $Lab 'zips'      # samples as downloaded: encrypted, cannot run
$Files = Join-Path $Lab 'files'    # samples unpacked: only ever on a machine with no network
$Out = Join-Path $Lab 'results'
$Horus = Join-Path $env:LOCALAPPDATA 'Programs\HorusShield\horus-scan.exe'
$Guard = Join-Path $env:LOCALAPPDATA 'Programs\HorusShield\horus-guard.exe'
$HorusData = Join-Path $env:LOCALAPPDATA 'HorusShield'
$SevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
$InCi = $env:GITHUB_ACTIONS -eq 'true'   # CI only ever tests these scripts with harmless files

function Assert-Vm {
    if ($InCi) { return }
    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.Model -notmatch 'VirtualBox') { throw 'STOP: this is not the virtual machine. These scripts only run inside horus-lab.' }
}
function Test-Online {
    if ($InCi) { return $false }
    return [bool](Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
}
function Assert-Offline { if (Test-Online) { throw 'STOP: the network is still connected. Run "2 - Cut the network" on the real computer first.' } }
function Assert-Admin {
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'STOP: open Terminal with "Run as administrator" and try again.' }
}
