# CI only: runs the lab scripts against harmless files. No malware is ever downloaded or stored here.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\vm\common.ps1"
if (-not $InCi) { throw 'CI only' }
New-Item -ItemType Directory -Force $Zips | Out-Null
Add-MpPreference -ExclusionPath $Lab -ErrorAction SilentlyContinue
$w = Join-Path $Lab 'make'; New-Item -ItemType Directory -Force $w | Out-Null
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$rows = @()
function Add-Fake($file, $type, $family, $seen) {
    $h = (Get-FileHash $file).Hash.ToLower(); $z = Join-Path $Zips "$h.zip"
    & $SevenZip a -tzip -mem=AES256 -pinfected $z $file | Out-Null
    $script:rows += [pscustomobject]@{ sha256 = $h; type = $type; family = $family; first_seen = $seen }
}
[IO.File]::WriteAllText("$w\a.exe", $eicar); Add-Fake "$w\a.exe" 'exe' 'Test' '2020-01-01 00:00:00'
[IO.File]::WriteAllText("$w\b.js", $eicar + ' '); Add-Fake "$w\b.js" 'js' 'Test' '2099-01-01 00:00:00'
Copy-Item "$env:windir\System32\notepad.exe" "$w\c.exe"; Add-Fake "$w\c.exe" 'exe' 'Harmless' '2099-01-01 00:00:00'
$rows | Export-Csv (Join-Path $Lab 'samples.csv') -NoTypeInformation -Encoding UTF8
& "$PSScriptRoot\vm\3-test-files.ps1"
$t = Import-Csv (Join-Path $Out 'files.csv'); $t | Format-Table name, type, newer, horus, defender, reasons | Out-String | Write-Host
if ((Get-Content (Join-Path $Out 'defender.txt') -Raw).Length) { Get-Content (Join-Path $Out 'defender.txt') | Select-Object -First 40 | Write-Host }
if (@($t | Where-Object horus -eq 'True').Count -ne 2) { throw 'Horus should flag the two test files and not notepad' }
if (@($t | Where-Object newer -eq 'True').Count -ne 2) { throw 'the dates were not read' }
if (($t | Where-Object family -eq 'Harmless').defender -ne 'False') { throw 'notepad was counted as malware' }
if (@($t | Where-Object defender -eq 'True').Count -ne 2) { throw 'Defender did not judge the lab folder' }
# the watcher: a hidden change to the documents while it looks must be counted
$job = Start-Job { Start-Sleep 35; Set-Content (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'lab-documents\report-1.txt') 'changed' }
& "$PSScriptRoot\vm\4-watch.ps1" -Seconds 40; $job | Remove-Job -Force
if (-not (Get-ChildItem $Out -Filter 'running-*.txt' | Select-String 'changed or gone : 1 of 60')) { throw 'the watcher missed the change' }
Write-Host 'LAB SELF-TEST OK'
exit 0
