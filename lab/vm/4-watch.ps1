# Step 4, network OFF: does Horus's guard notice a sample while it runs? This script never starts a sample. It starts the
# guard, puts test documents in place and watches; the person opens one sample by hand, and goes back to the clean
# snapshot after every one.
param([int]$Seconds = 180)
. "$PSScriptRoot\common.ps1"
Assert-Vm; Assert-Offline
New-Item -ItemType Directory -Force $Out | Out-Null
$docs = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'lab-documents'
New-Item -ItemType Directory -Force $docs | Out-Null
$rnd = New-Object Random 7
1..60 | ForEach-Object { Set-Content (Join-Path $docs "report-$_.txt") ((1..200 | ForEach-Object { "line $_ $($rnd.Next())" }) -join "`r`n") }
$before = @{}; Get-ChildItem $docs -File | ForEach-Object { $before[$_.Name] = (Get-FileHash $_.FullName).Hash }

Get-Process horus-guard -ErrorAction SilentlyContinue | Stop-Process -Force
$log = Join-Path $HorusData 'guard.log'; $had = 0
if (Test-Path $log) { $had = @(Get-Content $log -Encoding UTF8).Count }
$g = Start-Process $Guard -PassThru
Write-Host 'The guard is learning what is normal (60 s)...'; Start-Sleep $(if ($InCi) { 20 } else { 60 })
$quiet = @(); if (Test-Path $log) { $quiet = @(Get-Content $log -Encoding UTF8 | Select-Object -Skip $had) }
$had += $quiet.Count
if (Test-Path (Join-Path $Out 'files.csv')) {
    Write-Host "`nSamples Horus did NOT recognise as files, one per family:"
    Import-Csv (Join-Path $Out 'files.csv') | Where-Object { $_.type -eq 'exe' -and $_.horus -eq 'False' -and $_.family } | Group-Object family | Select-Object -First 15 | ForEach-Object { Write-Host ("  {0}  {1}" -f $_.Group[0].name, $_.Name) }
}
Write-Host "`nNOW open one sample from $Files. Watching for $Seconds s." -ForegroundColor Yellow
$t0 = Get-Date; $first = $null
while (((Get-Date) - $t0).TotalSeconds -lt $Seconds) {
    Start-Sleep -Milliseconds 500
    if (-not $first -and (Test-Path $log) -and @(Get-Content $log -Encoding UTF8).Count -gt $had) { $first = [Math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }
}
$alerts = @(); if (Test-Path $log) { $alerts = @(Get-Content $log -Encoding UTF8 | Select-Object -Skip $had) }
$lost = 0; foreach ($n in $before.Keys) { $p = Join-Path $docs $n; if (-not (Test-Path $p) -or (Get-FileHash $p).Hash -ne $before[$n]) { $lost++ } }
$lines = @("HORUS LAB - RUNNING   $(Get-Date -Format 'yyyy-MM-dd HH:mm')", '', "Guard still running : $(-not $g.HasExited)", "Alerts before the sample (should be 0) : $($quiet.Count)",
    "Alerts after        : $($alerts.Count)", "First alert after   : $(if ($null -ne $first) { "$first s from the start of watching" } else { 'none' })", "Documents changed or gone : $lost of $($before.Count)", '')
foreach ($a in $alerts | Select-Object -First 12) { try { $k = $a | ConvertFrom-Json; $lines += "  $($k.key)  $($k.title.en)" } catch { $lines += "  $a" } }
$lines | Set-Content (Join-Path $Out ('running-{0:HHmmss}.txt' -f (Get-Date))) -Encoding UTF8
if (-not $InCi) { Clear-Host }
$lines | ForEach-Object { Write-Host $_ }
if ($InCi) { Stop-Process $g -Force -ErrorAction SilentlyContinue }
Write-Host "`nON THE REAL COMPUTER: 3 - Take the result picture, then 4 - Back to clean. After EVERY sample."
