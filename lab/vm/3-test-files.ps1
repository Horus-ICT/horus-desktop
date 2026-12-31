# Step 3, network OFF: does Horus recognise the samples as files? Nothing is run. Defender judges the same files, and
# ordinary Windows files go through the same test to count false alarms.
. "$PSScriptRoot\common.ps1"
Assert-Vm; Assert-Offline
New-Item -ItemType Directory -Force $Files, $Out | Out-Null
$rows = @(Import-Csv (Join-Path $Lab 'samples.csv'))
$pack = Get-ChildItem $HorusData -Recurse -Filter 'horus-intel.json' | Select-Object -First 1
if (-not $pack) { throw "Horus's list is not on this machine: run step 1 again with the network on." }
$m = [regex]::Match([IO.File]::ReadAllText($pack.FullName), '"generatedAt"\s*:\s*"([^"]+)"')
$packTime = [DateTimeOffset]::Parse($m.Groups[1].Value).UtcDateTime

function Add-Mark($path) { Set-Content -LiteralPath $path -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3" }   # as a browser download

# --- unpack, in folders of 100 so that Horus's own time and file limits never cut the test short
$tests = @(); $i = 0; $tmp = Join-Path $Lab 'unpack'
foreach ($r in $rows) {
    $zip = Join-Path $Zips "$($r.sha256).zip"
    if (-not (Test-Path $zip)) { continue }
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    & $SevenZip e $zip "-o$tmp" -pinfected -y | Out-Null
    $f = Get-ChildItem $tmp -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $f) { Write-Host "  did not unpack: $($r.sha256)"; continue }
    if ((Get-FileHash -LiteralPath $f.FullName).Hash -ne $r.sha256) { Write-Host "  not the file it should be: $($r.sha256)"; continue }
    $dir = Join-Path $Files ('b{0:d2}' -f [int][Math]::Floor($i / 100)); New-Item -ItemType Directory -Force $dir | Out-Null
    $name = 's{0:d4}.{1}' -f $i, $r.type; $path = Join-Path $dir $name
    Move-Item -LiteralPath $f.FullName $path; Add-Mark $path
    $new = $false; if ($r.first_seen) { $new = [DateTime]::Parse($r.first_seen, [Globalization.CultureInfo]::InvariantCulture) -gt $packTime }
    $tests += [pscustomobject]@{ name = $name; type = $r.type; family = $r.family; newer = $new; known = $false; horus = $false; score = 0; reasons = ''; defender = $false; sha256 = $r.sha256 }
    $i++
}
if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
if (-not $tests.Count) { throw 'No sample could be unpacked.' }
$byName = @{}; $tests | ForEach-Object { $byName[$_.name] = $_ }

# --- clean files: signed and unsigned programs and scripts that came with Windows and with 7-Zip
$cleanDir = Join-Path $Lab 'clean'; $clean = 0
$src = @(Get-ChildItem "$env:windir\System32\*" -Include *.exe, *.vbs, *.js -File -ErrorAction SilentlyContinue | Select-Object -First 200) +
       @(Get-ChildItem "$env:windir\System32\WindowsPowerShell", "$env:ProgramFiles\WindowsPowerShell" -Recurse -Include *.ps1 -File -ErrorAction SilentlyContinue | Select-Object -First 60) +
       @(Get-ChildItem "$env:ProgramFiles\7-Zip" -File -ErrorAction SilentlyContinue)
foreach ($s in $src) {
    $d = Join-Path $cleanDir ('b{0:d2}' -f [int][Math]::Floor($clean / 100)); New-Item -ItemType Directory -Force $d | Out-Null
    $p = Join-Path $d ('c{0:d4}{1}' -f $clean, $s.Extension)
    try { Copy-Item -LiteralPath $s.FullName $p; Add-Mark $p; $clean++ } catch { }
}

# --- Horus: the quick file scan people press, pointed at one folder at a time through the TEMP folder it always looks in
function Invoke-HorusScan($dir) {
    $t = $env:TEMP; $t2 = $env:TMP
    try { $env:TEMP = $dir; $env:TMP = $dir; $r = (& $Horus --quick-av) -join "`n" | ConvertFrom-Json } finally { $env:TEMP = $t; $env:TMP = $t2 }
    if (-not $r.listLoaded) { throw 'Horus scanned without its malware list.' }
    if ($r.partial) { Write-Host "  note: Horus did not finish $dir" }
    return $r
}
$watch = [Diagnostics.Stopwatch]::StartNew()
foreach ($d in Get-ChildItem $Files -Directory) {
    foreach ($h in (Invoke-HorusScan $d.FullName).threats) {
        $x = $byName[[string]$h.name]
        if ($x) { $x.horus = $true; $x.known = [bool]$h.known; $x.score = $h.score; $x.reasons = $h.reasons -join ' ' }
    }
}
$horusSec = [int]$watch.Elapsed.TotalSeconds
$wrong = @()
foreach ($d in Get-ChildItem $cleanDir -Directory) { $wrong += @((Invoke-HorusScan $d.FullName).threats | Where-Object { $_.name -match '^c\d{4}' }) }

# --- Defender: its command line, told to report only. This way it looks at the lab folder even though it is left out.
$mp = Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
if (-not $mp) { $mp = Get-Item "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -ErrorAction SilentlyContinue }
$defenderRan = $false
if ($mp) {
    $log = & $mp.FullName -Scan -ScanType 3 -File $Files -DisableRemediation 2>&1 | Out-String
    $log | Set-Content (Join-Path $Out 'defender.txt') -Encoding UTF8
    $defenderRan = $log -match 'found \d+ threats|found no threats'
    foreach ($h in [regex]::Matches($log, 's\d{4}\.[a-z0-9]+')) { $x = $byName[$h.Value]; if ($x) { $x.defender = $true } }
}

# --- the result, short enough for one picture of the screen
$tests | Export-Csv (Join-Path $Out 'files.csv') -NoTypeInformation -Encoding UTF8
function Pct($a, $b) { if ($b) { '{0,4}/{1,-4} {2,3}%' -f $a, $b, [int][Math]::Round(100 * $a / $b) } else { '   none' } }
$lines = @("HORUS LAB - FILES   $(Get-Date -Format 'yyyy-MM-dd HH:mm')   Horus's list: $($packTime.ToString('yyyy-MM-dd HH:mm')) UTC", '')
$lines += '{0,-26}{1,-18}{2,-18}{3}' -f 'samples', 'Horus', 'of these: list', 'Defender (offline)'
$groups = @(, @('ALL', $tests)); $groups += , @('newer than the list', @($tests | Where-Object newer)); $groups += , @('older than the list', @($tests | Where-Object { -not $_.newer }))
foreach ($g in $tests | Group-Object type | Sort-Object Count -Descending) { $groups += , @("  $($g.Name)", @($g.Group)) }
foreach ($g in $groups) {
    $s = @($g[1]); $dText = if ($defenderRan) { Pct @($s | Where-Object defender).Count $s.Count } else { 'did not run' }
    $lines += '{0,-26}{1,-18}{2,-18}{3}' -f $g[0], (Pct @($s | Where-Object horus).Count $s.Count), (Pct @($s | Where-Object known).Count $s.Count), $dText
}
$lines += ''; $lines += "Ordinary files called suspicious by Horus: $($wrong.Count) of $clean"; $lines += "Horus needed $horusSec s for $($tests.Count) samples"
$lines | Set-Content (Join-Path $Out 'files.txt') -Encoding UTF8
if (-not $InCi) { Clear-Host }
$lines | ForEach-Object { Write-Host $_ }
Write-Host "`nNext, ON THE REAL COMPUTER: 3 - Take the result picture."
