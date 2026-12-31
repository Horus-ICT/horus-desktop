# Step 2, network ON: downloads real samples from MalwareBazaar (abuse.ch). They stay encrypted; nothing is unpacked here.
param([double]$Scale = 1)
. "$PSScriptRoot\common.ps1"
Assert-Vm
if (Test-Path $Files) { throw 'STOP: unpacked samples are on this machine. Go back to the clean snapshot before connecting it.' }
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$secret = Read-Host 'abuse.ch Auth-Key (typed here only, not saved)' -AsSecureString
$head = @{ 'Auth-Key' = (New-Object Net.NetworkCredential('', $secret)).Password }
$api = 'https://mb-api.abuse.ch/api/v1/'
# what reaches people: programs first, then the scripts and documents that start an infection
$plan = [ordered]@{ exe = 160; dll = 40; msi = 20; js = 30; vbs = 30; ps1 = 30; bat = 20; hta = 10; lnk = 15; xlsx = 10; docx = 10; zip = 15; rar = 10 }
New-Item -ItemType Directory -Force $Zips | Out-Null
$rows = @()
foreach ($t in $plan.Keys) {
    $n = [Math]::Max(1, [int]($plan[$t] * $Scale))
    $r = Invoke-RestMethod -Method Post -Uri $api -Headers $head -Body @{ query = 'get_file_type'; file_type = $t; limit = 1000 }
    if ($r.query_status -ne 'ok') { Write-Host "$t : $($r.query_status)"; continue }
    # at most a fifth from one family, so one busy campaign does not decide the result
    $perFamily = @{}; $picked = @()
    foreach ($s in $r.data) {
        if ($picked.Count -ge $n) { break }
        if ([int64]$s.file_size -gt 50MB) { continue }
        $f = if ($s.signature) { [string]$s.signature } else { 'unnamed' }
        if ($f -ne 'unnamed' -and [int]$perFamily[$f] -ge [Math]::Max(2, [int]($n / 5))) { continue }
        $perFamily[$f] = 1 + [int]$perFamily[$f]; $picked += $s
    }
    foreach ($s in $picked) {
        $zip = Join-Path $Zips "$($s.sha256_hash).zip"
        if (-not (Test-Path $zip)) {
            try { Invoke-WebRequest -UseBasicParsing -Method Post -Uri $api -Headers $head -Body @{ query = 'get_file'; sha256_hash = $s.sha256_hash } -OutFile $zip }
            catch { Write-Host "  skipped one: $($_.Exception.Message)"; continue }
        }
        $rows += [pscustomobject]@{ sha256 = $s.sha256_hash; type = $t; family = $s.signature; first_seen = $s.first_seen }
    }
    Write-Host ("{0,-5} {1}" -f $t, $picked.Count)
}
$head = $null
$rows | Export-Csv (Join-Path $Lab 'samples.csv') -NoTypeInformation -Encoding UTF8
Write-Host "`n$($rows.Count) samples, still encrypted. Next, ON THE REAL COMPUTER: 2 - Cut the network."
