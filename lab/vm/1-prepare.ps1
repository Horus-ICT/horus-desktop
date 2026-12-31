# Step 1, network ON: installs Horus Shield as any user gets it, 7-Zip, and today's lists for Horus and Defender.
. "$PSScriptRoot\common.ps1"
Assert-Vm; Assert-Admin
New-Item -ItemType Directory -Force $Lab, $Zips, $Out | Out-Null
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'

if (-not (Test-Path $SevenZip)) {
    Write-Host '7-Zip...'
    & winget install --id 7zip.7zip -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
    if (-not (Test-Path $SevenZip)) { throw '7-Zip did not install. Install it from 7-zip.org and run this step again.' }
}
if (-not (Test-Path $Horus)) {
    Write-Host 'Horus Shield...'
    $base = 'https://github.com/Horus-ICT/horus-desktop/releases/download/windows/'
    $setup = Join-Path $env:TEMP 'HorusShield-setup.exe'
    & curl.exe -sSfL -o $setup ($base + 'HorusShield-setup.exe'); if ($LASTEXITCODE) { throw 'Horus Shield did not download.' }
    $want = (& curl.exe -sSfL ($base + 'latest.json')) -join '' | ConvertFrom-Json
    if ((Get-FileHash $setup).Hash -ne $want.sha256) { throw 'The installer does not match its published SHA-256.' }
    Start-Process $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait
}
Write-Host 'Horus list...'
& $Horus --update-intel --inventory | Select-String '^intel' | ForEach-Object { Write-Host "  $_" }
Write-Host 'Defender list...'
# Defender can restart itself while it updates, so both steps are tried again until it answers
function Retry($what, [scriptblock]$do) {
    foreach ($i in 1..12) { try { & $do; return } catch { $why = $_.Exception.Message; Start-Sleep 10 } }
    throw "$what : $why"
}
Retry 'Defender did not update' { Update-MpSignature -ErrorAction Stop }
# Defender stays on. Only the lab folder is left out, so that it does not delete the samples before they are tested.
Retry 'Defender did not take the lab folder' { Add-MpPreference -ExclusionPath $Lab -ErrorAction Stop }
@{ prepared = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') } | ConvertTo-Json | Set-Content (Join-Path $Lab 'prepared.json')
Write-Host "`nREADY. Next: 2-get-samples (some hours later is better: newer samples than Horus's list make a fairer test)."
