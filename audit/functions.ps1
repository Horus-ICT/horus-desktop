[Console]::OutputEncoding = [Text.Encoding]::UTF8
$x = "$env:LOCALAPPDATA\Programs\HorusShield\horus-scan.exe"; $data = "$env:LOCALAPPDATA\HorusShield"
Write-Host "AUDIT|system|$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"
foreach ($i in 1..3) { $o = & $x --net-live; Write-Host "AUDIT|net-live try $i|exit $('0x{0:X8}' -f $LASTEXITCODE)|output $((($o) -join '').Length) characters|$((($o) -join '').Substring(0,[Math]::Min(300,(($o) -join '').Length)))" }
Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application Error'} -MaxEvents 3 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "AUDIT|crash|$(($_.Message -split "`n" | Select-Object -First 7) -join ' ' )" }
& $x --update-intel --inventory | Select-String '^(defender|securitycenter|av|home|net|items|os|drivers)\t' | ForEach-Object { Write-Host "AUDIT|inventory|$_" }
$sw = [Diagnostics.Stopwatch]::StartNew(); $rep = (& $x) -join "`n" | ConvertFrom-Json; Write-Host "AUDIT|scan|$([int]$sw.Elapsed.TotalSeconds) s|score $($rep.score.value) $($rep.score.grade.en)|$($rep.verdict.status)|findings $($rep.findings.Count)"
$rep.findings | ForEach-Object { Write-Host "FINDING|$($_.sev)|$($_.key)|$($_.title.en)" }
$p = (& $x --posture) -join "`n" | ConvertFrom-Json; Write-Host "AUDIT|posture|$($p.score)/$($p.total)|$(($p.checks | ForEach-Object { "$($_.id)=$($_.ok)" }) -join ' ')"
$ci = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue; Write-Host "AUDIT|driver blocklist value|$($ci.VulnerableDriverBlocklistEnable)"
foreach ($c in '--home-scan','--behavior-audit','--self-test','--check-update') { $o = (& $x $c) -join ''; Write-Host "AUDIT|$c|exit $LASTEXITCODE|$($o.Substring(0,[Math]::Min(400,$o.Length)))" }
$g = Start-Process "$env:LOCALAPPDATA\Programs\HorusShield\horus-guard.exe" -PassThru; Start-Sleep 75; Write-Host "AUDIT|guard alive|$(-not $g.HasExited)"; Get-Content "$data\guard.log" -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { $k = $_ | ConvertFrom-Json; Write-Host "AUDIT|guard says|$($k.sev)|$($k.key)|$($k.title.en)" }; Stop-Process $g -Force -ErrorAction SilentlyContinue
