# Every page of the published app, pressed and photographed (Windows PowerShell 5.1, UI Automation).
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type 'using System; using System.Runtime.InteropServices; public static class W { [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r); [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool b); public struct RECT { public int L, T, R, B; } }'
$AE = [System.Windows.Automation.AutomationElement]; $TS = [System.Windows.Automation.TreeScope]
$dir = "$env:LOCALAPPDATA\Programs\HorusShield"; $data = "$env:LOCALAPPDATA\HorusShield"
function Rr($a, $c, $w, $g, $ok) { Write-Host ("AUDIT|$a|$c|want: $w|got: $g|" + $(if ($ok -eq $null) { 'INFO' } elseif ($ok) { 'OK' } else { 'FAIL' })) }
function Open-App([int]$w = 1366, [int]$h = 860) { $sw = [Diagnostics.Stopwatch]::StartNew(); $script:p = Start-Process "$dir\HorusShield.exe" -PassThru; while ($p.MainWindowHandle -eq 0 -and $sw.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 100; $p.Refresh() }; $script:start = $sw.Elapsed.TotalSeconds; [W]::MoveWindow($p.MainWindowHandle, 0, 0, $w, $h, $true) | Out-Null; Start-Sleep 3; $script:win = $AE::FromHandle($p.MainWindowHandle) }
function F([string]$id) { $win.FindFirst($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, $id))) }
function Tx([string]$id) { $e = F $id; if ($e) { $e.Current.Name } else { '(not found)' } }
function P([string]$id, [int]$wait = 2) { $e = F $id; if (-not $e) { Write-Host "NOBUTTON|$id"; return $false }; try { $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); Start-Sleep $wait; return $true } catch { Write-Host "PRESSFAIL|$id|$($_.Exception.Message)"; return $false } }
function See([string]$id) { $e = F $id; if ($e) { try { $e.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() } catch { try { $e.SetFocus() } catch {} }; Start-Sleep 1 } }
function Shot([string]$n) { [W]::SetForegroundWindow($p.MainWindowHandle) | Out-Null; Start-Sleep 1; $r = New-Object W+RECT; [W]::GetWindowRect($p.MainWindowHandle, [ref]$r) | Out-Null; $b = New-Object Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T); $g = [Drawing.Graphics]::FromImage($b); $g.CopyFromScreen($r.L, $r.T, 0, 0, $b.Size); $w = 1100; $s = New-Object Drawing.Bitmap $b, $w, ([int]($b.Height * $w / $b.Width)); $m = New-Object IO.MemoryStream; $e = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | ? MimeType -eq 'image/jpeg'; $q = New-Object Drawing.Imaging.EncoderParameters 1; $q.Param[0] = New-Object Drawing.Imaging.EncoderParameter ([Drawing.Imaging.Encoder]::Quality), 72L; $s.Save($m, $e, $q); $t = [Convert]::ToBase64String($m.ToArray()); for ($i = 0; $i -lt $t.Length; $i += 4000) { Write-Host ("IMG $n " + $t.Substring($i, [Math]::Min(4000, $t.Length - $i))) } }
function Lang($l) { "{""lang"":""$l""}" | Set-Content "$data\ui.json" -Encoding ascii }

Lang 'eg'; Open-App; $p.Refresh(); Rr app 'opens' 'under 5 s' "$([math]::Round($start,1)) s, $([int]($p.WorkingSet64/1MB)) MB" ($start -lt 5)
# the banking check: planted redirect of a bank, a proxy, and a remote-control program by name
$hosts = "$env:windir\System32\drivers\etc\hosts"; $h0 = Get-Content $hosts -Raw
P 'TabShield' 3 | Out-Null; Shot 'shield-1-eg'
P 'DataLeakScanBtn' 8 | Out-Null; Rr 'banking check' 'clean PC' 'clean' (Tx 'DataLeakStatus') $null
Add-Content $hosts "`r`n203.0.113.9 www.nbe.com.eg"; Copy-Item "$env:windir\System32\ping.exe" "$env:TEMP\AnyDesk.exe" -Force; $ad = Start-Process "$env:TEMP\AnyDesk.exe" -ArgumentList '-t','127.0.0.1' -WindowStyle Hidden -PassThru
P 'DataLeakScanBtn' 8 | Out-Null; $s = Tx 'DataLeakStatus'; $l = F 'DataLeakList'; $c = if ($l) { @($l.FindAll($TS::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | % { $_.Current.Name }) -join ' / ' }; Rr 'banking check' 'bank redirected + AnyDesk open' 'both reported' "$s : $c" ($c -match 'nbe' -and $c -match 'anydesk')
See 'DataLeakStatus'; Shot 'shield-2-bank-eg'; Stop-Process $ad -Force -ErrorAction SilentlyContinue; Set-Content $hosts $h0 -NoNewline
P 'QuickAvBtn' 25 | Out-Null; Rr 'quick scan button' 'shows a result' 'text' (Tx 'FileScanResult') $null; See 'QuickAvBtn'; Shot 'shield-3-scan-eg'
P 'PostureScanBtn' 8 | Out-Null; See 'PostureScoreText'; Shot 'shield-4-posture-eg'; Rr 'Windows settings button' 'shows a score' 'n/10' (Tx 'PostureScoreText') $null
P 'HardenRdpBtn' 2 | Out-Null; Rr 'hardening button' 'first press only explains' 'effect text' (Tx 'HardenStatus') $null; See 'HardenStatus'; Shot 'shield-5-harden-eg'
P 'BehaviorScanBtn' 20 | Out-Null; See 'BehaviorStatus'; Rr 'behaviour button' 'clean PC' 'nothing flagged' (Tx 'BehaviorStatus') $null; Shot 'shield-6-behaviour-eg'
P 'SelfTestBtn' 5 | Out-Null; Rr 'self test button' 'text' '' (Tx 'FileScanResult') $null
P 'TabNet' 3 | Out-Null; Shot 'net-1-eg'; P 'NetScanButton' 45 | Out-Null; Rr 'home network button' 'shows devices' 'text' (Tx 'NetStatus') $null; Shot 'net-2-eg'
P 'StealthModeButton' 15 | Out-Null; $st = Tx 'StealthModeStatus'; $rules = @(Get-NetFirewallRule -DisplayName 'HorusShield_Stealth*' -ErrorAction SilentlyContinue)
$cov = @(445,135,3389,5985,5986) + (137..139); $open = @(Get-NetTCPConnection -State Listen | ? { $_.LocalAddress -notin '127.0.0.1','::1' } | select -Expand LocalPort -Unique); $left = @($open | ? { $cov -notcontains $_ })
Rr 'laptop isolation' 'on: every open port is closed to the network' '0 left open' "$st ; $($rules.Count) rules; listening ports with no block rule: $($left.Count) of $($open.Count): $(($left | sort | select -First 12) -join ',')" ($left.Count -eq 0)
$udp = @(Get-NetUDPEndpoint | ? { $_.LocalAddress -notin '127.0.0.1','::1' } | select -Expand LocalPort -Unique | ? { $_ -in 137,138,1900,5353,5355,3702 }); Rr 'laptop isolation' 'discovery over UDP is closed' 'closed' "still open: $($udp -join ',')" ($udp.Count -eq 0)
See 'StealthModeButton'; Shot 'net-3-stealth-eg'; P 'StealthModeButton' 15 | Out-Null; $rules = @(Get-NetFirewallRule -DisplayName 'HorusShield_Stealth*' -ErrorAction SilentlyContinue); Rr 'laptop isolation' 'off again removes its rules' '0 rules' "$($rules.Count)" ($rules.Count -eq 0)
P 'UpnpScanButton' 16 | Out-Null; Rr 'router ports button' 'no router here' 'says it could not tell' (Tx 'UpnpStatus') $null
P 'LiveScanButton' 8 | Out-Null; See 'LiveScanButton'; Shot 'net-4-live-eg'
P 'TabHelp' 2 | Out-Null; Shot 'help-eg'
# names for a screen reader, and buttons cut off
$b = @($win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))); $no = @($b | ? { -not $_.Current.Name }); Rr accessibility 'buttons with a name for a screen reader' 'all' "$($b.Count - $no.Count) of $($b.Count); without: $(($no | % { $_.Current.AutomationId } | select -First 15) -join ',')" ($no.Count -eq 0)
P 'ThemeButton' 2 | Out-Null; P 'TabPc' 2 | Out-Null; P 'ScanButton' 5 | Out-Null; for ($i = 0; $i -lt 200 -and (Tx 'ScoreText') -eq '--'; $i++) { Start-Sleep 1 }; Start-Sleep 3; Shot 'pc-light-eg'; P 'TabShield' 2 | Out-Null; Shot 'shield-light-eg'; P 'TabNet' 2 | Out-Null; Shot 'net-light-eg'; P 'TabMsg' 2 | Out-Null; Shot 'msg-light-eg'; Stop-Process $p -Force
Lang 'en'; Open-App 1366 860; Shot 'pc-en'; P 'TabShield' 2 | Out-Null; Shot 'shield-en'; P 'TabNet' 2 | Out-Null; Shot 'net-en'; Stop-Process $p -Force
Lang 'eg'; Open-App 1024 700; Shot 'small-pc-eg'; P 'TabShield' 2 | Out-Null; Shot 'small-shield-eg'; P 'TabNet' 2 | Out-Null; Shot 'small-net-eg'; Stop-Process $p -Force
