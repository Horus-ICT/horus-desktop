# Drives the real Horus Shield window with UI Automation (Windows PowerShell 5.1): presses "Scan", waits for the report,
# checks the score on screen is the score horus-scan.exe saved, and takes a screenshot per language.
param([string]$App = "build-app\x64\Release\HorusShield.exe", [string]$Out = "app-screens")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class W { [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool repaint);
  public struct RECT { public int L, T, R, B; } }
'@
New-Item -ItemType Directory -Force $Out | Out-Null
$appDir = Join-Path $env:LOCALAPPDATA 'HorusShield'
$AE = [System.Windows.Automation.AutomationElement]

function Start-App {
    $p = Start-Process (Resolve-Path $App) -PassThru
    for ($i = 0; $i -lt 60; $i++) { Start-Sleep 1; $p.Refresh(); if ($p.MainWindowHandle -ne 0) { break } }
    if ($p.MainWindowHandle -eq 0) { throw "The window did not open" }
    # as large as the screen allows, up to 1440x900, so the screenshots can serve the Microsoft Store (1366x768 or more)
    $sc = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    [W]::MoveWindow($p.MainWindowHandle, $sc.X, $sc.Y, [Math]::Min(1440, $sc.Width), [Math]::Min(900, $sc.Height), $true) | Out-Null
    Start-Sleep 3
    return $p
}
function Find($root, [string]$id) {
    $c = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, $id)
    return $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $c)
}
function Text($root, [string]$id) { $e = Find $root $id; if ($e) { return $e.Current.Name } else { return $null } }
# every finding card shows the report's title in the chosen language, in the report's order; English shows no Arabic letters
function CardsMatch($win, [string]$lang) {
    $c = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'FindingTitle')
    $titles = @($win.FindAll([System.Windows.Automation.TreeScope]::Descendants, $c) | ForEach-Object { $_.Current.Name })
    if ($titles.Count -ne $saved.findings.Count) { throw "$lang : $($titles.Count) cards, the report has $($saved.findings.Count)" }
    for ($i = 0; $i -lt $titles.Count; $i++) {
        $want = $saved.findings[$i].title.$lang
        if (-not $want -or $titles[$i] -ne $want) { throw "$lang : card $i shows '$($titles[$i])', the report says '$want'" }
    }
    if ($lang -eq 'en' -and ($titles -match '[\u0600-\u06FF]')) { throw "English cards show Arabic text" }
    Write-Host "$lang : $($titles.Count) cards in the right language"
}
# the message tab: a scam is called danger and a bank code SMS is left alone, in the chosen language
$msgVerdict = @{
  eg = @{ danger = 'خطر: دي غالبًا رسالة نصب'; none = 'ملقيناش علامات نصب في كلام الرسالة' }
  ar = @{ danger = 'خطر: هذه رسالة نصب على الأرجح'; none = 'لم نجد علامات نصب في نص الرسالة' }
  en = @{ danger = 'Danger: this is most likely a scam message'; none = 'No scam signs found in the message text' }
}
function Press($win, [string]$id) {
    $e = Find $win $id; if (-not $e) { throw "$id not found" }
    $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); Start-Sleep 1
}
function CheckMessage($win, [string]$lang, [string]$text) {
    $box = Find $win 'MsgBox'; if (-not $box) { throw "MsgBox not found" }
    $box.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($text)
    Press $win 'MsgCheckButton'
    $c = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'MsgSignal')
    return @{ verdict = (Text $win 'MsgVerdict'); signals = @($win.FindAll([System.Windows.Automation.TreeScope]::Descendants, $c) | ForEach-Object { $_.Current.Name }) }
}
function MessageTab($p, $win, [string]$lang) {
    Press $win 'TabMsg'
    $scam = CheckMessage $win $lang 'مبروك كسبت جايزة 50 ألف جنيه، حول 300 جنيه رسوم على فودافون كاش واستلم من هنا http://vodafone-gift.top/claim'
    Write-Host "$lang scam: $($scam.verdict) ($($scam.signals.Count) signals)"
    if ($scam.verdict -ne $msgVerdict[$lang].danger -or $scam.signals.Count -lt 2) { throw "$lang : the scam message was not called danger" }
    if ($lang -eq 'en' -and ($scam.signals -match '[\u0600-\u06FF]')) { throw "English signals show Arabic text" }
    if ($lang -ne 'en' -and -not ($scam.signals -match '[\u0600-\u06FF]')) { throw "$lang signals are not in Arabic" }
    if ((Text $win 'MsgLink') -notmatch 'vodafone-gift\.top/claim') { throw "$lang : the message's link is not shown" }
    Shot $p "4-$lang-message"
    $otp = CheckMessage $win $lang 'رمز التحقق الخاص بك هو 482913. لا تشاركه مع أي شخص.'
    Write-Host "$lang bank code: $($otp.verdict)"
    if ($otp.verdict -ne $msgVerdict[$lang].none -or $otp.signals.Count -ne 0) { throw "$lang : a real bank code SMS was flagged" }
    if ($otp.verdict -match 'safe|آمن|protected|محمي') { throw "The message verdict claims safety" }
    Press $win 'TabPc'
}
# the link tab: a fake bank link is danger and the bank's own site is a well-known site, in the chosen language
$linkVerdict = @{
  eg = @{ danger = 'خطر: متفتحش اللينك ده'; trusted = 'موقع معروف' }
  ar = @{ danger = 'خطر: لا تفتح هذا الرابط'; trusted = 'موقع معروف' }
  en = @{ danger = 'Danger: do not open this link'; trusted = 'A well-known site' }
}
function CheckLink($win, [string]$url) {
    $box = Find $win 'LinkBox'; if (-not $box) { throw "LinkBox not found" }
    $box.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($url)
    Press $win 'LinkCheckButton'
    for ($i = 0; $i -lt 30; $i++) { $v = Text $win 'LinkVerdict'; if ($v) { break }; Start-Sleep 1 }
    $c = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'LinkSignal')
    return @{ verdict = $v; signals = @($win.FindAll([System.Windows.Automation.TreeScope]::Descendants, $c) | ForEach-Object { $_.Current.Name }) }
}
function LinkTab($p, $win, [string]$lang) {
    Press $win 'TabLink'
    $fake = CheckLink $win 'https://nbe-eg.verify-account.top/login'
    Write-Host "$lang fake bank link: $($fake.verdict) ($($fake.signals.Count) signals)"
    if ($fake.verdict -ne $linkVerdict[$lang].danger -or $fake.signals.Count -lt 1) { throw "$lang : the fake bank link was not called danger" }
    if ($lang -eq 'en' -and ($fake.signals -match '[\u0600-\u06FF]')) { throw "English link signals show Arabic text" }
    Shot $p "5-$lang-link"
    $bank = CheckLink $win 'https://www.nbe.com.eg'
    Write-Host "$lang bank site: $($bank.verdict)"
    if ($bank.verdict -ne $linkVerdict[$lang].trusted) { throw "$lang : the bank's own site was not a well-known site" }
    if ((Text $win 'LinkHow') -ne $linkHow[$lang].offline) { throw "$lang : the offline check does not say only the address was checked" }
    QrTab $p $win $lang
    if ($lang -eq 'eg') { OnlineCheck $p $win }
    Press $win 'TabPc'
}
# a screenshot of a QR code pasted from the clipboard: the photo-like code (scaled, rotated, blurred) holds a fake Fawry
# link, which lands in the box and is never called a well-known site; a blank picture says no code was found
$linkHow = @{
  eg = @{ offline = 'اتفحص العنوان بس: الموقع ماتفتحش، فالتحويلات وعمر الموقع والصفحة نفسها ماتفحصوش.'; qrNone = 'ملقيناش كود QR في الصورة دي. جرّب صورة أوضح أو أقرب للكود.' }
  ar = @{ offline = 'فُحص العنوان فقط: لم يُفتح الموقع، فلم تُفحص التحويلات ولا عمر الموقع ولا الصفحة نفسها.'; qrNone = 'لم نجد رمز QR في هذه الصورة. جرّب صورة أوضح أو أقرب إلى الرمز.' }
  en = @{ offline = 'Only the address was checked: the site was not opened, so redirects, the site''s age and the page itself were not checked.'; qrNone = 'No QR code found in this picture. Try a clearer picture, closer to the code.' }
}
function PastePicture($win, $img) {
    [System.Windows.Forms.Clipboard]::SetImage($img)
    $box = Find $win 'LinkBox'
    $box.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('')
    Press $win 'LinkPasteButton'
    for ($i = 0; $i -lt 30; $i++) { $v = Text $win 'LinkVerdict'; if ($v -and $v -ne $null) { break }; Start-Sleep 1 }
    return $v
}
function QrTab($p, $win, [string]$lang) {
    $photo = [System.Drawing.Image]::FromFile((Resolve-Path (Join-Path $PSScriptRoot '..\tests\data\qr\photo.png')))
    $v = PastePicture $win $photo
    $photo.Dispose()
    $box = (Find $win 'LinkBox').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    Write-Host "$lang QR photo: box=$box verdict=$v"
    if ($box -ne 'https://fawry-gift.top/claim') { throw "$lang : the QR code in the pasted picture was not read" }
    if ($v -eq $linkVerdict[$lang].trusted) { throw "$lang : a fake Fawry link from a QR code was called a well-known site" }
    Shot $p "6-$lang-qr"
    $blank = New-Object System.Drawing.Bitmap 240, 240
    $g = [System.Drawing.Graphics]::FromImage($blank); $g.Clear([System.Drawing.Color]::White); $g.Dispose()
    $v = PastePicture $win $blank
    $blank.Dispose()
    Write-Host "$lang blank picture: $v"
    if ($v -ne $linkHow[$lang].qrNone) { throw "$lang : a blank picture was not reported as having no code" }
    [System.Windows.Forms.Clipboard]::Clear()
}
# online (off by default): turned on, a known site is followed and its age read; the choice is remembered; then off again
function OnlineCheck($p, $win) {
    $sw = Find $win 'LinkOnline'; if (-not $sw) { throw "LinkOnline not found" }
    $tp = $sw.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    if ($tp.Current.ToggleState -ne 'Off') { throw "Online link check is on by default" }
    $tp.Toggle(); Start-Sleep 1
    if (-not ((Get-Content (Join-Path $appDir 'ui.json') -Raw) -match '"online":true')) { throw "The online switch was not remembered" }
    $wiki = CheckLink $win 'http://wikipedia.org/'
    for ($i = 0; $i -lt 40 -and -not (Text $win 'LinkAge'); $i++) { Start-Sleep 1 }
    $age = Text $win 'LinkAge'; $final = Text $win 'LinkFinal'
    Write-Host "online wikipedia: $($wiki.verdict) | $final | $age"
    if ($wiki.verdict -ne $linkVerdict['eg'].trusted -or -not $age -or -not $final) { throw "The online check did not follow the redirect and read the site's age" }
    Shot $p '7-eg-online'
    $lh = CheckLink $win 'http://localhost:8080/admin'
    if (-not (Text $win 'LinkReach')) { throw "A link into this PC was not stopped by the local-target guard" }
    $tp.Toggle(); Start-Sleep 1
    if (-not ((Get-Content (Join-Path $appDir 'ui.json') -Raw) -match '"online":false')) { throw "Turning online off was not remembered" }
}
# the PC tab's tools and the "I think I was hacked" page (Egyptian Arabic pass): kids mode is remembered, the bait file is
# placed in Documents with its record, and the evidence pack lands on the Desktop with a manifest whose hashes match
function ToolsAndHelp($p, $win) {
    $tb = Find $win 'ToolsBox'; if (-not $tb) { throw "ToolsBox not found" }
    $tb.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand(); Start-Sleep 1
    # the guard: off by default; on starts horus-guard.exe and its start-with-Windows value; off stops both
    $gs = (Find $win 'GuardSwitch').GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    if ($gs.Current.ToggleState -ne 'Off') { throw "The guard is on by default" }
    $gs.Toggle(); Start-Sleep 4
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    if (-not (Get-Process horus-guard -ErrorAction SilentlyContinue)) { throw "Turning the guard on did not start it" }
    if (-not ((Get-ItemProperty $runKey).PSObject.Properties.Name -contains 'Horus Shield guard')) { throw "The guard does not start with Windows" }
    $gs.Toggle(); Start-Sleep 4
    if (Get-Process horus-guard -ErrorAction SilentlyContinue) { throw "Turning the guard off did not stop it" }
    if ((Get-ItemProperty $runKey).PSObject.Properties.Name -contains 'Horus Shield guard') { throw "The guard still starts with Windows" }
    $ks = (Find $win 'KidsSwitch').GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    if ($ks.Current.ToggleState -ne 'Off') { throw "Kids mode is on by default" }
    $ks.Toggle(); Start-Sleep 1
    if (-not ((Get-Content (Join-Path $appDir 'ui.json') -Raw) -match '"kids":true')) { throw "Kids mode was not remembered" }
    $ks.Toggle(); Start-Sleep 1
    Press $win 'BaitButton'
    for ($i = 0; $i -lt 30 -and -not ((Text $win 'BaitText') -like 'ملف الطُعم موجود هنا: *'); $i++) { Start-Sleep 1 }
    $bt = Text $win 'BaitText'
    Write-Host "bait: $bt"
    $bp = $bt.Substring('ملف الطُعم موجود هنا: '.Length)
    if (-not (Test-Path -LiteralPath $bp)) { throw "The bait file is not where the app says ($bp)" }
    if (-not (Test-Path (Join-Path $appDir 'bait.json'))) { throw "The bait file's record was not written" }
    Shot $p '8-eg-tools'
    Press $win 'TabHelp'
    if ((Find $win 'HelpOpen').Current.IsEnabled) { throw "Open the evidence folder is enabled before a pack exists" }
    Press $win 'HelpEvidence'
    $done = 'ملف الأدلة اتعمل هنا (ومعاه بصمة SHA-256 لكل ملف): '
    for ($i = 0; $i -lt 400 -and -not ((Text $win 'HelpStatus') -like "$done*"); $i++) { Start-Sleep 1 }
    $hs = Text $win 'HelpStatus'
    Write-Host "evidence: $hs"
    if (-not ($hs -like "$done*")) { throw "No evidence pack after the wait: $hs" }
    $dir = $hs.Substring($done.Length)
    $man = Join-Path $dir 'manifest.sha256'
    if (-not (Test-Path -LiteralPath $man)) { throw "The evidence pack has no manifest" }
    foreach ($line in Get-Content -LiteralPath $man) {
        if ($line -notmatch '^([0-9a-f]{64})\s+\*?(.+)$') { continue }
        $h = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dir $Matches[2])).Hash.ToLower()
        if ($h -ne $Matches[1]) { throw "Evidence file $($Matches[2]) does not match its hash" }
    }
    if (-not (Find $win 'HelpOpen').Current.IsEnabled) { throw "Open the evidence folder stays disabled after the pack" }
    Shot $p '9-eg-help'
    Press $win 'TabPc'
}
# Horus Lockdown: the first press only tells what it will close; the second closes; the banner on every page turns it off
function Lockdown($p, $win) {
    $k = 'HKLM:\SOFTWARE\HorusShield\Lockdown'
    Set-NetFirewallProfile -All -Enabled True
    Press $win 'TabShield'; Start-Sleep 2
    Press $win 'LockdownBtn'
    for ($i = 0; $i -lt 60 -and (Text $win 'LockdownBtn') -ne 'موافق، اقفل الأبواب'; $i++) { Start-Sleep 1 }
    if ((Text $win 'LockdownBtn') -ne 'موافق، اقفل الأبواب') { throw "Lockdown did not say what it will close: $(Text $win 'LockdownText')" }
    if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).on) { throw "Lockdown closed something before the person agreed" }
    Shot $p '11-eg-lockdown-ask'
    Press $win 'LockdownBtn'
    for ($i = 0; $i -lt 120 -and -not ((Text $win 'LockdownBannerText') -like '*Horus Lockdown شغّال*'); $i++) { Start-Sleep 1 }
    $t = Text $win 'LockdownBannerText'; Write-Host "lockdown: $t"
    if ($t -notlike '*9 / 9*') { throw "Not every door closed: $(Text $win 'LockdownText')" }
    if ($t -match 'محمي') { throw "Lockdown claims protection" }
    Shot $p '12-eg-lockdown-on'
    Press $win 'TabPc'
    if (-not (Text $win 'LockdownBannerText')) { throw "The first page does not say that Lockdown is on" }
    Shot $p '13-eg-lockdown-home'
    Press $win 'LockdownBannerOff'
    for ($i = 0; $i -lt 120 -and (Get-ItemProperty $k -ErrorAction SilentlyContinue).on; $i++) { Start-Sleep 1 }; Start-Sleep 6
    if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).on) { throw "Lockdown did not turn off" }
    Press $win 'TabShield'
    Write-Host "lockdown after: $(Text $win 'LockdownText')"
    if ((Text $win 'LockdownText') -notlike '*وقف Horus Lockdown*') { throw "The app does not say that Lockdown is off" }
    Press $win 'TabPc'
}
# fixes with consent: the planted Run value's card offers "Remove from startup"; nothing changes until the person
# confirms; after removal, Undo puts the value back exactly as it was
function FixAndUndo($p, $win) {
    $k = 'run-unsigned:HorusUiFix'
    for ($i = 0; $i -lt 10 -and -not (Find $win "FixButton:$k"); $i++) { Start-Sleep 1 }
    Press $win "FixButton:$k"
    if (-not (Find $win "FixConfirm:$k")) { throw "No confirm step before removing from startup" }
    if (-not ((Get-ItemProperty $fixRun).PSObject.Properties.Name -contains 'HorusUiFix')) { throw "The Run value changed before the person confirmed" }
    Press $win "FixConfirm:$k"
    for ($i = 0; $i -lt 30 -and -not (Find $win "FixUndo:$k"); $i++) { Start-Sleep 1 }
    if (-not (Find $win "FixUndo:$k")) { throw "No Undo after removing: $(Text $win "FixNote:$k")" }
    if ((Get-ItemProperty $fixRun).PSObject.Properties.Name -contains 'HorusUiFix') { throw "The Run value is still there after the fix" }
    Write-Host "fix: $(Text $win "FixNote:$k")"
    Shot $p '10-eg-fix'
    Press $win "FixUndo:$k"
    for ($i = 0; $i -lt 30 -and -not (Find $win "FixButton:$k"); $i++) { Start-Sleep 1 }
    $back = (Get-Item $fixRun).GetValue('HorusUiFix')
    Write-Host "undo: $(Text $win "FixNote:$k") | $back"
    if ($back -ne $fixData) { throw "Undo did not put the Run value back as it was" }
}
function Shot($p, [string]$name) {
    [W]::SetForegroundWindow($p.MainWindowHandle) | Out-Null; Start-Sleep 1
    $r = New-Object W+RECT; [W]::GetWindowRect($p.MainWindowHandle, [ref]$r) | Out-Null
    $bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
    $g = [System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($r.L, $r.T, 0, 0, $bmp.Size)
    $bmp.Save((Join-Path $Out "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose()
    # a small JPEG in the log too, for review where the artifact store cannot be reached
    $w = 760; $h = [int]($bmp.Height * $w / $bmp.Width)
    $small = New-Object System.Drawing.Bitmap $bmp, $w, $h
    $ms = New-Object System.IO.MemoryStream
    $enc = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' }
    $ep = New-Object System.Drawing.Imaging.EncoderParameters 1
    $ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter ([System.Drawing.Imaging.Encoder]::Quality), 70L
    $small.Save($ms, $enc, $ep)
    $b64 = [Convert]::ToBase64String($ms.ToArray())
    for ($i = 0; $i -lt $b64.Length; $i += 4000) { Write-Host ("IMG $name " + $b64.Substring($i, [Math]::Min(4000, $b64.Length - $i))) }
    $small.Dispose(); $bmp.Dispose()
}

# a program in the person's Run key, unsigned and in Temp, so the scan has a finding Horus can fix (and undo)
$fixRun = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$fixExe = Join-Path $env:TEMP 'horus-ui-fix.exe'
Copy-Item (Join-Path (Split-Path (Resolve-Path $App)) 'horus-scan.exe') $fixExe -Force
$fixData = "`"$fixExe`" --no-save"
New-ItemProperty -Path $fixRun -Name 'HorusUiFix' -Value $fixData -PropertyType String -Force | Out-Null

# 1. first start, Egyptian Arabic, no report yet: the window opens and says no scan yet
Remove-Item -Recurse -Force (Join-Path $appDir 'reports') -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $appDir | Out-Null
'{"lang":"eg"}' | Set-Content (Join-Path $appDir 'ui.json') -Encoding ascii
$p = Start-App
$win = $AE::FromHandle($p.MainWindowHandle)
$score = Text $win 'ScoreText'; $head = Text $win 'Headline'
Write-Host "before: score=$score headline=$head"
if ($score -ne '--') { throw "Score should be empty before the first scan" }
Shot $p '1-eg-before'

# 2. press Scan and wait for the report (horus-scan.exe runs next to the app)
$btn = Find $win 'ScanButton'
if (-not $btn) { throw "Scan button not found" }
$btn.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
$done = $false
for ($i = 0; $i -lt 360; $i++) {
    Start-Sleep 1
    $s = Text $win 'ScoreText'
    if ($s -and $s -ne '--') { $done = $true; break }
}
if (-not $done) { throw "No score on screen after 6 minutes; status: $(Text $win 'StatusText')" }
Start-Sleep 2
$shown = [int](Text $win 'ScoreText')
$newest = Get-ChildItem (Join-Path $appDir 'reports') -Filter *.json | Sort-Object Name | Select-Object -Last 1
$saved = (Get-Content $newest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json)
Write-Host "after: shown=$shown saved=$($saved.score.value) status=$($saved.verdict.status) headline=$(Text $win 'Headline')"
if ($shown -ne $saved.score.value) { throw "Score on screen ($shown) is not the saved report's ($($saved.score.value))" }
$cond = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'FindingTitle')
$cards = $win.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond).Count
Write-Host "finding cards: $cards (report: $($saved.findings.Count))"
if ($cards -ne $saved.findings.Count) { throw "Finding cards on screen ($cards) do not match the report ($($saved.findings.Count))" }
CardsMatch $win 'eg'
Shot $p '2-eg-after'
MessageTab $p $win 'eg'
LinkTab $p $win 'eg'
FixAndUndo $p $win
Lockdown $p $win
ToolsAndHelp $p $win
Stop-Process $p -Force

# 3. the same report in MSA and English: headline in that language, nothing claims "protected"
$expect = @{
  ar = @{ clean = 'لم نجد علامات اختراق'; suspicious = 'توجد نتائج تحتاج إلى مراجعة'; compromised = 'توجد علامات اختراق قوية على الجهاز' }
  en = @{ clean = 'No signs of compromise found'; suspicious = 'Some findings need a closer look'; compromised = 'Strong signs of compromise found' }
}
foreach ($l in 'ar', 'en') {
    "{""lang"":""$l""}" | Set-Content (Join-Path $appDir 'ui.json') -Encoding ascii
    $p = Start-App
    $win = $AE::FromHandle($p.MainWindowHandle)
    $h = Text $win 'Headline'
    Write-Host "$l headline: $h"
    if ($h -ne $expect[$l][$saved.verdict.status]) { throw "Headline in $l is '$h'" }
    if ($h -match 'protected|محمي') { throw "The headline claims protection" }
    CardsMatch $win $l
    # every button on the page says what it is to a screen reader
    $bt = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
    $mute = @($win.FindAll([System.Windows.Automation.TreeScope]::Descendants, $bt) | Where-Object { -not $_.Current.Name -and $_.Current.AutomationId } | ForEach-Object { $_.Current.AutomationId })
    if ($mute.Count) { throw "$l : buttons without a name: $($mute -join ', ')" }
    Shot $p "3-$l"
    MessageTab $p $win $l
    LinkTab $p $win $l
    Stop-Process $p -Force
}
Remove-ItemProperty -Path $fixRun -Name 'HorusUiFix' -ErrorAction SilentlyContinue
Remove-Item $fixExe -Force -ErrorAction SilentlyContinue
Write-Host "ui test passed"
