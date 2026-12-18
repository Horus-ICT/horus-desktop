# Drives the real Horus Shield window with UI Automation (Windows PowerShell 5.1): presses "Scan", waits for the report,
# checks the score on screen is the score horus-scan.exe saved, and takes a screenshot per language.
param([string]$App = "build-app\x64\Release\HorusShield.exe", [string]$Out = "app-screens")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class W { [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  public struct RECT { public int L, T, R, B; } }
'@
New-Item -ItemType Directory -Force $Out | Out-Null
$appDir = Join-Path $env:LOCALAPPDATA 'HorusShield'
$AE = [System.Windows.Automation.AutomationElement]

function Start-App {
    $p = Start-Process (Resolve-Path $App) -PassThru
    for ($i = 0; $i -lt 60; $i++) { Start-Sleep 1; $p.Refresh(); if ($p.MainWindowHandle -ne 0) { break } }
    if ($p.MainWindowHandle -eq 0) { throw "The window did not open" }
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
    Shot $p "3-$l"
    Stop-Process $p -Force
}
Write-Host "ui test passed"
