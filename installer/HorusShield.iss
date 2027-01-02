; Horus Shield for Windows: per-person installer (no administrator needed). Built in CI with Inno Setup from the tested
; preview folder. Unsigned until Horus ICT has a code-signing certificate (Windows SmartScreen will warn).
#ifndef AppVersion
  #define AppVersion "1.4.2"
#endif
#ifndef Source
  #define Source "..\preview\HorusShield"
#endif

[Setup]
AppId={{6B1F5E7A-2C43-4D8E-9A61-48F2D0C7B3A9}
AppName=Horus Shield
AppVersion={#AppVersion}
AppPublisher=Horus ICT
AppPublisherURL=https://horusict.com
DefaultDirName={localappdata}\Programs\HorusShield
DefaultGroupName=Horus Shield
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir=..\setup
OutputBaseFilename=HorusShield-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\app\HorusShield.ico
UninstallDisplayIcon={app}\HorusShield.exe
CloseApplications=yes

[Languages]
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#Source}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\Horus Shield"; Filename: "{app}\HorusShield.exe"; IconFilename: "{app}\HorusShield.ico"
Name: "{autodesktop}\Horus Shield"; Filename: "{app}\HorusShield.exe"; IconFilename: "{app}\HorusShield.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"

[Run]
Filename: "{app}\HorusShield.exe"; Description: "{cm:LaunchProgram,Horus Shield}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; the guard is stopped before its files go
Filename: "{sys}\taskkill.exe"; Parameters: "/f /im horus-guard.exe"; Flags: runhidden; RunOnceId: "StopGuard"

[Registry]
; the guard's start-with-Windows value (written only if the person turned the guard on) goes with the program
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "Horus Shield guard"; ValueType: none; Flags: uninsdeletevalue dontcreatekey
; per-user Windows Explorer right-click "Scan with Horus Shield" (cleaned up on uninstall)
Root: HKCU; Subkey: "Software\Classes\*\shell\HorusShieldScan"; ValueType: string; ValueData: "Scan with Horus Shield"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\HorusShieldScan"; ValueName: "Icon"; ValueType: string; ValueData: "{app}\HorusShield.ico"
Root: HKCU; Subkey: "Software\Classes\*\shell\HorusShieldScan\command"; ValueType: string; ValueData: """{app}\HorusShield.exe"" --scan-file ""%1"""

[Code]
// What Horus changed in Windows and can give back goes back before its files go: the blocked incoming connections and the DNS
// servers. Only asked for (one administrator question) when one of them is on.
function Changed(Key: String): Boolean;
var
  Names: TArrayOfString;
begin
  Result := IsWin64 and RegGetValueNames(HKLM64, 'SOFTWARE\HorusShield\' + Key, Names) and (GetArrayLength(Names) > 0);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Scan, Params: String;
  Code: Integer;
begin
  if CurUninstallStep <> usUninstall then Exit;
  Scan := '"' + ExpandConstant('{app}\horus-scan.exe') + '"';
  Params := '';
  if Changed('Lockdown') then Params := Scan + ' --lockdown off';
  if Changed('StealthBefore') then begin
    if Params <> '' then Params := Params + ' & ';
    Params := Params + Scan + ' --stealth off';
  end;
  if Changed('DnsBefore') then begin
    if Params <> '' then Params := Params + ' & ';
    Params := Params + Scan + ' --set-dns restore';
  end;
  if Params <> '' then
    ShellExec('runas', ExpandConstant('{sys}\cmd.exe'), '/c "' + Params + '"', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;
