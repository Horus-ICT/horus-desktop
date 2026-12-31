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
