# Horus Shield for Windows: architecture

Status: phase 1 in progress (December 2026). Scanner core, collectors for autostarts, scheduled tasks, antivirus and firewall.

## Pieces
| Piece | Where | What it does |
| --- | --- | --- |
| Core rules | `core/src/core.cpp` | Judges what was collected: `exeFromCommand` (the program a command line starts), `userWritable` (folders any program can write to), `judge` (v0.7's ok / unsigned / script-writable / missing), `checkAutostarts` (unsigned or missing programs that start by themselves; high and an indicator when in a writable folder), `checkRemoteTools` (AnyDesk, TeamViewer and others starting with the computer), `checkScriptHosts` (autostarts run through a signed Windows script host: encoded PowerShell or a download is high and an indicator, a script from a writable folder high, a DLL there or a hidden PowerShell window medium; v0.7 missed these because the host is signed), `checkAntivirus` (v0.7's Defender rules: real-time protection off is critical only when Security Center shows no other antivirus on, since Defender switches itself off when Kaspersky, ESET and others are in charge; another antivirus off or out of date; Tamper Protection off; signatures over 7 days; exclusions, high when they cover writable folders, a whole drive or risky file types; threats, critical when one ran or is active), `checkFirewall` (a profile off or allowing all inbound by default, high on Public; inbound allow rules for programs in writable folders; rules open on every profile and protocol; Windows' grouped rules ignored), `toJson` |
| Collectors | `core/win/collect.cpp` | Run and RunOnce (current user, all users, 64- and 32-bit), Startup folders, third-party services (programs outside the Windows folder), scheduled tasks outside `\Microsoft\` (Task Scheduler COM API, hidden tasks included, one item per program action; disabled tasks marked). Defender status, preferences (exclusions; hidden without administrator rights) and threats through WMI (`ROOT\Microsoft\Windows\Defender`); antivirus products and their state from Security Center (`ROOT\SecurityCenter2`, client Windows only); firewall profiles and enabled inbound allow rules through `INetFwPolicy2`. For each program: exists, Authenticode status and signer (embedded or from a Windows catalog file, no network), SHA-256 |
| CLI | `cli/main.cpp` | `horus-scan.exe` prints the findings as JSON; `--inventory` prints what was read |

## Data and network
Nothing is stored and nothing is sent. Authenticode is checked without revocation lookups, so a scan makes no network call.

## Tests
- `tests/test_core.cpp`: command-line parsing, writable folders, v0.7's judgement, autostart and remote-tool findings, JSON.
- CI scans a fresh `windows-latest` runner: at least 5 items must be read, and no program under `C:\Windows\` may be flagged.
- CI plants two harmless tasks shaped like malware persistence (an encoded PowerShell that only prints a word, a VBS from Temp that does not exist; never triggered) and the scan must read both and flag both as high; they are removed afterwards.
- CI also adds an inbound allow rule for a program in C:\Users\Public and, where Defender runs, an exclusion for a Temp folder; the scan must read three firewall profiles and Defender's state and flag both; they are removed afterwards.

## Next (from the plan)
Phase 1 adds the rest of v0.7's checks (drivers, KEV, event logs, home network),
the horus-intel pack with its signature check, and the report. Phase 2 the screens (WinUI 3) and the link, message and QR checks.
