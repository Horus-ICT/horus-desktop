# Horus Shield for Windows: architecture

Status: phase 1 in progress (December 2026). Scanner core, collectors for autostarts, scheduled tasks, antivirus and firewall; the signed horus-intel pack.

## Pieces
| Piece | Where | What it does |
| --- | --- | --- |
| Core rules | `core/src/core.cpp` | Judges what was collected: `exeFromCommand` (the program a command line starts), `userWritable` (folders any program can write to), `judge` (v0.7's ok / unsigned / script-writable / missing), `checkAutostarts` (unsigned or missing programs that start by themselves; high and an indicator when in a writable folder), `checkRemoteTools` (AnyDesk, TeamViewer and others starting with the computer), `checkScriptHosts` (autostarts run through a signed Windows script host: encoded PowerShell or a download is high and an indicator, a script from a writable folder high, a DLL there or a hidden PowerShell window medium; v0.7 missed these because the host is signed), `checkAntivirus` (v0.7's Defender rules: real-time protection off is critical only when Security Center shows no other antivirus on, since Defender switches itself off when Kaspersky, ESET and others are in charge; another antivirus off or out of date; Tamper Protection off; signatures over 7 days; exclusions, high when they cover writable folders, a whole drive or risky file types; threats, critical when one ran or is active), `checkFirewall` (a profile off or allowing all inbound by default, high on Public; inbound allow rules for programs in writable folders; rules open on every profile and protocol; Windows' grouped rules ignored), `toJson` |
| Collectors | `core/win/collect.cpp` | Run and RunOnce (current user, all users, 64- and 32-bit), Startup folders, third-party services (programs outside the Windows folder), scheduled tasks outside `\Microsoft\` (Task Scheduler COM API, hidden tasks included, one item per program action; disabled tasks marked). Defender status, preferences (exclusions; hidden without administrator rights) and threats through WMI (`ROOT\Microsoft\Windows\Defender`); antivirus products and their state from Security Center (`ROOT\SecurityCenter2`, client Windows only); firewall profiles and enabled inbound allow rules through `INetFwPolicy2`. Kernel drivers registered with the Service Control Manager (signature incl. catalogs, SHA-256, running or not; leftovers whose file is gone are skipped unless running); the Vulnerable Driver Blocklist from `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config` and Memory integrity from `Win32_DeviceGuard`. Installed programs from the Uninstall keys (all users 64- and 32-bit, current user). For each program: exists, Authenticode status and signer (embedded or from a Windows catalog file, no network), SHA-256 |
| Intel (portable) | `core/src/intel.cpp` | The pinned Horus public key (RSA-3072, the same one the Android app and horus-intel/keys hold), the pack parser (schema 1: malware SHA-256 list, LOLDrivers list), the no-rollback rule, the allowed download hosts, `checkKnownMalware` (an autostart whose file hash is in the pack: critical, indicator), `checkDrivers` (v0.7's rules: a LOLDrivers match is critical and an indicator when malicious, high when vulnerable (BYOVD); an existing unsigned driver is high and an indicator; the Vulnerable Driver Blocklist off is medium, high when a vulnerable driver is present), `checkKev` (installed programs in a version range with a flaw in CISA's Known Exploited Vulnerabilities catalog: high, critical when ransomware gangs use one; v0.7's version comparison, except that only the first dotted number counts, so "24.09 (x64)" is 24.9) |
| Intel (Windows) | `core/win/intel_win.cpp` | RSA PKCS#1 v1.5 + SHA-256 check with BCrypt (keys under 2048 bits refused); WinHTTP download over TLS 1.2+ with redirects followed by hand (at most 5, each HTTPS and to github.com, objects.githubusercontent.com or release-assets.githubusercontent.com; 40 MB cap); verified cache in `%LOCALAPPDATA%\HorusShield\intel`, checked again on every load; an older pack never replaces a newer one |
| CLI | `cli/main.cpp` | `horus-scan.exe` prints the findings as JSON; `--inventory` prints what was read; `--update-intel` downloads the pack first, otherwise the verified cache is used |

## Data and network
A scan makes no network call (Authenticode is checked without revocation lookups). The one network call is `--update-intel`:
a GET of the public files `horus-intel.json` and `horus-intel.sig` from the horus-intel release on GitHub. Nothing about the person
or the computer is sent (only the user agent `HorusShield-Windows`). The pack and its signature are the only stored data, in
`%LOCALAPPDATA%\HorusShield\intel`.

## Tests
- `tests/test_core.cpp`: command-line parsing, writable folders, v0.7's judgement, autostart and remote-tool findings, JSON.
- CI scans a fresh `windows-latest` runner: at least 5 items must be read, and no program under `C:\Windows\` may be flagged.
- CI plants two harmless tasks shaped like malware persistence (an encoded PowerShell that only prints a word, a VBS from Temp that does not exist; never triggered) and the scan must read both and flag both as high; they are removed afterwards.
- CI also adds an inbound allow rule for a program in C:\Users\Public and, where Defender runs, an exclusion for a Temp folder; the scan must read three firewall profiles and Defender's state and flag both; they are removed afterwards.

- `tests/test_intel.cpp` (all OS): the pinned key's bytes, base64, the host list, no rollback, parsing, known-malware findings.
- `tests/test_win_intel.cpp` (Windows): the signature check on a fixture signed by a test key (only its public half is in the repo); tampered data, another key, a SHA-1 signature, a cut or changed signature must all be refused.
- CI registers an unsigned "driver" (a text file in `C:\Users\Public`, demand start, never loaded): the scan must read at least 50 drivers and flag it high; no driver under `C:\Windows\` may be reported unsigned; LOLDrivers matches on the runner are printed.
- KEV matching was compared with an independent Python port of v0.7's rules on the real pack: 512 versions at and around every bound, identical results. CI adds an Uninstall entry for WinRAR 6.02 and requires a critical finding naming CVE-2023-38831.
- CI downloads the real pack and verifies it with the real key on Windows, flips one byte of the cached copy and requires the scan to refuse it.

## Next (from the plan)
Phase 1 adds the rest of v0.7's checks (end-of-life software and Windows build; event logs;
home network) and the report. Phase 2 the screens (WinUI 3) and the link, message and QR checks.
