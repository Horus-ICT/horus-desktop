# Horus Shield for Windows: architecture

Status: phase 0 (December 2026). The scanner core and the first collectors.

## Pieces
| Piece | Where | What it does |
| --- | --- | --- |
| Core rules | `core/src/core.cpp` | Judges what was collected: `exeFromCommand` (the program a command line starts), `userWritable` (folders any program can write to), `judge` (v0.7's ok / unsigned / script-writable / missing), `checkAutostarts` (unsigned or missing programs that start by themselves; high and an indicator when in a writable folder), `checkRemoteTools` (AnyDesk, TeamViewer and others starting with the computer), `toJson` |
| Collectors | `core/win/collect.cpp` | Run and RunOnce (current user, all users, 64- and 32-bit), Startup folders, third-party services (programs outside the Windows folder). For each program: exists, Authenticode status and signer (embedded or from a Windows catalog file, no network), SHA-256 |
| CLI | `cli/main.cpp` | `horus-scan.exe` prints the findings as JSON; `--inventory` prints what was read |

## Data and network
Nothing is stored and nothing is sent. Authenticode is checked without revocation lookups, so a scan makes no network call.

## Tests
- `tests/test_core.cpp`: command-line parsing, writable folders, v0.7's judgement, autostart and remote-tool findings, JSON.
- CI scans a fresh `windows-latest` runner: at least 5 items must be read, and no program under `C:\Windows\` may be flagged.

## Next (from the plan)
Phase 1 adds the rest of v0.7's checks (scheduled tasks, Defender, firewall, drivers, KEV, event logs, home network),
the horus-intel pack with its signature check, and the report. Phase 2 the screens (WinUI 3) and the link, message and QR checks.
