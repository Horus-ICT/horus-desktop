# Horus Shield for Windows — working rules

## What this is
The Windows edition of Horus Shield (Horus ICT). C++20, native: Win32/COM/WMI for reading the machine, WinUI 3 (C++/WinRT)
for the screens (a later phase). It rewrites and extends Horus Sec v0.7, the PowerShell tool, and joins the same threat
intel (horus-intel) and Horus Studio as the Android app (github.com/Horus-ICT/horus-mobile). Public repository under a proprietary licence (`LICENSE`): never commit
keys, passwords, tokens, personal data or anything from the owner's machines; test data stays synthetic or public.
Plan: the Claude doc "خطة Horus Shield للديسكتوب (ويندوز)".

## Layout
- `core/` portable rules (no Windows calls): judged and tested on any OS. `core/include/horus/core.h` is the API.
- `core/win/` Windows collectors (registry, services, files, Authenticode, SHA-256). Read only.
- `cli/` `horus-scan.exe`: collectors + rules, the report as JSON (`--inventory` lists what was read).
- `app/` the screens (WinUI 3, C++/WinRT, MSBuild, Windows App SDK self-contained); they run `horus-scan.exe` and read its report, never elevated.
- `tools/ui-test.ps1` drives the real window in CI (UI Automation).
- `tests/` unit tests for the rules, with the cases Horus Sec v0.7 judged the same way.
- `.github/workflows/build.yml`: core tests on Linux; MSVC build, tests and a scan of a real Windows runner on windows-latest.

## Hard rules (same promises as the Android app)
1. Never push to `main`. Branch, pull request, the owner merges after CI is green.
2. Scans only read. Nothing is changed, stopped or deleted by Horus on its own; a fix opens the right Windows setting or
   asks before each step, with a restore point and a journal to undo (as v0.7 did).
3. Nothing about the person leaves the computer without recorded consent, and they see exactly what was sent. Any new
   network call needs a line in the PR saying what is sent, to whom and why. No AI calls with the person's data.
4. Never say "you are protected"; say "no signs found".
5. Every user-facing string in English, Arabic (MSA) and Egyptian Arabic. Findings carry all three (`horus::Text`), and
   `tests/lang.h` fails a finding that leaves one out.
6. A change to a detection comes with a test that fails if the detection is weakened, and with an outside check
   (the runner scan, the isolated Windows VM lab, labelled samples). Real malware only in the isolated VM, never in CI.
7. Never read, print or ask for signing keys or Actions secrets.
8. Small PRs, English titles and descriptions, docs updated in the same PR (`docs/architecture.md`).
