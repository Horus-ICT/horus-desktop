# Horus Shield for Windows

Private. The Windows edition of Horus Shield by Horus ICT: a read-only security check for home computers in Egypt,
in Arabic and English. See `CLAUDE.md` for the rules and `docs/architecture.md` for how it is built.

Build (Windows, Visual Studio 2022 and CMake):

    cmake -S . -B build -G "Visual Studio 17 2022" -A x64
    cmake --build build --config Release
    ctest --test-dir build -C Release
    build\Release\horus-scan.exe

Copyright (c) 2026 Horus ICT. All rights reserved.
