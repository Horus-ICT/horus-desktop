# Horus Shield for Windows

The Windows edition of Horus Shield by Horus ICT: a read-only security check for home computers in Egypt,
in Arabic and English. See `CLAUDE.md` for the rules and `docs/architecture.md` for how it is built.

Build (Windows, Visual Studio 2022 and CMake):

    cmake -S . -B build -A x64
    cmake --build build --config Release
    ctest --test-dir build -C Release
    build\Release\horus-scan.exe

Copyright (c) 2026 Horus ICT. All rights reserved.

Licence: proprietary, all rights reserved (see `LICENSE`). The source is public so it can be reviewed and built in the open;
no right to copy, modify or redistribute it is granted. Third-party components keep their own licences.
