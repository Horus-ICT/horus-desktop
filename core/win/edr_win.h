// Windows Real-Time Behavioral EDR v2 collectors, ReadDirectoryChangesW ransomware watcher,
// PEB command-line inspector, EWMA baseline persistence, and reversible NtSuspendProcess freeze.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/edr.h"

#include <atomic>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace horus::win::edr {

/** Safely freezes (freeze=true) or resumes (freeze=false) a non-protected user process via NtSuspendProcess/NtResumeProcess. */
bool freezeProcess(uint32_t pid, bool freeze);

/** Collects running processes with parent name, full image path, command line (PEB read), and Authenticode signature status. */
std::vector<horus::edr::ProcessSnapshot> collectProcesses();

/** Tells of each program as it starts, until [stop]: commands that end within a second are gone before the guard's own look, every
 *  5 seconds. Ten times a second it asks Windows only which programs are there, and reads a new one's path and command line at once.
 *  The signature is not asked for (signedBinary stays false): see fillSignature. */
void watchStarts(const std::atomic<bool>& stop, const std::atomic<bool>& paused, const std::function<void(horus::edr::ProcessSnapshot&&)>& started);
void fillSignature(horus::edr::ProcessSnapshot& p);

/** Loads/saves the local 14-day EWMA behavioral baseline JSON. */
horus::edr::EwmaBaseline loadBaseline(const std::filesystem::path& path);
void saveBaseline(const std::filesystem::path& path, const horus::edr::EwmaBaseline& base);

/** Whether the person asked Horus to freeze a program that deletes Windows' restore copies. Off until they turn it on; the
 *  value version 1.4.0 saved by itself ("autoFreeze") is not taken as their choice. */
bool isAutoFreezeEnabled(const std::filesystem::path& configPath);
void setAutoFreezeEnabled(const std::filesystem::path& configPath, bool enabled);

/** Appends one EDR event JSON line to edr_events.jsonl for the WinUI 3 live feed. */
void appendEdrEvent(const std::filesystem::path& logPath,
                    uint32_t pid,
                    const std::string& procName,
                    const std::string& procPath,
                    int score,
                    bool frozen,
                    const std::string& key,
                    const horus::Text& title,
                    const horus::Text& reason,
                    const std::vector<std::string>& evidence);

/** Samples up to 8KB from a file and returns its Shannon entropy (0.0..8.0). */
double sampleFileEntropy(const std::filesystem::path& path);

/** Background 0%-idle-CPU ReadDirectoryChangesW watcher on Documents/Desktop/Pictures. */
void watchRansomwareFolders(const std::atomic<bool>& stopFlag,
                            const std::atomic<bool>& pausedFlag,
                            const std::filesystem::path& homeDir,
                            std::function<void(const horus::edr::BurstVerdict&)> onBurst);

}  // namespace horus::win::edr
