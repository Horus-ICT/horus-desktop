// Real-Time Behavioral EDR v2 (portable core):
// - Shannon entropy & Ransomware 5-second burst detector (ReadDirectoryChangesW feed)
// - LOLBin, shadow-copy destroyer, obfuscated PowerShell & InfoStealer command-line detector
// - 14-day EWMA adaptive user baseline & Composite Anomaly Score (0..100)
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/behavior.h"
#include "horus/core.h"

#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace horus::edr {

enum class Action { Learn, Alert, FreezeRecommend, AutoFreeze };

struct AppProfile {
    double ewmaScore = 0.0;        // EWMA of anomaly score (alpha = 0.2)
    double ewmaFileRate = 0.0;     // typical files modified per 5s window
    uint32_t seenCount = 0;
    uint32_t seenDays = 0;
    uint64_t firstSeenDay = 0;     // epoch / 86400
    uint64_t lastSeenDay = 0;
};

struct EwmaBaseline {
    std::map<std::string, AppProfile> apps;
};

struct ProcessSnapshot {
    uint32_t pid = 0;
    uint32_t parentPid = 0;
    std::string name;
    std::string parentName;
    std::string path;
    std::string commandLine;
    bool signedBinary = false;
    bool ended = false;            // it was seen starting, and had ended when it was judged
};

struct EdrVerdict {
    int score = 0;                 // Composite Anomaly Score 0..100
    Action action = Action::Learn;
    bool protectedProc = false;
    bool isAntiBackup = false;
    bool isInfoStealer = false;
    std::string key;               // machine-readable rule id
    Text title;
    Text reason;
    std::vector<std::string> evidence;
};

struct FileEvent {
    uint64_t timeMs = 0;
    std::string path;
    bool renamed = false;
    bool isBait = false;
    double entropy = 0.0;          // 0.0..8.0 bits/byte (computed on head bytes if readable)
    bool damaged = false;          // a known format (PDF, Office, picture) whose header is no longer that format
};

struct BurstVerdict {
    bool triggered = false;
    size_t filesInWindow = 0;
    size_t highEntropyFiles = 0;
    size_t renamedFiles = 0;
    bool ransomNoteSeen = false;
    bool baitTouched = false;
    Text title;
    Text reason;
    std::vector<std::string> evidence;
};

class BurstTracker {
public:
    /** Records a file event and evaluates whether a ransomware burst occurred in the last 5000ms. */
    BurstVerdict observe(const FileEvent& ev);
    void clear() { m_events.clear(); }

private:
    std::deque<FileEvent> m_events;
};

/** True for formats that are compressed by nature (photos, video, Office, archives): random-looking bytes are normal there. */
bool isCompressedFormat(const std::string& pathOrName);

/** Computes Shannon entropy (0.0 .. 8.0 bits/byte) of a byte buffer. */
double shannonEntropy(const uint8_t* data, size_t len);
double shannonEntropy(const std::string& text);

/** True if filename matches well-known ransomware note patterns (e.g. README_DECRYPT.txt). */
bool isRansomNoteName(const std::string& pathOrName);

/** True if filename ends with a common ransomware-appended extension (.locked, .crypted, .enc, etc.). */
bool hasRansomExtension(const std::string& pathOrName);

/** Evaluates a process snapshot against the 14-day EWMA baseline using the Composite Anomaly Score. */
EdrVerdict evaluateProcess(const ProcessSnapshot& proc, const EwmaBaseline& base, uint64_t nowEpochSec);

/** Updates the local 14-day EWMA baseline for a benign/low-score process (caps at 2000 apps). */
void updateBaseline(EwmaBaseline& base, const ProcessSnapshot& proc, int observedScore, uint64_t nowEpochSec);

}  // namespace horus::edr
