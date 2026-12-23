// Horus Shield Local Adaptive Behavioral Engine & Zero-Day Process Lineage Evaluator (portable core).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <cstdint>
#include <set>
#include <string>

namespace horus::behavior {

struct ProcessEvent {
    uint32_t pid = 0;
    uint32_t parentPid = 0;
    std::string name;       // e.g. "powershell.exe"
    std::string parentName; // e.g. "winword.exe"
    std::string path;       // full path if available
};

struct Baseline {
    std::set<std::string> knownApps;  // normalized lowercase exe paths/names observed in normal use
    std::set<std::string> knownPairs; // normalized "parent->child" pairs
};

struct Verdict {
    int score = 0;          // 0..100
    bool shouldFreeze = false;
    bool protectedProc = false;
    std::string reason;
};

/** True for critical Windows OS or Horus processes that must NEVER be suspended/terminated. */
bool isProtectedSystemProcess(const std::string& exeName);

/** Evaluates a process's parent->child lineage, execution path, and novelty against the local user baseline. */
Verdict evaluate(const ProcessEvent& ev, const Baseline& base);

/** Records a benign process into the local-only behavioral baseline. */
void learn(Baseline& base, const ProcessEvent& ev);

}  // namespace horus::behavior
