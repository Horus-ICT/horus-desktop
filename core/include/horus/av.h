// Horus Shield AV Heuristics, Format-Aware Validation (FAV), and Quarantine Vault helpers (portable core).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace horus::av {

struct Verdict {
    int score = 0;               // 0..100 risk score
    std::string level = "clean"; // "clean", "suspicious", "danger"
    double entropy = 0.0;        // Shannon entropy (0.0..8.0 bits/byte)
    bool isPe = false;
    bool doubleExt = false;
    bool formatCorrupt = false;  // FAV: known document/media extension whose magic header is damaged
    std::vector<std::string> reasons;
};

/** Shannon entropy in bits/byte (0.0..8.0). Packed/encrypted binaries typically exceed 7.2. */
double shannonEntropy(const std::string& bytes);

/**
 * Format-Aware Validation (FAV): returns true if the file's magic header matches its extension,
 * or if the extension is not a tracked structured format. Returns false if a PDF/DOCX/XLSX/PPTX/ZIP/JPG/PNG
 * has corrupted/encrypted magic bytes (catches intermittent & low-entropy ransomware).
 */
bool formatIntact(const std::string& filename, const std::string& bytes);

/** True if the filename uses a deceptive double extension like invoice.pdf.exe or photo.jpg.vbs. */
bool hasDoubleExtension(const std::string& filename);

/**
 * Multi-layer offline heuristic analysis of one file's bytes + metadata (never executes anything).
 * Combines known malware SHA-256, Authenticode status, PE entropy, injection API strings,
 * suspicious script patterns, double extensions, Mark-of-the-Web, and FAV format integrity.
 * [modelJudges]: the file model (filemodel.h) judges the program's insides, so the coarse signs it replaces (packed code, two
 * injection calls) are left out: on 54,000 files they found 32% of malware and called 3.4% of ordinary programs suspicious.
 */
Verdict analyze(const std::string& filename, const std::string& bytes, bool signedOk, bool knownMalware, bool fromWeb, bool modelJudges = false);

/**
 * Symmetric XOR stream transform for Horus Quarantine Vault (.hqv) files.
 * Prevents quarantined payloads from executing on disk while allowing exact byte-for-byte restore.
 */
std::string vaultTransform(const std::string& data, const std::string& keyHex);

}  // namespace horus::av
