// See horus/filelook.h.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/filelook.h"

#include "horus/pefacts.h"
#include "horus/zip.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

namespace horus::av {
namespace {

std::string hexOf(const std::string& bytes) {
    std::string out;
    for (const uint8_t b : intel::sha256(bytes)) { char t[3]; std::snprintf(t, sizeof t, "%02x", b); out += t; }
    return out;
}

/** Files that run when opened: a locked ZIP that holds one is told apart from a locked ZIP of papers. */
bool runs(const std::string& name) {
    static const char* kinds[] = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".lnk", ".dll", ".jar"};
    std::string low = name;
    for (char& c : low) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return std::any_of(std::begin(kinds), std::end(kinds), [&](const char* k) { const size_t n = std::strlen(k); return low.size() >= n && low.compare(low.size() - n, n, k) == 0; });
}

/** The signs, then the model. [bytes] is the whole file when it is a program the model can judge, else its beginning. */
Verdict judge(const std::string& name, const std::string& bytes, bool whole, size_t head, bool known, bool web, const FileHooks& os,
              const std::function<bool()>& isSigned, double& model) {
    model = -1;
    const bool program = bytes.size() >= 64 && bytes[0] == 'M' && bytes[1] == 'Z';
    const bool ask = program && whole && !known && os.model && os.model->ready();
    pe::Facts facts;
    const bool judged = ask && pe::read(bytes, facts);
    const std::string part = bytes.size() > head ? bytes.substr(0, head) : std::string();
    const std::string& seen = part.empty() ? bytes : part;
    Verdict v = analyze(name, seen, false, known, web, judged);
    if (judged) {
        model = os.model->score(pe::features(facts));
        if (model >= os.model->danger(pe::kindOf(facts))) { v.score = std::max(v.score, 75); v.level = "danger"; v.reasons.push_back("file-model-malware"); }
        else if (model >= os.model->suspicious(pe::kindOf(facts))) { v.score = std::max(v.score, 40); if (v.level == "clean") v.level = "suspicious"; v.reasons.push_back("file-model-suspicious"); }
    }
    // the signature is asked for only when it can change the answer (it is the slow part)
    if (!known && v.score >= 30 && v.isPe && isSigned()) { v = analyze(name, seen, true, known, web, judged); model = -1; }
    return v;
}

struct Looker {
    const intel::Pack& pack;
    const FileHooks& os;
    const LookLimits& lim;
    bool web;
    FileLook& out;
    uint64_t unpacked = 0;
    int seen = 0;

    /** Keeps the worst verdict; a listed file outranks any sign. */
    void offer(const Verdict& v, bool known, const std::string& inside, double model = -1) {
        if (known < out.known) return;
        if (known == out.known && (v.score < out.verdict.score || (v.score == out.verdict.score && (inside.empty() || !out.inside.empty())))) return;
        const Verdict whole = out.verdict;
        out.verdict = v;
        out.verdict.isPe = whole.isPe;
        out.known = known;
        out.inside = inside;
        out.model = model;
    }

    void archive(std::istream& in, const std::string& prefix, int layer) {
        std::vector<zip::Entry> files;
        if (!zip::list(in, files)) { ++out.insideMissed; return; }
        bool lockedProgram = false;
        for (const auto& e : files) {
            if (e.locked) { out.locked = true; lockedProgram = lockedProgram || runs(e.name); continue; }
            std::string data;
            if (++seen > lim.inside || unpacked + e.size > lim.insideAll || !zip::read(in, e, lim.insideOne, data)) { ++out.insideMissed; continue; }
            unpacked += data.size();
            ++out.insideChecked;
            if (data.empty()) continue;
            const size_t slash = e.name.find_last_of("/\\");
            const std::string leaf = slash == std::string::npos ? e.name : e.name.substr(slash + 1), where = prefix + e.name;
            const bool known = pack.knownMalware(hexOf(data));
            double model = -1;
            const Verdict v = judge(leaf, data, true, lim.head, known, web, os, [&] { return os.signedBytes && os.signedBytes(data); }, model);
            offer(v, known, where, model);
            if (zip::isZip(data)) {
                if (layer + 1 < lim.layers) { std::istringstream deeper(data); archive(deeper, where + " > ", layer + 1); }
                else ++out.insideMissed;
            }
        }
        if (lockedProgram) {
            // the password keeps every checker out, and the message that brings the file carries it: a usual way in for malware
            Verdict v;
            v.score = web ? 40 : 30;
            v.level = "suspicious";
            v.reasons = {"locked-zip-with-program"};
            offer(v, false, "");
        }
    }
};

}  // namespace

FileLook lookAt(const std::filesystem::path& file, const std::string& name, const intel::Pack& pack, const FileHooks& os, const LookLimits& lim) {
    FileLook r;
    r.sha256 = os.hash ? os.hash(file) : std::string();
    std::ifstream in(file, std::ios::binary);
    std::string head(lim.head, '\0');
    if (in) in.read(head.data(), static_cast<std::streamsize>(head.size()));
    head.resize(static_cast<size_t>(std::max<std::streamsize>(in.gcount(), 0)));
    if (r.sha256.empty() || head.empty()) return r;
    r.read = true;
    r.known = pack.knownMalware(r.sha256);
    const bool web = os.fromWeb && os.fromWeb(file);
    // a program is read whole for the model; anything else is judged by its beginning
    bool whole = head.size() < lim.head;
    if (!whole && head[0] == 'M' && head[1] == 'Z' && !r.known && os.model && os.model->ready()) {
        std::error_code ec;
        const auto size = std::filesystem::file_size(file, ec);
        if (!ec && size <= lim.model) {
            const size_t had = head.size();
            head.resize(static_cast<size_t>(size));
            in.clear();
            in.read(head.data() + had, static_cast<std::streamsize>(head.size() - had));
            whole = had + static_cast<size_t>(std::max<std::streamsize>(in.gcount(), 0)) == head.size();
            if (!whole) head.resize(had);
        } else r.modelSkipped = true;
    }
    r.verdict = judge(name, head, whole, lim.head, r.known, web, os, [&] { return os.signedOk && os.signedOk(file); }, r.model);
    if (zip::isZip(head) && !r.known) { r.zip = true; Looker{pack, os, lim, web, r}.archive(in, "", 0); }
    return r;
}

}  // namespace horus::av
