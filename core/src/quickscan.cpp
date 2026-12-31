// The quick file scan (see horus/quickscan.h).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/quickscan.h"

#include <algorithm>
#include <deque>
#include <fstream>
#include <set>

namespace horus::av {
namespace fs = std::filesystem;

static std::string u8name(const fs::path& p) {
    const auto s = p.filename().u8string();
    return std::string(s.begin(), s.end());
}

ScanResult quickScan(const std::vector<fs::path>& roots, const intel::Pack& pack, const ScanHooks& os, const ScanLimits& lim) {
    ScanResult r;
    r.listLoaded = !pack.malwareSha256.empty() || !pack.malwareShort.empty();
    const auto until = std::chrono::steady_clock::now() + lim.maxTime;
    std::deque<std::pair<fs::path, int>> todo;   // nearest folders first, so a limit leaves out the deepest ones
    std::set<fs::path> seen;
    std::error_code ec;
    for (const auto& d : roots) if (!d.empty() && fs::is_directory(d, ec) && seen.insert(d.lexically_normal()).second) todo.push_back({d, 0});

    while (!todo.empty()) {
        const auto [dir, depth] = todo.front();
        todo.pop_front();
        fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end;
        if (ec) { r.partial = true; ec.clear(); continue; }
        for (; it != end; it.increment(ec)) {
            if (ec) { r.partial = true; ec.clear(); break; }
            if (r.scanned >= lim.maxFiles || std::chrono::steady_clock::now() >= until) { r.partial = true; return r; }
            const fs::path p = it->path();
            std::error_code fe;
            const auto st = it->symlink_status(fe);
            if (fe) { ++r.skipped; continue; }
            if (fs::is_directory(st)) {   // links are not followed
                if (depth < lim.maxDepth) { if (seen.insert(p.lexically_normal()).second) todo.push_back({p, depth + 1}); }
                else r.partial = true;
                continue;
            }
            if (!fs::is_regular_file(st)) continue;
            const auto size = fs::file_size(p, fe);
            if (fe) { ++r.skipped; continue; }
            if (size == 0) continue;
            if (size > lim.maxSize || (os.leave && os.leave(p))) { ++r.skipped; continue; }
            // the list first, for every file: how ordinary a file looks says nothing about whether it is known malware
            const std::string sha = os.hash(p);
            std::string head;
            {
                std::ifstream in(p, std::ios::binary);
                head.resize(static_cast<size_t>(std::min<uintmax_t>(size, 1024 * 1024)));
                if (in) in.read(head.data(), static_cast<std::streamsize>(head.size()));
                head.resize(in ? static_cast<size_t>(in.gcount()) : static_cast<size_t>(std::max<std::streamsize>(in.gcount(), 0)));
            }
            if (sha.empty() || head.empty()) { ++r.skipped; continue; }
            ++r.scanned;
            const bool known = pack.knownMalware(sha);
            const bool web = os.fromWeb && os.fromWeb(p);
            const std::string name = u8name(p);
            Verdict v = analyze(name, head, false, known, web);
            // the signature is asked for only when it can change the answer (it is the slow part)
            if (!known && v.score >= 30 && v.isPe && os.signedOk && os.signedOk(p)) v = analyze(name, head, true, known, web);
            if (known || v.score >= 30) r.hits.push_back({p, known, v});
        }
        if (ec) { r.partial = true; ec.clear(); }
    }
    std::stable_sort(r.hits.begin(), r.hits.end(), [](const ScanHit& a, const ScanHit& b) { return a.verdict.score > b.verdict.score; });
    return r;
}

}  // namespace horus::av
