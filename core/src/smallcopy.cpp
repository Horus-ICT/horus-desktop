// The small copy (see horus/smallcopy.h). manifest.json lists the files; each version is <id>.hrv.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/smallcopy.h"
#include "horus/av.h"
#include "horus/intel.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstring>
#include <deque>
#include <fstream>
#include <map>
#include <sstream>

namespace horus::smallcopy {
namespace fs = std::filesystem;
using nlohmann::json;
namespace {

const std::string kKey = "horus_rollback_vault_v1";   // as before 1.4.2, so older copies still open

struct Version { std::string id, time, sha; uint64_t size = 0; };
struct File { std::string path, rel; std::vector<Version> versions; };   // oldest first

std::string u8(const fs::path& p) { const auto s = p.generic_u8string(); return std::string(s.begin(), s.end()); }
fs::path fromU8(const std::string& s) { return fs::path(std::u8string(s.begin(), s.end())); }
std::string hex(const std::string& d) {
    std::string o;
    for (const uint8_t b : horus::intel::sha256(d)) { const char* h = "0123456789abcdef"; o += h[b >> 4]; o += h[b & 15]; }
    return o;
}
bool read(const fs::path& p, std::string& out) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    std::ostringstream s;
    s << f.rdbuf();
    out = s.str();
    std::error_code ec;
    const auto size = fs::file_size(p, ec);
    return !ec && size == out.size();
}
/** Written beside the target and read back before it takes its name. */
bool write(const fs::path& p, const std::string& data) {
    fs::path tmp = p;
    tmp += ".tmp";
    std::error_code ec;
    { std::ofstream o(tmp, std::ios::binary | std::ios::trunc); o.write(data.data(), static_cast<std::streamsize>(data.size())); }
    std::string back;
    if (read(tmp, back) && back == data) fs::rename(tmp, p, ec);
    else ec = std::make_error_code(std::errc::io_error);
    if (ec) { std::error_code x; fs::remove(tmp, x); return false; }
    return true;
}
bool goodId(const std::string& id) {
    return !id.empty() && id.size() < 80 && std::all_of(id.begin(), id.end(), [](unsigned char c) { return std::isalnum(c) || c == '_'; });
}
/** False: there is a list, but it cannot be read. */
bool load(const fs::path& vault, std::vector<File>& out) {
    const fs::path p = vault / "manifest.json";
    std::error_code ec;
    if (!fs::exists(p, ec)) return !ec;
    std::string raw;
    if (!read(p, raw)) return false;
    try {
        const json j = json::parse(raw);
        if (j.is_array()) {   // before 1.4.2: one version of each file, no folders
            for (const auto& e : j) {
                const std::string id = e.value("id", std::string()), name = e.value("name", std::string());
                if (goodId(id) && !name.empty()) out.push_back({u8(fromU8(e.value("origPath", name))), name, {{id, "", "", 0}}});
            }
            return true;
        }
        for (const auto& e : j.at("files")) {
            File f{e.value("path", std::string()), e.value("rel", std::string()), {}};
            for (const auto& v : e.at("versions")) {
                Version x{v.value("id", std::string()), v.value("time", std::string()), v.value("sha256", std::string()), v.value("size", uint64_t{0})};
                if (goodId(x.id)) f.versions.push_back(x);
            }
            if (!f.rel.empty() && !f.versions.empty()) out.push_back(f);
        }
        return true;
    } catch (...) { return false; }
}
bool store(const fs::path& vault, const std::vector<File>& files) {
    json j = {{"v", 2}, {"files", json::array()}};
    for (const auto& f : files) {
        json vs = json::array();
        for (const auto& v : f.versions) vs.push_back({{"id", v.id}, {"time", v.time}, {"sha256", v.sha}, {"size", v.size}});
        j["files"].push_back({{"path", f.path}, {"rel", f.rel}, {"versions", vs}});
    }
    return write(vault / "manifest.json", j.dump(-1, ' ', false, json::error_handler_t::replace));
}
bool wanted(const fs::path& p) {
    std::string e = u8(p.extension());
    for (char& c : e) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (const char* x : {".pdf", ".docx", ".xlsx", ".pptx", ".txt", ".jpg", ".jpeg", ".png"}) if (e == x) return true;
    return false;
}
/** The list's own text as a path that cannot leave the folder it is put in. */
fs::path safeRel(const std::string& rel) {
    fs::path out;
    std::istringstream s(rel);
    for (std::string part; std::getline(s, part, '/');) {
        std::string c;
        for (char ch : part) if (static_cast<unsigned char>(ch) >= 32 && !std::strchr("\\:*?\"<>|", ch)) c += ch;
        while (!c.empty() && (c.back() == '.' || c.back() == ' ')) c.pop_back();
        if (!c.empty()) out /= fromU8(c);
    }
    return out.empty() ? fs::path("file") : out;
}
fs::path freeName(const fs::path& p) {
    std::error_code ec;
    fs::path q = p;
    for (int i = 2; fs::exists(q, ec); ++i) { q = p.parent_path() / p.stem(); q += " (" + std::to_string(i) + ")"; q += p.extension(); }
    return q;
}
}  // namespace

bool looksDamaged(const std::string& name, const std::string& bytes) {
    if (!horus::av::formatIntact(name, bytes)) return true;
    std::string l = name;
    for (char& c : l) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const bool text = l.size() > 4 && l.compare(l.size() - 4, 4, ".txt") == 0;
    return text && bytes.size() >= 256 && horus::av::shannonEntropy(bytes) > 6.4;   // writing in any language stays well under this
}

SaveResult save(const fs::path& vault, const std::vector<fs::path>& roots, const std::string& now,
                const std::function<bool(const fs::path&)>& skip, const Limits& lim) {
    SaveResult r;
    std::error_code ec;
    fs::create_directories(vault, ec);
    std::vector<File> files;
    if (!load(vault, files)) { r.why = "the list of the copy cannot be read; nothing was changed"; return r; }
    std::map<std::string, size_t> byPath;
    uint64_t total = 0;
    for (size_t i = 0; i < files.size(); ++i) {
        byPath[files[i].path] = i;
        for (auto& v : files[i].versions) {
            if (!v.size) { const auto s = fs::file_size(vault / (v.id + ".hrv"), ec); v.size = ec ? 0 : s; }
            total += v.size;
        }
    }
    std::string stamp;
    for (char c : now) if (std::isdigit(static_cast<unsigned char>(c))) stamp += c;
    int n = 0;
    std::vector<std::string> drop;   // removed only after the new list is safely written

    struct Dir { fs::path dir; std::string rel; int depth; };
    std::deque<Dir> todo;   // nearest folders first, so a limit leaves out the deepest ones
    for (const auto& root : roots) if (!root.empty() && fs::is_directory(root, ec)) todo.push_back({root, u8(root.filename()), 0});
    while (!todo.empty()) {
        const Dir d = todo.front();
        todo.pop_front();
        fs::directory_iterator it(d.dir, fs::directory_options::skip_permission_denied, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            const fs::path p = it->path();
            std::error_code fe;
            const auto st = it->symlink_status(fe);
            if (fe || (skip && skip(p))) continue;
            const std::string rel = d.rel + "/" + u8(p.filename());
            if (fs::is_directory(st)) { if (d.depth < lim.maxDepth) todo.push_back({p, rel, d.depth + 1}); else r.partial = true; continue; }
            if (!fs::is_regular_file(st) || !wanted(p)) continue;
            const auto size = fs::file_size(p, fe);
            if (fe || size == 0 || size > lim.maxSize) continue;
            std::string bytes;
            if (!read(p, bytes)) continue;
            if (looksDamaged(u8(p.filename()), bytes)) { ++r.damaged; continue; }
            const std::string path = u8(p), sha = hex(bytes);
            const auto known = byPath.find(path);
            if (known != byPath.end()) {
                auto& vs = files[known->second].versions;
                if (vs.back().sha.empty()) {   // saved before 1.4.2, without its fingerprint
                    std::string raw;
                    if (read(vault / (vs.back().id + ".hrv"), raw)) vs.back().sha = hex(horus::av::vaultTransform(raw, kKey + "_" + vs.back().id));
                }
                if (vs.back().sha == sha) continue;
            } else if (files.size() >= lim.maxFiles) { r.partial = true; continue; }
            if (total + size > lim.maxTotal) { r.partial = true; continue; }
            std::string id;
            do id = "c" + stamp + "_" + std::to_string(++n); while (fs::exists(vault / (id + ".hrv"), fe));
            if (!write(vault / (id + ".hrv"), horus::av::vaultTransform(bytes, kKey + "_" + id))) { r.partial = true; continue; }
            total += size;
            ++r.added;
            if (known == byPath.end()) { byPath[path] = files.size(); files.push_back({path, rel, {}}); }
            auto& f = files[byPath[path]];
            f.rel = rel;
            f.versions.push_back({id, now, sha, size});
            while (f.versions.size() > std::max<size_t>(lim.versions, 2)) {   // the oldest stays: it is the one from before any trouble
                drop.push_back(f.versions[1].id);
                total -= std::min(total, f.versions[1].size);
                f.versions.erase(f.versions.begin() + 1);
            }
        }
        ec.clear();
    }
    r.kept = static_cast<int>(files.size());
    if (!store(vault, files)) { r.why = "the list of the copy cannot be written"; return r; }
    for (const auto& id : drop) fs::remove(vault / (id + ".hrv"), ec);
    r.ok = r.kept > 0;
    return r;
}

RestoreResult restore(const fs::path& vault, const fs::path& out, const std::string& now) {
    RestoreResult r;
    std::vector<File> files;
    if (!load(vault, files) || files.empty()) return r;
    r.dir = freeName(out / fromU8(now));
    std::error_code ec;
    for (const auto& f : files) {
        for (size_t i = 0; i < f.versions.size(); ++i) {
            const auto& v = f.versions[i];
            const bool newest = i + 1 == f.versions.size();
            std::string raw;
            if (!read(vault / (v.id + ".hrv"), raw)) { ++r.failed; continue; }
            const std::string plain = horus::av::vaultTransform(raw, kKey + "_" + v.id);
            if (!v.sha.empty() && hex(plain) != v.sha) { ++r.failed; continue; }
            fs::path to = r.dir;
            if (!newest) to /= fs::path("Older copies") / safeRel(v.time.empty() ? std::string("First copy") : v.time);
            to = freeName(to / safeRel(f.rel));
            fs::create_directories(to.parent_path(), ec);
            if (!write(to, plain)) { ++r.failed; continue; }
            newest ? ++r.files : ++r.older;
        }
    }
    return r;
}

}  // namespace horus::smallcopy
