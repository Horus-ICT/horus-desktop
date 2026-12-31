// The quarantine folder (see horus/quarantine.h). vault.json lists the entries; each file is <id>.hqv.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/quarantine.h"
#include "horus/av.h"
#include "horus/intel.h"

#include <nlohmann/json.hpp>

#include <fstream>
#include <sstream>

namespace horus::quarantine {
namespace fs = std::filesystem;
using nlohmann::json;
namespace {

std::string u8(const fs::path& p) { const auto s = p.u8string(); return std::string(s.begin(), s.end()); }
fs::path fromU8(const std::string& s) { return fs::path(std::u8string(s.begin(), s.end())); }

bool read(const fs::path& p, std::string& out) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    std::ostringstream s;
    s << f.rdbuf();
    if (f.bad()) return false;
    out = s.str();
    std::error_code ec;
    const auto size = fs::file_size(p, ec);
    return !ec && size == out.size();
}
/** Writes next to the target and reads it back before it takes its name. False: nothing was left behind. */
bool write(const fs::path& p, const std::string& data) {
    fs::path tmp = p;
    tmp += ".tmp";
    std::error_code ec;
    {
        std::ofstream o(tmp, std::ios::binary | std::ios::trunc);
        o.write(data.data(), static_cast<std::streamsize>(data.size()));
        o.close();
        if (!o) { fs::remove(tmp, ec); return false; }
    }
    std::string back;
    if (!read(tmp, back) || back != data) { fs::remove(tmp, ec); return false; }
    fs::rename(tmp, p, ec);
    if (ec) { std::error_code e2; fs::remove(tmp, e2); return false; }
    return true;
}
std::string hash(const std::string& data) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (uint8_t b : intel::sha256(data)) { out += hex[b >> 4]; out += hex[b & 15]; }
    return out;
}
bool goodId(const std::string& id) {
    if (id.empty() || id.size() > 64) return false;
    for (char c : id) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-')) return false;
    return true;
}
json entries(const fs::path& dir) {
    std::error_code ec;
    const fs::path p = dir / "vault.json";
    if (!fs::exists(p, ec)) return json::array();
    std::string raw;
    if (read(p, raw)) {
        json j = json::parse(raw, nullptr, false);
        if (j.is_array()) return j;
    }
    // a damaged list is kept beside the new one, so nothing it knew is lost
    for (int i = 1; i < 1000; ++i) {
        const fs::path keep = dir / ("vault.damaged" + std::to_string(i) + ".json");
        if (!fs::exists(keep, ec)) { fs::rename(p, keep, ec); break; }
    }
    return json::array();
}
bool save(const fs::path& dir, const json& j) { return write(dir / "vault.json", j.dump()); }
json without(const json& all, const std::string& id) {
    json keep = json::array();
    for (const auto& e : all) if (!e.is_object() || e.value("id", std::string()) != id) keep.push_back(e);
    return keep;
}
const json* find(const json& all, const std::string& id) {
    for (const auto& e : all) if (e.is_object() && e.value("id", std::string()) == id) return &e;
    return nullptr;
}
Result no(const std::string& id, const char* why) { Result r; r.id = id; r.why = why; return r; }

}  // namespace

Result put(const fs::path& dir, const fs::path& file, const std::string& zone, const std::string& wanted) {
    std::error_code ec;
    if (!goodId(wanted)) return no(wanted, "bad id");
    if (!fs::is_regular_file(fs::symlink_status(file, ec)) || ec) return no(wanted, "no such file");
    const auto size = fs::file_size(file, ec);
    if (ec || size > kMaxSize) return no(wanted, "the file is too big");
    std::string plain;
    if (!read(file, plain)) return no(wanted, "cannot read the file");
    fs::create_directories(dir, ec);
    std::string id = wanted;
    for (int i = 2; fs::exists(dir / (id + ".hqv"), ec); ++i) id = wanted + "_" + std::to_string(i);
    const std::string key = "horus_vault_" + id;
    const fs::path held = dir / (id + ".hqv");
    if (!write(held, av::vaultTransform(plain, key))) return no(id, "cannot write the copy");
    const json before = entries(dir);
    json now = before;
    now.push_back({{"id", id}, {"origPath", u8(fs::absolute(file, ec))}, {"key", key}, {"sha256", hash(plain)}, {"zone", zone}});
    if (!save(dir, now)) { fs::remove(held, ec); return no(id, "cannot write the list"); }
    // only now, with a copy that was read back and an entry that can bring it home
    if (!fs::remove(file, ec) || ec) {
        save(dir, before);
        std::error_code e2;
        fs::remove(held, e2);
        return no(id, "cannot remove the file (in use, or administrator needed)");
    }
    Result r;
    r.ok = true;
    r.id = id;
    return r;
}

Result restore(const fs::path& dir, const std::string& id, const fs::path& fallback) {
    if (!goodId(id)) return no(id, "bad id");
    const json all = entries(dir);
    const json* e = find(all, id);
    if (!e) return no(id, "no such entry");
    const fs::path held = dir / (id + ".hqv");
    std::string locked;
    if (!read(held, locked)) return no(id, "cannot read the copy");
    const std::string plain = av::vaultTransform(locked, e->value("key", std::string()));
    const std::string sha = e->value("sha256", std::string());   // entries from before v1.3 have none
    if (!sha.empty() && hash(plain) != sha) return no(id, "the copy is damaged");
    std::error_code ec;
    fs::path to = fromU8(e->value("origPath", std::string()));
    if (!to.has_filename()) to = fallback / (id + ".bin");
    if (!fs::is_directory(to.parent_path(), ec)) {
        fs::create_directories(fallback, ec);
        to = fallback / to.filename();
    }
    const fs::path stem = to.stem(), ext = to.extension(), folder = to.parent_path();
    for (int i = 1; fs::exists(fs::symlink_status(to, ec)); ++i) {
        if (i > 999) return no(id, "a file with this name is there already");
        fs::path name = stem;
        name += " (" + std::to_string(i) + ")";
        name += ext;
        to = folder / name;
    }
    if (!write(to, plain)) return no(id, "cannot write the file back");
    Result r;
    r.ok = true;
    r.id = id;
    r.path = to;
    r.zone = e->value("zone", std::string());
    if (save(dir, without(all, id))) fs::remove(held, ec);
    return r;
}

Result erase(const fs::path& dir, const std::string& id) {
    if (!goodId(id)) return no(id, "bad id");
    const json all = entries(dir);
    if (!find(all, id)) return no(id, "no such entry");
    std::error_code ec;
    const fs::path held = dir / (id + ".hqv");
    fs::remove(held, ec);
    if (ec) return no(id, "cannot delete the copy");
    if (!save(dir, without(all, id))) return no(id, "cannot write the list");
    Result r;
    r.ok = true;
    r.id = id;
    return r;
}

}  // namespace horus::quarantine
