// Training side of the file model: turns one line of EMBER2024 (what was measured in a file) or a real file into the same numbers
// the app uses, through the app's own code. Built as a library for ml/*.py; not part of the product.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/filemodel.h"
#include "horus/pefacts.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstring>
#include <map>

using nlohmann::json;
namespace pe = horus::pe;

static double num(const json& j, const char* k) { const auto it = j.find(k); return it == j.end() || !it->is_number() ? 0 : it->get<double>(); }

static bool fromJson(const json& r, pe::Facts& o) {
    const auto& h = r.at("header");
    if (h.empty() || !h.contains("coff")) return false;
    o.size = r["general"]["size"].get<uint64_t>();
    o.entropy = r["general"]["entropy"].get<double>();
    for (size_t i = 0; i < 256; ++i) { o.bytes[i] = r["histogram"][i].get<uint32_t>(); o.byteEntropy[i] = r["byteentropy"][i].get<uint32_t>(); }
    const auto& s = r["strings"];
    o.strings = s["numstrings"].get<uint32_t>(); o.stringLength = num(s, "avlength"); o.stringEntropy = num(s, "entropy");
    o.printables = static_cast<uint64_t>(num(s, "printables"));
    for (size_t i = 0; i < 96; ++i) o.stringChars[i] = static_cast<uint32_t>(s["printabledist"][i].get<double>());
    for (const auto& w : pe::wordNames()) o.words.push_back(static_cast<uint32_t>(num(s["string_counts"], w.c_str())));

    static const std::map<std::string, double> machines = {{"IMAGE_FILE_MACHINE_I386", 1}, {"IMAGE_FILE_MACHINE_AMD64", 2}, {"IMAGE_FILE_MACHINE_ARM64", 3}, {"IMAGE_FILE_MACHINE_ARMNT", 4}};
    static const std::map<std::string, double> systems = {{"NATIVE", 1}, {"WINDOWS_GUI", 2}, {"WINDOWS_CUI", 3}, {"OS2_CUI", 5}, {"POSIX_CUI", 7}, {"NATIVE_WINDOWS", 8},
        {"WINDOWS_CE_GUI", 9}, {"EFI_APPLICATION", 10}, {"EFI_BOOT_SERVICE_DRIVER", 11}, {"EFI_RUNTIME_DRIVER", 12}, {"EFI_ROM", 13}, {"XBOX", 14}, {"WINDOWS_BOOT_APPLICATION", 16}};
    auto find = [](const auto& m, const std::string& k) { const auto it = m.find(k); return it == m.end() ? 0.0 : it->second; };
    const auto &c = h["coff"], &p = h["optional"], &d = h["dos"];
    const std::string sub = p["subsystem"].get<std::string>();
    o.header = {num(c, "timestamp") ? 0.0 : 1.0, num(c, "number_of_sections"), num(c, "number_of_symbols"), num(c, "sizeof_optional_header"), num(c, "pointer_to_symbol_table"),
                find(machines, c["machine"].get<std::string>()), find(systems, sub.size() > 16 ? sub.substr(16) : sub),
                num(p, "major_image_version"), num(p, "minor_image_version"), num(p, "major_linker_version"), num(p, "minor_linker_version"),
                num(p, "major_operating_system_version"), num(p, "minor_operating_system_version"), num(p, "major_subsystem_version"), num(p, "minor_subsystem_version"),
                num(p, "sizeof_code"), num(p, "sizeof_headers"), num(p, "sizeof_image"), num(p, "sizeof_initialized_data"), num(p, "sizeof_uninitialized_data"),
                num(p, "sizeof_stack_reserve"), num(p, "sizeof_stack_commit"), num(p, "sizeof_heap_reserve"), num(p, "address_of_entrypoint"), num(p, "base_of_code"),
                num(p, "section_alignment"), num(p, "checksum") ? 1.0 : 0.0};
    auto flag = [&](const json& list, const char* n) { o.header.push_back(std::find(list.begin(), list.end(), n) != list.end()); };
    for (const char* n : {"RELOCS_STRIPPED", "EXECUTABLE_IMAGE", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED", "AGGRESIVE_WS_TRIM", "LARGE_ADDRESS_AWARE", "16BIT_MACHINE", "BYTES_REVERSED_LO",
                          "32BIT_MACHINE", "DEBUG_STRIPPED", "REMOVABLE_RUN_FROM_SWAP", "NET_RUN_FROM_SWAP", "SYSTEM", "DLL", "UP_SYSTEM_ONLY", "BYTES_REVERSED_HI"}) flag(c["characteristics"], n);
    for (const char* n : {"HIGH_ENTROPY_VA", "DYNAMIC_BASE", "FORCE_INTEGRITY", "NX_COMPAT", "NO_ISOLATION", "NO_SEH", "NO_BIND", "APPCONTAINER", "WDM_DRIVER", "GUARD_CF", "TERMINAL_SERVER_AWARE"}) flag(p["dll_characteristics"], n);
    for (const char* n : {"e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc", "e_ss", "e_sp", "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo", "e_lfanew"}) o.header.push_back(num(d, n));

    const auto& sec = r["section"];
    o.entry = sec["entry"].get<std::string>();
    auto ascii = [](std::string x) { x.erase(std::remove_if(x.begin(), x.end(), [](char ch) { return static_cast<unsigned char>(ch) >= 0x80; }), x.end()); return x; };
    o.entry = ascii(o.entry);
    static const std::map<std::string, uint32_t> bits = {{"CNT_CODE", 0x20}, {"CNT_INITIALIZED_DATA", 0x40}, {"CNT_UNINITIALIZED_DATA", 0x80}, {"MEM_DISCARDABLE", 0x02000000},
        {"MEM_SHARED", 0x10000000}, {"MEM_EXECUTE", 0x20000000}, {"MEM_READ", 0x40000000}, {"MEM_WRITE", 0x80000000}};
    for (const auto& x : sec["sections"]) {
        pe::Section q{ascii(x["name"].get<std::string>()), x["size"].get<uint32_t>(), x["vsize"].get<uint32_t>(), 0, x["entropy"].get<double>()};
        for (const auto& b : x["props"]) if (const auto it = bits.find(b.get<std::string>()); it != bits.end()) q.flags |= it->second;
        o.sections.push_back(q);
    }
    o.overlay = static_cast<uint64_t>(num(sec["overlay"], "size")); o.overlayEntropy = num(sec["overlay"], "entropy");
    for (const auto& [lib, list] : r["imports"].items()) o.imports.emplace_back(lib, list.get<std::vector<std::string>>());
    for (const auto& e : r["exports"]) {
        const std::string x = e.get<std::string>();
        if (x.rfind("ordinal", 0) == 0 && x.size() > 7 && std::all_of(x.begin() + 7, x.end(), [](char ch) { return ch >= '0' && ch <= '9'; })) continue;
        o.exports.push_back(x);
    }
    const auto& dirs = r["datadirectories"];
    uint64_t sign = 0;
    for (size_t i = 1; i < dirs.size() && i <= 15; ++i) {
        if (i - 1 == 4) { sign = dirs[i]["size"].get<uint64_t>(); continue; }
        o.directories[i - 1] = {dirs[i]["size"].get<uint32_t>(), dirs[i]["virtual_address"].get<uint32_t>()};
    }
    pe::hideSignature(o, sign);
    for (const auto& x : r["richheader"]) o.rich.push_back(x.get<uint32_t>());
    return true;
}

static int give(const pe::Facts& f, float* out) {
    const auto v = pe::features(f);
    if (v.size() != pe::featureCount()) return -1;
    std::memcpy(out, v.data(), v.size() * sizeof(float));
    return 1;
}

static pe::Model model;

extern "C" {
int horus_load(const char* p, size_t n) { return model.load(std::string(p, n)); }
double horus_score(const float* x) { return model.score(std::vector<float>(x, x + pe::featureCount())); }
int horus_count() { return static_cast<int>(pe::featureCount()); }
int horus_file(const char* p, size_t n, float* out) { pe::Facts f; return pe::read(std::string(p, n), f) ? give(f, out) : 0; }
/** The whole judgement of a real file: out = {score, kind, suspicious level, danger level}. */
int horus_judge(const char* p, size_t n, double* out) {
    pe::Facts f;
    if (!pe::read(std::string(p, n), f)) return 0;
    const auto k = pe::kindOf(f);
    out[0] = model.score(pe::features(f)); out[1] = static_cast<double>(k); out[2] = model.suspicious(k); out[3] = model.danger(k);
    return 1;
}
/** label, unsigned?, Windows kind are read beside the numbers: meta = {label, number of signatures, kind} */
int horus_line(const char* p, size_t n, float* out, double* meta) {
    try {
        const json r = json::parse(p, p + n);
        if (!r.contains("header") || r["header"].empty()) return 0;
        pe::Facts f;
        if (!fromJson(r, f)) return 0;
        meta[0] = r.contains("label") && r["label"].is_number() ? r["label"].get<double>() : -1;
        meta[1] = r.contains("authenticode") && !r["authenticode"].empty() ? num(r["authenticode"], "num_certs") : 0;
        meta[2] = static_cast<double>(pe::kindOf(f));
        return give(f, out);
    } catch (const std::exception&) { return -1; }
}
}
