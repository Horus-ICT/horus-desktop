// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/intel.h"

#include <nlohmann/json.hpp>
#include <stdexcept>

namespace horus::intel {

const char* const kModulus =
    "m7EzVTWSees5FaYnwPvpC0eAz0Rebm/zrxKy1IEVxqgYkXE+CYn59P6Oa+cjvRuwVTIgpReazDskMU9eaHIwuhP1LcPVR74LRkMOMyF1zUWKVDaB6aY4vRFfem4cWxYABecMbx5ox6jO"
    "7W/wx25WRwArKJxNfrbUctf18DAwxCbJcHOpuhC6ytAv4cwzq4F7cobkaaLDEcxT2Ot9dkpa1FUSXv31KRO4IdPYTo/zG2J+cOGjaGOS+6EIOGnx4wYtLj8cznil90bqwsrN4bmIB1Yh"
    "gapUC46JBH2dyw3fo8vH8yhXM3Xi/Lyyh0OzVf8YfjPS/0sBptuO6teUh42NG8iyakTxjs5uB2lontMi2jJy44rM3tq9bIXhPeGOC7TgcYMezPnnJUaRg7FofhgAov9/4BYwpVFBB1Rc"
    "Lz7IJSnKg/j8tP+VuBZaadLDNKfVl8u+4nVyDCxL49DVtEzGguPk7I8Lyo422isHx3aUnZOeHWlDv0/3STNtZT+wDh8f";
const char* const kExponent = "AQAB";

const char* const kBases[2] = {
    "https://github.com/Horus-ICT/horus-intel/releases/download/intel/",
    "https://github.com/medhatsaif010/horus-intel/releases/download/intel/",
};

bool allowedHost(const std::string& hostIn) {
    const std::string h = lower(hostIn);
    return h == "github.com" || h == "objects.githubusercontent.com" || h == "release-assets.githubusercontent.com";
}

std::string base64Decode(const std::string& in) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::string out;
    int bits = 0, acc = 0;
    bool pad = false;
    for (char c : in) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        if (c == '=') { pad = true; continue; }
        const int v = val(c);
        if (v < 0 || pad) throw std::invalid_argument("bad base64");
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back(static_cast<char>((acc >> bits) & 0xFF)); }
    }
    return out;
}

bool newerOrSame(const std::string& cand, const std::string& cur) { return cur.empty() || (!cand.empty() && cand >= cur); }

Pack parse(const std::string& text) {
    const auto j = nlohmann::json::parse(text);
    if (j.value("schema", 0) != 1) throw std::runtime_error("unknown intel schema");
    Pack p;
    p.generatedAt = j.value("generatedAt", std::string());
    if (j.contains("malware") && j["malware"].contains("sha256"))
        for (const auto& h : j["malware"]["sha256"])
            if (h.is_string()) p.malwareSha256.insert(lower(h.get<std::string>()));
    if (j.contains("drivers") && j["drivers"].is_array())
        for (const auto& d : j["drivers"])
            if (d.contains("sha256") && d["sha256"].is_string())
                p.drivers[lower(d["sha256"].get<std::string>())] = {d.value("name", std::string()), d.value("category", std::string())};
    p.loaded = true;
    return p;
}

std::vector<Finding> checkKnownMalware(const std::vector<Autostart>& items, const Pack& pack) {
    std::vector<Finding> out;
    if (!pack.loaded) return out;
    for (const auto& it : items) {
        const std::string h = lower(it.file.sha256);
        if (h.empty() || !pack.malwareSha256.count(h)) continue;
        Finding f;
        f.key = "known-malware:" + h;
        f.sev = Sev::Crit;
        f.ioc = true;
        f.title = "ملف معروف إنه برنامج ضار بيشتغل مع الجهاز: «" + it.name + "»";
        f.why = "البصمة (SHA-256) بتاعة الملف ده موجودة في قوايم البرامج الضارة اللي حورس بيجمعها (MalwareBazaar وThreatFox وغيرهم).";
        f.todo = "ماتفتحش أي حساب مهم من الجهاز ده لحد ما يتنضف. اعمل فحص كامل من أمن Windows، وغيّر باسورداتك من جهاز تاني، واطلب متخصص لو الملف رجع.";
        f.evidence = {"Name: " + it.name, "Where: " + it.where, "Path: " + it.file.path, "SHA256: " + h, "Intel: " + pack.generatedAt};
        f.attack = {"T1204"};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::intel
