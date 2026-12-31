// See horus/dns.h.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/dns.h"

namespace horus::dns {
namespace {
bool ipv4(const std::string& s) {
    int parts = 0;
    for (size_t i = 0; i <= s.size();) {
        size_t j = i;
        int v = 0;
        while (j < s.size() && s[j] >= '0' && s[j] <= '9' && j - i < 4) v = v * 10 + (s[j++] - '0');
        if (j == i || j - i > 3 || v > 255 || ++parts > 4) return false;
        if (j == s.size()) return parts == 4;
        if (s[j] != '.') return false;
        i = j + 1;
    }
    return false;
}
}  // namespace

std::vector<std::string> preset(const std::string& name) {
    if (name == "family") return {"1.1.1.3", "1.0.0.3"};
    if (name == "security") return {"9.9.9.9", "149.112.112.112"};
    if (name == "adblock") return {"94.140.14.14", "94.140.15.15"};
    if (name == "adblock-family") return {"94.140.14.15", "94.140.15.16"};
    return {};
}

std::vector<std::string> parse(const std::string& nameServer) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : nameServer + ",") {
        if (c != ',' && c != ' ' && c != ';') { cur += c; continue; }
        if (ipv4(cur) && cur != "0.0.0.0") out.push_back(cur);
        cur.clear();
    }
    return out;
}

std::string join(const std::vector<std::string>& servers) {
    std::string s;
    for (const auto& x : servers) s += (s.empty() ? "" : ",") + x;
    return s;
}

bool isOurs(const std::vector<std::string>& servers) {
    for (const char* n : {"family", "security", "adblock", "adblock-family"}) if (servers == preset(n)) return true;
    return false;
}

std::optional<std::string> remember(const std::optional<std::string>& remembered, const std::vector<std::string>& now) {
    if (!isOurs(now)) return join(now);              // the person's own, even when something older is remembered
    if (remembered) return std::nullopt;             // from one of Horus's choices to another: what came before both stays
    return std::string();                            // set by a version that did not remember: automatic is the only honest guess
}

Restore restore(const std::optional<std::string>& remembered, const std::vector<std::string>& now) {
    if (!isOurs(now)) return {};
    return {true, remembered ? parse(*remembered) : std::vector<std::string>{}};
}

}  // namespace horus::dns
