// Pure, portable PC Security & Data-Leak / Safe Banking auditor.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved.
#include "horus/dataleak.h"
#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>

namespace horus::dataleak {

namespace {

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool isLoopbackOrSinkhole(const std::string& ip) {
    return ip == "127.0.0.1" || ip == "0.0.0.0" || ip == "::1" || ip == "::";
}

bool isSensitiveDomain(const std::string& host) {
    static const char* kSensitive[] = {
        "nbe.com.eg", "banquemisr", "cibeg", "qnbalahli", "bank", "instapay", "fawry",
        "vodafone", "google.com", "microsoft.com", "login.live", "facebook.com",
        "whatsapp.com", "paypal.com", "binance.com", "github.com", "horusict.com"
    };
    const std::string h = lower(host);
    for (const char* k : kSensitive) {
        if (h.find(k) != std::string::npos) return true;
    }
    return false;
}

}  // namespace

std::vector<std::string> auditHosts(const std::string& hostsText) {
    std::vector<std::string> out;
    std::istringstream in(hostsText);
    std::string line;
    while (std::getline(in, line)) {
        const auto hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream ls(line);
        std::string ip;
        if (!(ls >> ip)) continue;
        if (isLoopbackOrSinkhole(ip)) continue;
        std::string host;
        while (ls >> host) {
            const std::string h = lower(host);
            if (h == "localhost" || h == "broadcasthost" || h == "ip6-localhost") continue;
            out.push_back(ip + " -> " + host);
        }
    }
    return out;
}

bool isRiskyRemoteTool(const std::string& procName) {
    const std::string p = lower(procName);
    static const char* kTools[] = {
        "anydesk.exe", "teamviewer.exe", "teamviewer_service.exe", "rustdesk.exe",
        "screenconnect.client.exe", "screenconnect.clientservice.exe",
        "ammyy.exe", "aa_v3.exe", "ultraviewer_desktop.exe", "ultraviewer_service.exe",
        "radmin.exe", "rserver3.exe", "ngrok.exe", "cloudflared.exe", "tightvnc.exe", "tvnserver.exe"
    };
    for (const char* t : kTools) {
        if (p == t) return true;
    }
    return false;
}

bool isRiskyExtension(const std::string& manifestJson, std::string* whyOut) {
    const std::string m = lower(manifestJson);
    const bool broadHost = (m.find("<all_urls>") != std::string::npos) ||
                           (m.find("*://*/*") != std::string::npos) ||
                           (m.find("https://*/*") != std::string::npos && m.find("http://*/*") != std::string::npos);
    if (!broadHost) return false;
    static const char* kSensitivePerms[] = {
        "\"cookies\"", "\"webrequest\"", "\"webrequestblocking\"",
        "\"clipboardread\"", "\"nativemessaging\"", "\"debugger\""
    };
    for (const char* perm : kSensitivePerms) {
        if (m.find(perm) != std::string::npos) {
            if (whyOut) *whyOut = std::string("Broad site access + ") + perm;
            return true;
        }
    }
    return false;
}

Report evaluate(const Snapshot& snap) {
    Report r;
    r.checksTotal = 4;
    int passed = 0;

    // 1. Hosts file hijack check
    const auto hostHits = auditHosts(snap.hostsText);
    if (hostHits.empty()) {
        ++passed;
    } else {
        bool bankHit = false;
        std::string sample;
        for (size_t i = 0; i < hostHits.size(); ++i) {
            if (isSensitiveDomain(hostHits[i])) bankHit = true;
            if (i < 3) {
                if (!sample.empty()) sample += "; ";
                sample += hostHits[i];
            }
        }
        r.issues.push_back({
            "hosts-hijack",
            bankHit ? "high" : "med",
            bankHit ? "تلاعب خطير في ملف hosts يحوّل مواقع حساسة/بنوك!" : "تحويلات غير معتادة في ملف hosts",
            bankHit ? "تلاعب خطير في ملف hosts يحوّل مواقع حساسة أو بنوك!" : "تحويلات غير معتادة في ملف hosts",
            bankHit ? "Critical hosts file hijack redirecting sensitive/banking domains!" : "Unusual non-local redirections in Windows hosts file",
            sample
        });
    }

    // 2. System Proxy / PAC hijack check
    const bool hasProxy = snap.proxyEnabled && !snap.proxyServer.empty();
    const bool hasPac = !snap.pacUrl.empty();
    if (!hasProxy && !hasPac) {
        ++passed;
    } else {
        std::string det;
        if (hasProxy) det += "Proxy=" + snap.proxyServer;
        if (hasPac) { if (!det.empty()) det += " | "; det += "PAC=" + snap.pacUrl; }
        r.issues.push_back({
            "proxy-active",
            "high",
            "النت بيمر عبر Proxy أو ملف PAC — ممكن يعترض بياناتك!",
            "حركة الإنترنت تمر عبر Proxy أو ملف PAC — قد يعترض بياناتك!",
            "System Proxy or PAC script is active — may intercept web traffic!",
            det
        });
    }

    // 3. Active remote-control / tunneling tools
    std::set<std::string> rats;
    for (const auto& proc : snap.runningProcs) {
        if (isRiskyRemoteTool(proc)) rats.insert(proc);
    }
    if (rats.empty()) {
        ++passed;
    } else {
        std::string det;
        for (const auto& x : rats) {
            if (!det.empty()) det += ", ";
            det += x;
        }
        r.issues.push_back({
            "remote-tools",
            "high",
            "برنامج تحكم عن بُعد شغال دلوقتي — اقفلُه قبل فتح البنك!",
            "برنامج تحكم عن بُعد يعمل حاليًا — أغلقه قبل فتح حسابك البنكي!",
            "Active remote-access / tunneling tool running — close it before banking!",
            det
        });
    }

    // 4. Risky Chrome/Edge browser extensions
    std::vector<std::string> extHits;
    for (const auto& ext : snap.extensions) {
        std::string why;
        if (isRiskyExtension(ext.manifestJson, &why)) {
            extHits.push_back(ext.browser + ": " + (ext.name.empty() ? ext.id : ext.name) + " (" + why + ")");
        }
    }
    if (extHits.empty()) {
        ++passed;
    } else {
        std::string det;
        for (size_t i = 0; i < extHits.size() && i < 3; ++i) {
            if (!det.empty()) det += " | ";
            det += extHits[i];
        }
        r.issues.push_back({
            "risky-extensions",
            "med",
            "إضافات متصفح بصلاحيات واسعة (قراءة كل المواقع والكوكيز)",
            "إضافات متصفح ذات صلاحيات واسعة (قراءة جميع المواقع والكوكيز)",
            "Browser extensions with broad all-site & cookie/network permissions",
            det
        });
    }

    r.checksPassed = passed;
    bool anyHigh = false;
    for (const auto& iss : r.issues) if (iss.sev == "high") anyHigh = true;
    r.verdict = anyHigh ? "danger" : (r.issues.empty() ? "clean" : "warn");
    return r;
}

}  // namespace horus::dataleak
