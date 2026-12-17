// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/files.h"

#include <algorithm>
#include <set>

namespace horus::files {

static bool has(const std::vector<std::string>& v, const char* p) { return std::find(v.begin(), v.end(), p) != v.end(); }

std::vector<Finding> checkExtensions(const std::vector<Extension>& exts) {
    std::vector<std::string> risky, unpacked;
    std::set<std::string> seen;
    for (const auto& e : exts) {
        if (e.builtIn || e.location == 5 || e.location == 10) continue;
        const std::string line = e.browser + ": " + e.name + " [" + e.id + "]";
        if (!seen.insert(e.browser + e.id).second) continue;
        if (e.location == 4) unpacked.push_back(line + "  (" + e.profile + ")");
        const auto& p = e.permissions;
        if (has(p, "debugger") || has(p, "proxy") || (has(p, "cookies") && (has(p, "webRequest") || has(p, "webRequestBlocking")))) risky.push_back(line);
    }
    std::vector<Finding> out;
    if (!unpacked.empty()) {
        Finding f;
        f.key = "extensions-unpacked";
        f.sev = Sev::Med;
        f.title = "إضافات متصفح متحمّلة بوضع المطوّر من فولدر على الجهاز (" + std::to_string(unpacked.size()) + ")";
        f.why = "الإضافات دي مش جاية من متجر الإضافات ومحدش راجعها. برامج سرقة الحسابات والكوكيز بتتسطب بالطريقة دي.";
        f.todo = "لو مش إنت المطوّر، شيل الإضافة من صفحة الإضافات واقفل «وضع المطوّر».";
        f.evidence = unpacked;
        f.attack = {"T1176"};
        out.push_back(f);
    }
    if (!risky.empty()) {
        Finding f;
        f.key = "risky-extensions";
        f.sev = Sev::Low;
        f.title = "إضافات متصفح ليها صلاحيات واسعة: debugger أو cookies أو proxy (" + std::to_string(risky.size()) + ")";
        f.why = "الإضافات دي تقدر تقرا كل الصفحات والكوكيز. سليمة لو إنت عارفها، وخطيرة لو لأ.";
        f.todo = "افتح صفحة الإضافات في كل متصفح وشيل أي حاجة مش عارفها.";
        for (size_t i = 0; i < risky.size() && i < 8; ++i) f.evidence.push_back(risky[i]);
        f.attack = {"T1176"};
        out.push_back(f);
    }
    return out;
}

std::vector<Finding> checkForced(const std::vector<ForcedExtension>& forced) {
    std::vector<Finding> out;
    if (forced.empty()) return out;
    std::vector<std::string> ev;
    bool outside = false;
    for (const auto& x : forced) {
        const std::string u = lower(x.updateUrl);
        const bool store = u.empty() || u.find("clients2.google.com/service/update2/crx") != std::string::npos ||
                           u.find("edge.microsoft.com/extensionwebstorebase") != std::string::npos;
        outside = outside || !store;
        ev.push_back(x.browser + ": " + x.id + (x.updateUrl.empty() ? "" : "  from " + x.updateUrl) + "  (" + x.source + ")" + (store ? "" : "  [not the store]"));
    }
    Finding f;
    f.key = "extensions-forced";
    f.sev = outside ? Sev::High : Sev::Med;
    f.ioc = outside;
    f.title = "إضافات متصفح متسطبة إجباري عن طريق سياسة (Policy)، والمستخدم مش قادر يشيلها (" + std::to_string(forced.size()) + ")";
    f.why = outside ? "إضافة بتتسطب إجباري من موقع غير متجر الإضافات: ده أسلوب برامج الإعلانات وسرقة الحسابات زي ChromeLoader."
                    : "الشركات بتستخدم السياسة دي على أجهزة الشغل، لكن على جهاز البيت معناها إن برنامج حطها.";
    f.todo = "لو الجهاز مش جهاز شغل، امسح السياسة من الريجستري (Policies\\Google\\Chrome أو Policies\\Microsoft\\Edge) واطلب متخصص.";
    f.evidence = ev;
    f.attack = {"T1176", "T1484"};
    out.push_back(f);
    return out;
}

std::vector<Finding> checkRunning(const std::vector<RunningProgram>& procs) {
    std::vector<Finding> out;
    std::set<std::string> seen;
    for (const auto& p : procs) {
        const std::string path = lower(p.file.path);
        if (path.empty() || !p.file.exists || p.file.signature == "Valid" || path.find("\\windowsapps\\") != std::string::npos) continue;
        if (!userWritable(p.file.path) || !seen.insert(path).second) continue;
        Finding f;
        f.key = "proc:" + p.file.path;
        f.sev = Sev::Med;
        f.title = "برنامج شغال مش موقّع من فولدر المستخدم: " + p.name;
        f.why = "البرامج المتسطبة رسميًا بتبقى في Program Files وموقّعة.";
        f.todo = "دوّر على الـ SHA256 في VirusTotal.";
        f.evidence = {"Path: " + p.file.path, "PID: " + std::to_string(p.pid), "SHA256: " + p.file.sha256,
                      "CommandLine: " + (p.commandLine.size() > 300 ? p.commandLine.substr(0, 300) + "…" : p.commandLine)};
        f.attack = {"T1204.002"};
        out.push_back(f);
    }
    return out;
}

std::vector<Finding> checkRecent(const std::vector<RecentFile>& files, const horus::intel::Pack& pack) {
    std::vector<Finding> out;
    std::vector<std::string> unsignedList;
    for (const auto& r : files) {
        const std::string h = lower(r.file.sha256);
        if (pack.loaded && !h.empty() && pack.malwareSha256.count(h)) {
            Finding f;
            f.key = "known-malware:" + h;
            f.sev = Sev::Crit;
            f.ioc = true;
            f.title = "ملف معروف إنه برنامج ضار في فولدرات المستخدم: " + r.file.path.substr(r.file.path.find_last_of("\\/") + 1);
            f.why = "البصمة (SHA-256) بتاعة الملف ده موجودة في قوايم البرامج الضارة اللي حورس بيجمعها.";
            f.todo = "ماتفتحوش. امسحه من فحص أمن Windows، ولو كنت فتحته قبل كده اعمل فحص كامل وغيّر باسورداتك من جهاز تاني.";
            f.evidence = {"Path: " + r.file.path, "SHA256: " + h, "Modified: " + r.modified, "Intel: " + pack.generatedAt};
            f.attack = {"T1204.002"};
            out.push_back(f);
            continue;
        }
        if (r.file.signature != "Valid" && lower(r.file.path).find("\\windowsapps\\") == std::string::npos)
            unsignedList.push_back(r.file.path + "  SHA256: " + r.file.sha256);
    }
    if (!unsignedList.empty()) {
        Finding f;
        f.key = "recent-unsigned";
        f.sev = Sev::Low;
        f.title = "ملفات تنفيذية جديدة مش موقّعة في فولدرات المستخدم، آخر 30 يوم (" + std::to_string(unsignedList.size()) + ")";
        f.why = "أغلبها ملفات تسطيب عادية، لكن ده المكان اللي البرامج الضارة بتتحط فيه.";
        f.todo = "امسح ملفات التسطيب القديمة اللي مش محتاجها.";
        for (size_t i = 0; i < unsignedList.size() && i < 8; ++i) f.evidence.push_back(unsignedList[i]);
        f.attack = {"T1204.002"};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::files
