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
        f.title = Text{"إضافات متصفح متحمّلة بوضع المطوّر من فولدر على الجهاز (", "إضافات متصفح محمّلة بوضع المطوّر من مجلد على الجهاز (",
                       "Browser extensions loaded in developer mode from a folder on the computer ("} + std::to_string(unpacked.size()) + ")";
        f.why = {"الإضافات دي مش جاية من متجر الإضافات ومحدش راجعها. برامج سرقة الحسابات والكوكيز بتتسطب بالطريقة دي.",
                 "هذه الإضافات لم تأتِ من متجر الإضافات ولم يراجعها أحد. وبهذه الطريقة تُثبَّت برامج سرقة الحسابات وملفات تعريف الارتباط.",
                 "These extensions did not come from the store and nobody reviewed them. Account and cookie stealers are installed this way."};
        f.todo = {"لو مش إنت المطوّر، شيل الإضافة من صفحة الإضافات واقفل «وضع المطوّر».", "إذا لم تكن أنت المطوّر، فأزل الإضافة من صفحة الإضافات وأوقف «وضع المطوّر».",
                  "If you are not the developer, remove the extension on the extensions page and turn off \"Developer mode\"."};
        f.evidence = unpacked;
        f.attack = {"T1176"};
        out.push_back(f);
    }
    if (!risky.empty()) {
        Finding f;
        f.key = "risky-extensions";
        f.sev = Sev::Low;
        f.title = Text{"إضافات متصفح ليها صلاحيات واسعة: debugger أو cookies أو proxy (", "إضافات متصفح لها صلاحيات واسعة: debugger أو cookies أو proxy (",
                       "Browser extensions with wide permissions: debugger, cookies or proxy ("} + std::to_string(risky.size()) + ")";
        f.why = {"الإضافات دي تقدر تقرا كل الصفحات والكوكيز. سليمة لو إنت عارفها، وخطيرة لو لأ.",
                 "تستطيع هذه الإضافات قراءة كل الصفحات وملفات تعريف الارتباط. وهي سليمة إذا كنت تعرفها، وخطيرة إن لم تكن.",
                 "These extensions can read every page and cookie. Fine if you know them, dangerous if not."};
        f.todo = {"افتح صفحة الإضافات في كل متصفح وشيل أي حاجة مش عارفها.", "افتح صفحة الإضافات في كل متصفح وأزل أي إضافة لا تعرفها.",
                  "Open the extensions page in each browser and remove anything you don't know."};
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
    f.title = Text{"إضافات متصفح متسطبة إجباري عن طريق سياسة (Policy)، والمستخدم مش قادر يشيلها (",
                   "إضافات متصفح مثبّتة إجباريًا عبر سياسة (Policy)، ولا يستطيع المستخدم إزالتها (",
                   "Browser extensions forced on by a policy, which the user cannot remove ("} + std::to_string(forced.size()) + ")";
    f.why = outside ? Text{"إضافة بتتسطب إجباري من موقع غير متجر الإضافات: ده أسلوب برامج الإعلانات وسرقة الحسابات زي ChromeLoader.",
                           "إضافة تُثبَّت إجباريًا من موقع غير متجر الإضافات: وهذا أسلوب برامج الإعلانات وسرقة الحسابات مثل ChromeLoader.",
                           "An extension forced on from a site other than the store: that is how adware and account stealers such as ChromeLoader work."}
                    : Text{"الشركات بتستخدم السياسة دي على أجهزة الشغل، لكن على جهاز البيت معناها إن برنامج حطها.",
                           "تستخدم الشركات هذه السياسة على أجهزة العمل، أما على جهاز المنزل فتعني أن برنامجًا وضعها.",
                           "Companies use this policy on work computers; on a home computer it means a program put it there."};
    f.todo = {"لو الجهاز مش جهاز شغل، امسح السياسة من الريجستري (Policies\\Google\\Chrome أو Policies\\Microsoft\\Edge) واطلب متخصص.",
              "إذا لم يكن الجهاز جهاز عمل، فاحذف السياسة من السجل (Policies\\Google\\Chrome أو Policies\\Microsoft\\Edge) واطلب مختصًا.",
              "If this is not a work computer, remove the policy from the registry (Policies\\Google\\Chrome or Policies\\Microsoft\\Edge) and get an expert."};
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
        if (path.empty() || !p.file.exists || p.file.signature == "Valid" || p.file.own || path.find("\\windowsapps\\") != std::string::npos) continue;
        if (!userWritable(p.file.path) || !seen.insert(path).second) continue;
        Finding f;
        f.key = "proc:" + p.file.path;
        f.sev = Sev::Med;
        f.title = Text{"برنامج شغال مش موقّع من فولدر المستخدم: ", "برنامج يعمل غير موقّع من مجلد المستخدم: ", "Unsigned program running from a user folder: "} + p.name;
        f.why = {"البرامج المتسطبة رسميًا بتبقى في Program Files وموقّعة.", "البرامج المثبّتة رسميًا تكون في Program Files وموقّعة.",
                 "Properly installed programs live in Program Files and are signed."};
        f.todo = {"دوّر على الـ SHA256 في VirusTotal.", "ابحث عن قيمة SHA256 في VirusTotal.", "Look up the SHA256 on VirusTotal."};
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
        if (pack.loaded && pack.knownMalware(h)) {
            Finding f;
            f.key = "known-malware:" + h;
            f.sev = Sev::Crit;
            f.ioc = true;
            f.title = Text{"ملف معروف إنه برنامج ضار في فولدرات المستخدم: ", "ملف معروف بأنه برنامج ضار في مجلدات المستخدم: ", "Known malware file in user folders: "} +
                      r.file.path.substr(r.file.path.find_last_of("\\/") + 1);
            f.why = {"البصمة (SHA-256) بتاعة الملف ده موجودة في قوايم البرامج الضارة اللي Horus بيجمعها.",
                     "بصمة هذا الملف (SHA-256) موجودة في قوائم البرامج الضارة التي يجمعها Horus.",
                     "This file's fingerprint (SHA-256) is on the malware lists Horus collects."};
            f.todo = {"ماتفتحوش. امسحه من فحص أمن Windows، ولو كنت فتحته قبل كده اعمل فحص كامل وغيّر باسورداتك من جهاز تاني.",
                      "لا تفتحه. احذفه بفحص من أمن Windows، وإذا كنت فتحته من قبل فأجرِ فحصًا كاملًا وغيّر كلمات المرور من جهاز آخر.",
                      "Don't open it. Remove it with a Windows Security scan; if you opened it before, run a full scan and change your passwords from another device."};
            f.evidence = {"Path: " + r.file.path, "SHA256: " + h, "Modified: " + r.modified, "Intel: " + pack.generatedAt};
            f.attack = {"T1204.002"};
            out.push_back(f);
            continue;
        }
        if (r.file.signature != "Valid" && !r.file.own && lower(r.file.path).find("\\windowsapps\\") == std::string::npos)
            unsignedList.push_back(r.file.path + "  SHA256: " + r.file.sha256);
    }
    if (!unsignedList.empty()) {
        Finding f;
        f.key = "recent-unsigned";
        f.sev = Sev::Low;
        f.title = Text{"ملفات تنفيذية جديدة مش موقّعة في فولدرات المستخدم، آخر 30 يوم (", "ملفات تنفيذية جديدة غير موقّعة في مجلدات المستخدم، آخر 30 يومًا (",
                       "New unsigned programs in user folders, last 30 days ("} + std::to_string(unsignedList.size()) + ")";
        f.why = {"أغلبها ملفات تسطيب عادية، لكن ده المكان اللي البرامج الضارة بتتحط فيه.", "معظمها ملفات تثبيت عادية، لكن هذا هو المكان الذي توضع فيه البرامج الضارة.",
                 "Most are ordinary installers, but this is where malware gets dropped."};
        f.todo = {"امسح ملفات التسطيب القديمة اللي مش محتاجها.", "احذف ملفات التثبيت القديمة التي لا تحتاجها.", "Delete old installers you don't need."};
        for (size_t i = 0; i < unsignedList.size() && i < 8; ++i) f.evidence.push_back(unsignedList[i]);
        f.attack = {"T1204.002"};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::files
