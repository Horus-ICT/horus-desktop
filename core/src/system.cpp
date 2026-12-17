// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/system.h"

#include <regex>

namespace horus::sys {

static bool endsWith(const std::string& s, const std::string& t) { return s.size() >= t.size() && s.compare(s.size() - t.size(), t.size(), t) == 0; }

std::vector<Finding> checkAccounts(const std::vector<Account>& accounts, const std::string& currentSid) {
    std::vector<Finding> out;
    std::vector<std::string> extra, open;
    bool guest = false;
    for (const auto& a : accounts) {
        const bool builtinAdmin = endsWith(a.sid, "-500"), domainGroup = endsWith(a.sid, "-512") || endsWith(a.sid, "-519");
        if (a.admin && a.sid != currentSid && !builtinAdmin && !domainGroup) extra.push_back("Administrators: " + a.name + (a.enabled ? "" : " (disabled)"));
        if (endsWith(a.sid, "-501") && a.enabled) guest = true;
        if (a.enabled && a.passwordNotRequired && !endsWith(a.sid, "-501")) open.push_back((a.admin ? "Administrator: " : "Account: ") + a.name);
    }
    if (!extra.empty()) {
        Finding f;
        f.key = "extra-admins";
        f.sev = Sev::Med;
        f.title = "فيه " + std::to_string(extra.size()) + " حساب تاني ليه صلاحيات Administrator";
        f.why = "أي حساب Administrator مش معروف ممكن يكون باب خلفي.";
        f.todo = "اتأكد إنك عارف كل حساب. شيل أي حساب مش محتاجه من مجموعة الـ Administrators من الإعدادات > الحسابات.";
        f.evidence = extra;
        f.attack = {"T1098"};
        out.push_back(f);
    }
    if (guest) {
        Finding f;
        f.key = "guest-enabled";
        f.sev = Sev::Med;
        f.title = "حساب الضيف (Guest) مفتوح";
        f.why = "حساب الضيف بيسمح لأي حد يدخل على الجهاز أو على الملفات المشاركة من غير باسورد.";
        f.todo = "اقفله: افتح موجّه الأوامر كـ Administrator واكتب net user Guest /active:no";
        f.evidence = {"Guest (RID 501): enabled"};
        f.attack = {"T1078.001"};
        out.push_back(f);
    }
    if (!open.empty()) {
        bool admin = false;
        for (const auto& o : open) admin = admin || o.rfind("Administrator: ", 0) == 0;
        Finding f;
        f.key = "password-not-required";
        f.sev = admin ? Sev::High : Sev::Med;
        f.title = "حسابات مسموح لها تبقى من غير باسورد (" + std::to_string(open.size()) + ")";
        f.why = "الحساب ده Windows مش بيجبره يبقى ليه باسورد، فلو باسورده فاضي أي حد على الشبكة ممكن يدخل بيه.";
        f.todo = "حط باسورد قوي لكل حساب، وفعّل إجبار الباسورد: net user <الاسم> /passwordreq:yes";
        f.evidence = open;
        f.attack = {"T1078.003"};
        out.push_back(f);
    }
    return out;
}

std::vector<Finding> checkHijacks(const Hijacks& h) {
    std::vector<std::string> bad;
    static const std::regex shellOk(R"(^\s*explorer\.exe\s*$)", std::regex::icase);
    static const std::regex userinitOk(R"(^\s*(C:\\Windows\\system32\\)?userinit\.exe\s*,?\s*$)", std::regex::icase);
    if (!h.winlogonShell.empty() && !std::regex_match(h.winlogonShell, shellOk)) bad.push_back("Winlogon Shell = " + h.winlogonShell);
    if (!h.winlogonUserinit.empty() && !std::regex_match(h.winlogonUserinit, userinitOk)) bad.push_back("Winlogon Userinit = " + h.winlogonUserinit);
    if (!h.userShell.empty()) bad.push_back("HKCU Winlogon Shell = " + h.userShell);
    if (h.loadAppInit && !h.appInitDlls.empty()) bad.push_back("AppInit_DLLs = " + h.appInitDlls);
    for (const auto& [img, dbg] : h.ifeoDebuggers) bad.push_back("IFEO Debugger: " + img + " -> " + dbg);
    for (const auto& [img, mon] : h.silentExit) bad.push_back("SilentProcessExit: " + img + " -> " + mon);
    std::vector<Finding> out;
    if (bad.empty()) return out;
    Finding f;
    f.key = "winlogon-ifeo";
    f.sev = Sev::High;
    f.ioc = true;
    f.title = "فيه تعديل في أماكن تشغيل حساسة (Winlogon أو IFEO أو AppInit)";
    f.why = "الأماكن دي بتخلي برنامج يشتغل مع كل دخول أو مكان برنامج تاني، ونادرًا ما برنامج سليم يلمسها.";
    f.todo = "لو مش عارف مصدر التعديل، اعتبره علامة اختراق واطلب متخصص.";
    f.evidence = bad;
    f.attack = {"T1547.004", "T1546.012", "T1546.010"};
    out.push_back(f);
    return out;
}

std::vector<Finding> checkWmi(const std::vector<WmiConsumer>& consumers) {
    std::vector<Finding> out;
    std::vector<std::string> ev;
    for (const auto& c : consumers) {
        if (c.name == "SCM Event Log Consumer") continue;
        std::string cmd = c.command.size() > 300 ? c.command.substr(0, 300) + "…" : c.command;
        ev.push_back(c.cls + ": " + c.name + "  " + cmd);
    }
    if (ev.empty()) return out;
    Finding f;
    f.key = "wmi-persistence";
    f.sev = Sev::High;
    f.ioc = true;
    f.title = "فيه اشتراك WMI غير معتاد بيشغّل أوامر";
    f.why = "اشتراكات WMI من أشهر طرق الاستمرار الخفية، ومش بتظهر في أي قايمة عادية.";
    f.todo = "اطلب متخصص يراجعها قبل ما تمسحها.";
    f.evidence = ev;
    f.attack = {"T1546.003"};
    out.push_back(f);
    return out;
}

}  // namespace horus::sys
