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
        const std::string n = std::to_string(extra.size());
        f.title = {"فيه " + n + " حساب تاني ليه صلاحيات Administrator", "يوجد " + n + " حساب آخر له صلاحيات المسؤول (Administrator)",
                   n + " other accounts have administrator rights"};
        f.why = {"أي حساب Administrator مش معروف ممكن يكون باب خلفي.", "أي حساب مسؤول غير معروف قد يكون بابًا خلفيًا.",
                 "Any administrator account you don't know could be a back door."};
        f.todo = {"اتأكد إنك عارف كل حساب. شيل أي حساب مش محتاجه من مجموعة الـ Administrators من الإعدادات > الحسابات.",
                  "تأكد من أنك تعرف كل حساب. أزل أي حساب لا تحتاجه من مجموعة المسؤولين من الإعدادات > الحسابات.",
                  "Make sure you know every account. Take any you don't need out of the Administrators group in Settings > Accounts."};
        f.evidence = extra;
        f.attack = {"T1098"};
        out.push_back(f);
    }
    if (guest) {
        Finding f;
        f.key = "guest-enabled";
        f.sev = Sev::Med;
        f.title = {"حساب الضيف (Guest) مفتوح", "حساب الضيف (Guest) مفعّل", "The Guest account is on"};
        f.why = {"حساب الضيف بيسمح لأي حد يدخل على الجهاز أو على الملفات المشاركة من غير باسورد.",
                 "يسمح حساب الضيف لأي أحد بالدخول إلى الجهاز أو إلى الملفات المشتركة دون كلمة مرور.",
                 "The Guest account lets anyone sign in to the computer or reach shared files without a password."};
        f.todo = {"اقفله: افتح موجّه الأوامر كـ Administrator واكتب net user Guest /active:no",
                  "أوقفه: افتح موجّه الأوامر بصلاحيات المسؤول واكتب net user Guest /active:no",
                  "Turn it off: open Command Prompt as administrator and type net user Guest /active:no"};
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
        f.title = Text{"حسابات مسموح لها تبقى من غير باسورد (", "حسابات مسموح لها بأن تكون بلا كلمة مرور (", "Accounts allowed to have no password ("} +
                  std::to_string(open.size()) + ")";
        f.why = {"الحساب ده Windows مش بيجبره يبقى ليه باسورد، فلو باسورده فاضي أي حد على الشبكة ممكن يدخل بيه.",
                 "لا يُلزم Windows هذه الحسابات بكلمة مرور، فإذا كانت كلمة المرور فارغة أمكن لأي أحد على الشبكة الدخول بها.",
                 "Windows does not require a password on these accounts, so if one is empty anyone on the network may sign in with it."};
        f.todo = {"حط باسورد قوي لكل حساب، وفعّل إجبار الباسورد: net user <الاسم> /passwordreq:yes",
                  "ضع كلمة مرور قوية لكل حساب، وفعّل إلزام كلمة المرور: net user <الاسم> /passwordreq:yes",
                  "Give each account a strong password and require one: net user <name> /passwordreq:yes"};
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
    f.title = {"فيه تعديل في أماكن تشغيل حساسة (Winlogon أو IFEO أو AppInit)", "يوجد تعديل في مواضع تشغيل حساسة (Winlogon أو IFEO أو AppInit)",
               "Sensitive start-up places were changed (Winlogon, IFEO or AppInit)"};
    f.why = {"الأماكن دي بتخلي برنامج يشتغل مع كل دخول أو مكان برنامج تاني، ونادرًا ما برنامج سليم يلمسها.",
             "تجعل هذه المواضع برنامجًا يعمل مع كل تسجيل دخول أو بدلًا من برنامج آخر، ونادرًا ما يلمسها برنامج سليم.",
             "These places make a program run at every sign-in or in place of another program; legitimate software rarely touches them."};
    f.todo = {"لو مش عارف مصدر التعديل، اعتبره علامة اختراق واطلب متخصص.", "إذا لم تعرف مصدر التعديل، فاعتبره علامة اختراق واطلب مختصًا.",
              "If you don't know where the change came from, treat it as a sign of a break-in and get an expert."};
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
    f.title = {"فيه اشتراك WMI غير معتاد بيشغّل أوامر", "يوجد اشتراك WMI غير معتاد يشغّل أوامر", "An unusual WMI subscription runs commands"};
    f.why = {"اشتراكات WMI من أشهر طرق الاستمرار الخفية، ومش بتظهر في أي قايمة عادية.", "اشتراكات WMI من أشهر طرق البقاء الخفي على الجهاز، ولا تظهر في أي قائمة عادية.",
             "WMI subscriptions are a well-known hidden way to stay on a computer, and they appear in no ordinary list."};
    f.todo = {"اطلب متخصص يراجعها قبل ما تمسحها.", "اطلب من مختص مراجعتها قبل حذفها.", "Ask an expert to review it before removing it."};
    f.evidence = ev;
    f.attack = {"T1546.003"};
    out.push_back(f);
    return out;
}

}  // namespace horus::sys
