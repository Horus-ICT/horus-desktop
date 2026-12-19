// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/events.h"

#include <regex>
#include <set>

namespace horus::events {

static std::string unescape(std::string s) {
    static const std::pair<const char*, const char*> m[] = {{"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"&apos;", "'"}, {"&#xD;", "\r"}, {"&#xA;", "\n"}, {"&amp;", "&"}};
    for (const auto& [a, b] : m)
        for (size_t p = 0; (p = s.find(a, p)) != std::string::npos; p += std::char_traits<char>::length(b)) s.replace(p, std::char_traits<char>::length(a), b);
    return s;
}

Event fromXml(const std::string& xml, const std::string& log) {
    Event e;
    e.log = log;
    std::smatch m;
    static const std::regex id(R"(<EventID[^>]*>(\d+)</EventID>)"), t(R"(<TimeCreated SystemTime=['"]([^'"]+)['"])");
    if (std::regex_search(xml, m, id)) e.id = std::stoi(m[1].str());
    if (std::regex_search(xml, m, t)) e.time = m[1].str();
    static const std::regex data(R"(<Data Name=['"]([^'"]+)['"]\s*>([\s\S]*?)</Data>)");
    for (std::sregex_iterator i(xml.begin(), xml.end(), data), end; i != end; ++i) e.data[(*i)[1].str()] = unescape((*i)[2].str());
    const auto u = xml.find("<UserData>");
    if (u != std::string::npos) {
        const std::string ud = xml.substr(u);
        static const std::regex leaf(R"(<([A-Za-z][\w]*)>([^<]*)</\1>)");
        for (std::sregex_iterator i(ud.begin(), ud.end(), leaf), end; i != end; ++i) e.data.emplace((*i)[1].str(), unescape((*i)[2].str()));
    }
    return e;
}

static std::string get(const Event& e, const char* k) {
    const auto it = e.data.find(k);
    return it == e.data.end() ? std::string() : it->second;
}
static std::string when(const Event& e) { return e.time.substr(0, 16).replace(10, 1, " "); }

std::vector<Finding> check(const Logs& l) {
    std::vector<Finding> out;
    if (!l.cleared.empty()) {
        Finding f;
        f.key = "logs-cleared";
        f.sev = Sev::Crit;
        f.ioc = true;
        f.title = {"حد مسح سجلات Windows", "قام أحدهم بمسح سجلات Windows", "Someone cleared the Windows logs"};
        f.why = {"مسح السجلات من أقوى علامات الاختراق: المهاجم بيمسح آثاره.", "مسح السجلات من أقوى علامات الاختراق: المهاجم يمحو آثاره.",
                 "Clearing the logs is one of the strongest signs of a break-in: the attacker is wiping their tracks."};
        f.todo = {"لو إنت مش اللي مسحتها، افصل الجهاز عن النت واطلب محقق رقمي.", "إذا لم تكن أنت من مسحها، فافصل الجهاز عن الإنترنت واطلب محققًا رقميًا.",
                  "If you did not clear them, disconnect the computer from the internet and get a digital forensics expert."};
        for (size_t i = 0; i < l.cleared.size() && i < 8; ++i) {
            const auto& e = l.cleared[i];
            f.evidence.push_back("Event " + std::to_string(e.id) + " (" + e.log + ") at " + when(e) + (get(e, "Channel").empty() ? "" : "  log: " + get(e, "Channel")) +
                                 (get(e, "SubjectUserName").empty() ? "" : "  by: " + get(e, "SubjectUserName")));
        }
        f.attack = {"T1070.001"};
        out.push_back(f);
    }
    if (l.failedLogons >= 20) {
        std::set<std::string> ips;
        for (const auto& e : l.failedSample) {
            const std::string ip = get(e, "IpAddress");
            if (!ip.empty() && ip != "-" && ip != "::1" && ip != "127.0.0.1") ips.insert(ip);
        }
        Finding f;
        f.key = "failed-logons";
        f.sev = l.failedLogons >= 100 ? Sev::High : Sev::Med;
        const std::string tries = std::to_string(l.failedLogons), days = std::to_string(l.days);
        f.title = {tries + " محاولة دخول فاشلة في آخر " + days + " يوم", tries + " محاولة تسجيل دخول فاشلة في آخر " + days + " يومًا",
                   tries + " failed sign-in attempts in the last " + days + " days"};
        f.why = {"عدد كبير من المحاولات الفاشلة غالبًا معناه تخمين باسورد.", "العدد الكبير من المحاولات الفاشلة يعني غالبًا تخمين كلمة المرور.",
                 "Many failed attempts usually mean someone is guessing the password."};
        f.todo = {"غيّر باسورد حسابك، واقفل Remote Desktop لو مش بتستخدمه.", "غيّر كلمة مرور حسابك، وأوقف سطح المكتب البعيد إذا لم تكن تستخدمه.",
                  "Change your account password, and turn Remote Desktop off if you don't use it."};
        f.evidence = {"Event 4625 x " + std::to_string(l.failedLogons)};
        int n = 0;
        for (const auto& ip : ips) if (n++ < 5) f.evidence.push_back("Source IP: " + ip);
        if (!l.failedSample.empty()) f.evidence.push_back("Account tried: " + get(l.failedSample.front(), "TargetUserName"));
        f.attack = {"T1110"};
        out.push_back(f);
    }
    std::vector<std::string> rdp;
    for (const auto& e : l.rdp) {
        const std::string a = get(e, "Address");
        if (a.empty() || a == "LOCAL") continue;
        rdp.push_back(when(e) + "  " + get(e, "User") + "  from " + a);
    }
    if (!rdp.empty()) {
        Finding f;
        f.key = "rdp-remote-logons";
        f.sev = Sev::High;
        f.ioc = true;
        const std::string n = std::to_string(rdp.size());
        f.title = {n + " دخول على الجهاز عن طريق Remote Desktop من جهاز تاني", n + " تسجيل دخول إلى الجهاز عبر سطح المكتب البعيد من جهاز آخر",
                   n + " Remote Desktop sign-ins from another computer"};
        f.why = {"دخول Remote Desktop من عنوان تاني معناه إن حد اشتغل على الجهاز عن بُعد.", "الدخول عبر سطح المكتب البعيد من عنوان آخر يعني أن أحدًا عمل على الجهاز عن بُعد.",
                 "A Remote Desktop sign-in from another address means someone worked on this computer remotely."};
        f.todo = {"اتأكد إنك عارف كل دخول. لو لأ، غيّر الباسورد واقفل Remote Desktop من الإعدادات.",
                  "تأكد من أنك تعرف كل عملية دخول. وإن لم تكن تعرفها، فغيّر كلمة المرور وأوقف سطح المكتب البعيد من الإعدادات.",
                  "Make sure you know each sign-in. If not, change the password and turn Remote Desktop off in Settings."};
        for (size_t i = 0; i < rdp.size() && i < 6; ++i) f.evidence.push_back(rdp[i]);
        f.attack = {"T1021.001"};
        out.push_back(f);
    }
    // the content decides; no exclusions by keyword (v0.7 skipped blocks containing "Horus", which an attacker could add)
    static const std::regex strong(
        R"(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String|DownloadString|DownloadFile|Net\.WebClient|IEX\s*\(|Invoke-Expression|AmsiUtils|mimikatz|Add-MpPreference\s+-Exclusion|Invoke-WebRequest.+\|\s*iex)",
        std::regex::icase);
    std::vector<std::string> ps;
    for (const auto& e : l.scriptBlocks) {
        std::string text = get(e, "ScriptBlockText");
        if (text.empty() || !std::regex_search(text, strong)) continue;
        text = std::regex_replace(text, std::regex(R"(\s+)"), " ");
        ps.push_back(when(e) + "  " + (text.size() > 180 ? text.substr(0, 180) + "…" : text));
    }
    if (!ps.empty()) {
        Finding f;
        f.key = "suspicious-powershell";
        f.sev = Sev::High;
        f.ioc = true;
        const std::string n = std::to_string(ps.size());
        f.title = {n + " أمر PowerShell مشبوه اتنفذ على الجهاز", n + " أمر PowerShell مريب نُفّذ على الجهاز", n + " suspicious PowerShell commands ran on the computer"};
        f.why = {"أوامر بتنزّل حاجات من النت أو بتفك تشفير كود هي أشهر طريقة لتشغيل البرامج الضارة.",
                 "الأوامر التي تنزّل أشياء من الإنترنت أو تفك تشفير شيفرة هي أشهر طريقة لتشغيل البرامج الضارة.",
                 "Commands that download from the internet or decode hidden code are the most common way malware is run."};
        f.todo = {"لو مش إنت اللي شغّلتها، دي علامة خطيرة. اعمل فحص كامل واطلب مراجعة متخصص.",
                  "إذا لم تكن أنت من شغّلها فهذه علامة خطيرة. أجرِ فحصًا كاملًا واطلب مراجعة من مختص.",
                  "If you did not run them, this is a serious sign. Run a full scan and ask an expert to review."};
        for (size_t i = 0; i < ps.size() && i < 3; ++i) f.evidence.push_back(ps[i]);
        f.attack = {"T1059.001"};
        out.push_back(f);
    }
    std::vector<std::string> svc;
    for (const auto& e : l.newServices) {
        const std::string img = get(e, "ImagePath");
        if (userWritable(img)) svc.push_back(when(e) + "  " + get(e, "ServiceName") + "  " + img);
    }
    if (!svc.empty()) {
        Finding f;
        f.key = "new-services-writable";
        f.sev = Sev::Low;
        f.title = Text{"خدمات أو درايفرات اتسطبت مؤخرًا من فولدر مؤقت أو فولدر المستخدم (",
                       "خدمات أو برامج تشغيل ثُبّتت مؤخرًا من مجلد مؤقت أو مجلد المستخدم (",
                       "Services or drivers recently installed from a temporary or user folder ("} + std::to_string(svc.size()) + ")";
        f.why = {"برامج زي HWiNFO بتعمل كده بشكل طبيعي، لكن ده نفس أسلوب البرامج الضارة.", "برامج مثل HWiNFO تفعل ذلك بشكل طبيعي، لكنه أيضًا أسلوب البرامج الضارة.",
                 "Tools like HWiNFO do this normally, but it is also how malware works."};
        f.todo = {"اتأكد إنك عارف كل اسم في القايمة.", "تأكد من أنك تعرف كل اسم في القائمة.", "Make sure you know every name on the list."};
        for (size_t i = 0; i < svc.size() && i < 5; ++i) f.evidence.push_back(svc[i]);
        f.attack = {"T1543.003"};
        out.push_back(f);
    }
    // new local accounts, and accounts added to Administrators (SID S-1-5-32-544, whatever the group is called in this language)
    std::vector<std::string> created, admins;
    for (const auto& e : l.accounts) {
        if (e.id == 4720) created.push_back(when(e) + "  " + get(e, "TargetUserName") + "  by " + get(e, "SubjectUserName"));
        if (e.id == 4732 && get(e, "TargetSid") == "S-1-5-32-544")
            admins.push_back(when(e) + "  " + (get(e, "MemberName") == "-" || get(e, "MemberName").empty() ? get(e, "MemberSid") : get(e, "MemberName")) + "  by " +
                             get(e, "SubjectUserName"));
    }
    if (!created.empty() || !admins.empty()) {
        Finding f;
        f.key = admins.empty() ? "new-accounts" : "new-admins";
        f.sev = admins.empty() ? Sev::Med : Sev::High;
        const std::string days = std::to_string(l.days), nc = std::to_string(created.size()), na = std::to_string(admins.size());
        f.title = admins.empty() ? Text{"حسابات جديدة اتعملت على الجهاز في آخر " + days + " يوم (" + nc + ")",
                                        "حسابات جديدة أُنشئت على الجهاز في آخر " + days + " يومًا (" + nc + ")",
                                        "New accounts were created on the computer in the last " + days + " days (" + nc + ")"}
                                 : Text{"حد اتضاف لمجموعة الـ Administrators في آخر " + days + " يوم (" + na + ")",
                                        "أُضيف أحدهم إلى مجموعة المسؤولين (Administrators) في آخر " + days + " يومًا (" + na + ")",
                                        "Someone was added to the Administrators group in the last " + days + " days (" + na + ")"};
        f.why = {"المهاجمين بيعملوا حساب جديد أو بيدّوا حساب صلاحيات Administrator علشان يرجعوا للجهاز بعدين.",
                 "ينشئ المهاجمون حسابًا جديدًا أو يمنحون حسابًا صلاحيات المسؤول ليعودوا إلى الجهاز لاحقًا.",
                 "Attackers create an account, or give one administrator rights, so they can come back later."};
        f.todo = {"اتأكد إنك عارف كل حساب. لو لأ، امسحه من الإعدادات > الحسابات، وغيّر باسورد حسابك.",
                  "تأكد من أنك تعرف كل حساب. وإن لم تكن تعرفه، فاحذفه من الإعدادات > الحسابات، وغيّر كلمة مرور حسابك.",
                  "Make sure you know every account. If not, remove it in Settings > Accounts and change your password."};
        for (const auto& a : admins) f.evidence.push_back("Added to Administrators: " + a);
        for (const auto& c : created) f.evidence.push_back("Created: " + c);
        f.attack = {"T1136.001", "T1098"};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::events
