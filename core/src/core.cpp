// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/core.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>
#include <regex>
#include <set>

namespace horus {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static bool contains(const std::string& hay, const char* needle) { return hay.find(needle) != std::string::npos; }

bool userWritable(const std::string& path) {
    const std::string p = lower(path);
    for (const char* d : {"\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\", "\\$recycle.bin\\", "\\recycle"})
        if (contains(p, d)) return true;
    return false;
}

std::string exeFromCommand(const std::string& commandIn, const std::string& systemRoot) {
    std::string c = commandIn;
    while (!c.empty() && std::isspace(static_cast<unsigned char>(c.front()))) c.erase(c.begin());
    while (!c.empty() && std::isspace(static_cast<unsigned char>(c.back()))) c.pop_back();
    if (c.empty()) return "";
    std::string p;
    if (c.front() == '"') {
        const auto end = c.find('"', 1);
        p = end == std::string::npos ? c.substr(1) : c.substr(1, end - 1);
    } else {
        static const std::regex ext(R"(^(.+?\.(exe|dll|sys|cpl|ocx|bat|cmd|ps1|vbs|js|com|scr))(\s|$|,))", std::regex::icase);
        std::smatch m;
        if (std::regex_search(c, m, ext)) p = m[1].str();
        else p = c.substr(0, c.find_first_of(" \t"));
    }
    const std::string l = lower(p);
    if (l.rfind("\\??\\", 0) == 0) p = p.substr(4);
    else if (l.rfind("\\systemroot\\", 0) == 0) p = systemRoot + p.substr(11);
    else if (l.rfind("system32\\", 0) == 0) p = systemRoot + "\\" + p;
    return p;
}

bool isOwnProgram(const std::string& path, const std::string& running) {
    const std::string p = lower(path), r = lower(running);
    const auto a = p.find_last_of('\\'), b = r.find_last_of('\\');
    if (a == std::string::npos || b == std::string::npos || p.substr(0, a) != r.substr(0, b)) return false;
    auto ours = [](const std::string& n) { return n == "horusshield.exe" || n == "horus-scan.exe" || n == "horus-guard.exe"; };
    return ours(p.substr(a + 1)) && ours(r.substr(b + 1));
}

std::string judge(const FileInfo& f) {
    if (f.path.empty()) return "none";
    if (!f.exists) return "missing";
    if (f.signature == "Valid" || f.own) return "ok";
    const std::string l = lower(f.path);
    if (contains(l, "\\windowsapps\\")) return "ok";
    auto ends = [&](const char* e) { const std::string s(e); return l.size() >= s.size() && l.compare(l.size() - s.size(), s.size(), s) == 0; };
    if (ends(".lnk")) return "ok";
    for (const char* e : {".bat", ".cmd", ".ps1", ".vbs", ".js"})
        if (ends(e)) return userWritable(f.path) ? "script-writable" : "ok";
    return "unsigned";
}

static Text kindName(const std::string& k) {
    if (k == "service") return {"خدمة", "خدمة", "Service"};
    if (k == "task") return {"مهمة مجدولة", "مهمة مجدولة", "Scheduled task"};
    return {"برنامج بيشتغل مع الدخول", "برنامج يعمل عند تسجيل الدخول", "Program that starts at sign-in"};
}

static std::vector<std::string> attackFor(const std::string& k) {
    if (k == "service") return {"T1543.003", "T1574.010"};
    if (k == "task") return {"T1053.005"};
    return {"T1547.001"};
}

std::vector<Finding> checkAutostarts(const std::vector<Autostart>& items, int* unsignedCount) {
    std::vector<Finding> out;
    int n = 0;
    for (const auto& it : items) {
        const std::string j = judge(it.file);
        if (j == "ok" || j == "none") continue;
        const Text kind = kindName(it.kind);
        const bool system = lower(it.runAs).find("system") != std::string::npos;
        Finding f;
        f.attack = attackFor(it.kind);
        if (j == "missing") {
            f.key = it.kind + "-missing:" + it.name;
            f.sev = Sev::Low;
            f.title = kind + " " + quoted(it.name) +
                      Text{": الملف اللي بيشغّله مش موجود", ": الملف الذي يشغّله غير موجود", ": the file it starts is missing"};
            f.why = {"بقايا برنامج اتشال. لو حد قدر يحط ملف في المسار ده، هيشتغل بنفس الصلاحية.",
                     "بقايا برنامج أُزيل. إذا تمكّن أحد من وضع ملف في هذا المسار فسيعمل بالصلاحية نفسها.",
                     "Left over from a removed program. Anyone who can put a file at that path gets it run with the same rights."};
            f.todo = {"امسحه لو البرنامج مش موجود.", "احذفه إذا لم يعد البرنامج موجودًا.", "Remove it if the program is gone."};
            f.evidence = {"Name: " + it.name, "Where: " + it.where, "RunAs: " + it.runAs, "Path: " + it.file.path + "  [missing]"};
            out.push_back(f);
            continue;
        }
        ++n;
        const bool writable = userWritable(it.file.path);
        f.key = it.kind + "-unsigned:" + it.name;
        f.sev = (writable || j == "script-writable") ? Sev::High : Sev::Med;
        f.ioc = f.sev == Sev::High;
        f.title = kind + " " + quoted(it.name) + Text{": الملف مش موقّع", ": الملف غير موقّع", ": the file is not signed"} +
                  (system ? Text{"، وشغال بصلاحيات SYSTEM", "، ويعمل بصلاحيات SYSTEM", ", and runs as SYSTEM"} : Text{}) +
                  (writable ? Text{" من فولدر أي حد يقدر يكتب فيه", " من مجلد يستطيع أي أحد الكتابة فيه", " from a folder anyone can write to"} : Text{});
        f.why = writable ? Text{"ملف مش موقّع، وفي مكان أي برنامج يقدر يبدّله. ده نفس الشكل اللي البرامج الضارة بتستخدمه علشان تفضل على الجهاز.",
                                "ملف غير موقّع، وفي مكان يستطيع أي برنامج استبداله. وهذا هو الأسلوب نفسه الذي تستخدمه البرامج الضارة للبقاء على الجهاز.",
                                "An unsigned file in a place any program can replace. That is how malware stays on a computer."}
                         : Text{"ملف مش موقّع، فمش عارفين مين اللي عامله.", "ملف غير موقّع، فلا نعرف من أنشأه.",
                                "The file is not signed, so there is no telling who made it."};
        f.todo = {"دوّر على الـ SHA256 في VirusTotal. لو طلع سليم وإنت عارفه، ضيفه لقايمة السماح في Horus.",
                  "ابحث عن قيمة SHA256 في VirusTotal. إذا ثبت أنه سليم وتعرفه، فأضفه إلى قائمة السماح في Horus.",
                  "Look up the SHA256 on VirusTotal. If it is clean and you know it, add it to Horus's allow list."};
        f.evidence = {"Name: " + it.name, "Where: " + it.where, "RunAs: " + it.runAs, "Path: " + it.file.path,
                      "Signature: " + it.file.signature, "SHA256: " + it.file.sha256};
        out.push_back(f);
    }
    if (unsignedCount) *unsignedCount = n;
    return out;
}

static std::string baseName(const std::string& p) {
    const auto i = p.find_last_of("\\/");
    return lower(i == std::string::npos ? p : p.substr(i + 1));
}

/** The paths named in a command line's arguments that sit in a folder any program can write to. */
static std::vector<std::string> writableArgs(const std::string& args) {
    static const std::regex path(R"((?:[a-zA-Z]:|%[A-Za-z]+%)\\[^"'\s,;|<>]+(?: [^"'\s,;|<>\\]+)*(?:\\[^"'\s,;|<>]+)*)");
    std::vector<std::string> out;
    for (std::sregex_iterator i(args.begin(), args.end(), path), e; i != e; ++i) {
        std::string p = i->str();
        std::string l = lower(p);
        if (userWritable(p) || l.rfind("%appdata%", 0) == 0 || l.rfind("%localappdata%", 0) == 0 || l.rfind("%temp%", 0) == 0 ||
            l.rfind("%tmp%", 0) == 0 || l.rfind("%public%", 0) == 0 || l.rfind("%programdata%", 0) == 0)
            out.push_back(p);
    }
    return out;
}

std::vector<Finding> checkScriptHosts(const std::vector<Autostart>& items) {
    static const std::regex encoded(R"((^|\s)[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+[A-Za-z0-9+/=]{8,})", std::regex::icase);
    static const std::regex download(
        R"(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|net\.webclient|bitsadmin|certutil.*-urlcache|https?://|/i:\s*https?)",
        std::regex::icase);
    static const std::regex hidden(R"((^|\s)[-/]w(i|in|ind|indo|indow|indows|indowst\w*)?\s+(h|hi|hid|hidd|hidde|hidden|1)\b)", std::regex::icase);
    static const std::regex script(R"(\.(vbs|vbe|js|jse|wsf|wsh|hta|ps1|bat|cmd)$)", std::regex::icase);
    std::vector<Finding> out;
    for (const auto& it : items) {
        const std::string host = baseName(it.file.path);
        const bool ps = host == "powershell.exe" || host == "pwsh.exe";
        if (!ps && host != "cmd.exe" && host != "wscript.exe" && host != "cscript.exe" && host != "mshta.exe" && host != "rundll32.exe" &&
            host != "regsvr32.exe")
            continue;
        const std::string& cmd = it.command;
        const bool enc = ps && std::regex_search(cmd, encoded);
        const bool dl = std::regex_search(cmd, download);
        const auto paths = writableArgs(cmd);
        bool scriptThere = false;
        for (const auto& p : paths) scriptThere = scriptThere || std::regex_search(p, script);
        const bool hid = ps && std::regex_search(cmd, hidden);
        if (!enc && !dl && paths.empty() && !hid) continue;

        Finding f;
        f.key = "script-host:" + it.kind + ":" + it.name;
        f.attack = attackFor(it.kind);
        Text what;
        if (enc) { what = {"أمر PowerShell متشفّر", "أمر PowerShell مشفّر", "an encoded PowerShell command"}; f.attack.push_back("T1027"); f.attack.push_back("T1059.001"); }
        else if (dl) { what = {"أمر بينزّل حاجة من النت", "أمرًا ينزّل شيئًا من الإنترنت", "a command that downloads from the internet"}; f.attack.push_back(ps ? "T1059.001" : "T1218"); }
        else if (!paths.empty()) {
            what = scriptThere ? Text{"سكريبت من فولدر أي حد يقدر يكتب فيه", "سكريبت من مجلد يستطيع أي أحد الكتابة فيه", "a script from a folder anyone can write to"}
                               : Text{"ملف من فولدر أي حد يقدر يكتب فيه", "ملفًا من مجلد يستطيع أي أحد الكتابة فيه", "a file from a folder anyone can write to"};
            f.attack.push_back("T1218");
        }
        else { what = {"PowerShell في شباك مخفي", "PowerShell في نافذة مخفية", "PowerShell in a hidden window"}; f.attack.push_back("T1564.003"); }
        f.sev = (enc || dl || scriptThere) ? Sev::High : Sev::Med;
        f.ioc = enc || dl;
        f.title = kindName(it.kind) + " " + quoted(it.name) + Text{": بتشغّل ", ": تشغّل ", ": runs "} + what +
                  Text{" عن طريق ", " عبر ", " through "} + host;
        f.why = Text{"البرنامج نفسه (", "البرنامج نفسه (", "The program itself ("} + host +
                Text{") موقّع من مايكروسوفت، فالفحص بالتوقيع مش بيشوف حاجة. الخطر في الأمر اللي بيتشغّل بيه، "
                     "وده الشكل اللي البرامج الضارة بتستخدمه علشان تفضل على الجهاز من غير ملف واضح.",
                     ") موقّع من مايكروسوفت، فلا يكشف فحص التوقيع شيئًا. الخطر في الأمر الذي يُشغَّل به، "
                     "وهذا هو الأسلوب الذي تستخدمه البرامج الضارة للبقاء على الجهاز دون ملف ظاهر.",
                     ") is signed by Microsoft, so a signature check sees nothing. The danger is in the command it is given, "
                     "which is how malware stays on a computer without an obvious file."};
        f.todo = {"لو مش عارف مين عمل ده، صوّر الأمر واطلب متخصص قبل ما تمسحه. ماتشغّلش الأمر بإيدك.",
                  "إذا لم تكن تعرف من أنشأ هذا، فصوّر الأمر واطلب مساعدة مختص قبل حذفه. لا تشغّل الأمر بنفسك.",
                  "If you don't know who set this up, take a picture of the command and ask an expert before removing it. Do not run the command yourself."};
        std::string shown = cmd.size() > 400 ? cmd.substr(0, 400) + "…" : cmd;
        f.evidence = {"Name: " + it.name, "Where: " + it.where, "RunAs: " + it.runAs, "Program: " + it.file.path, "Command: " + shown};
        for (const auto& p : paths) f.evidence.push_back("Writable path: " + p);
        out.push_back(f);
    }
    return out;
}

std::string remoteTool(const std::string& text) {
    static const std::regex rx(
        "anydesk|teamviewer|rustdesk|screenconnect|connectwise|ultraviewer|supremo|splashtop|aeroadmin|ammyy|remoteutilities|rutserv|atera|"
        "dwagent|dwservice|getscreen|radmin|tightvnc|ultravnc|realvnc|zohoassist|parsec|meshagent",
        std::regex::icase);
    std::smatch m;
    return std::regex_search(text, m, rx) ? lower(m[0].str()) : "";
}

std::vector<Finding> checkRemoteTools(const std::vector<Autostart>& items) {
    std::map<std::string, std::vector<std::string>> seen;
    for (const auto& it : items) {
        const std::string t = remoteTool(it.name + " " + it.command);
        if (!t.empty()) seen[t].push_back(it.kind + ": " + it.name + " -> " + it.command);
    }
    std::vector<Finding> out;
    for (const auto& [tool, ev] : seen) {
        Finding f;
        f.key = "rat:" + tool;
        f.sev = Sev::Med;
        f.title = Text{"برنامج تحكم عن بُعد بيشتغل مع الجهاز: ", "برنامج تحكم عن بُعد يعمل مع الجهاز: ", "Remote-control program starts with the computer: "} + tool;
        f.why = {"برامج زي AnyDesk وTeamViewer بتخلّي حد تاني يشوف شاشتك ويتحكم في الجهاز. النصابين بيطلبوا تسطيبها بحجة الدعم الفني أو البنك.",
                 "برامج مثل AnyDesk وTeamViewer تتيح لشخص آخر رؤية شاشتك والتحكم في الجهاز. ويطلب المحتالون تثبيتها بحجة الدعم الفني أو البنك.",
                 "Programs like AnyDesk and TeamViewer let someone else see your screen and control the computer. Scammers ask people to install them, posing as tech support or the bank."};
        f.todo = {"لو إنت اللي مسطّبه وعارف مين بيدخل، سيبه. لو مش عارفه أو حد طلب منك تسطّبه في مكالمة، امسحه وغيّر باسورداتك من جهاز تاني.",
                  "إذا كنت أنت من ثبّته وتعرف من يتصل، فاتركه. وإذا لم تكن تعرفه أو طلب منك أحد تثبيته في مكالمة، فاحذفه وغيّر كلمات المرور من جهاز آخر.",
                  "If you installed it and know who connects, leave it. If you don't know it, or someone asked you to install it during a call, remove it and change your passwords from another device."};
        f.evidence = ev;
        f.attack = {"T1219"};
        out.push_back(f);
    }
    return out;
}

std::vector<Finding> checkAntivirus(const AvState& s) {
    std::vector<Finding> out;
    std::vector<std::string> others;
    for (const auto& p : s.products)
        if (!p.isDefender && p.enabled) others.push_back(p.name);

    if (s.defenderRead && (!s.realTime || !s.amService) && others.empty()) {
        Finding f;
        f.key = "defender-off";
        f.sev = Sev::Crit;
        f.ioc = true;
        f.title = {"الحماية اللحظية في Microsoft Defender مقفولة، ومفيش برنامج حماية تاني شغال",
                   "الحماية في الوقت الحقيقي في Microsoft Defender متوقفة، ولا يعمل برنامج حماية آخر",
                   "Microsoft Defender real-time protection is off, and no other antivirus is running"};
        f.why = {"أول حاجة أي برنامج ضار بيعملها إنه يقفل الحماية. والجهاز دلوقتي من غير أي حماية لحظية.",
                 "أول ما يفعله أي برنامج ضار هو إيقاف الحماية. والجهاز الآن بلا أي حماية في الوقت الحقيقي.",
                 "Switching protection off is the first thing malware does. The computer now has no real-time protection at all."};
        f.todo = {"شغّل الحماية اللحظية من أمن Windows. ولو اتقفلت تاني لوحدها، اعتبر الجهاز مخترق واطلب متخصص.",
                  "شغّل الحماية في الوقت الحقيقي من أمن Windows. وإذا توقفت مرة أخرى من تلقاء نفسها، فاعتبر الجهاز مخترقًا واطلب مختصًا.",
                  "Turn real-time protection on in Windows Security. If it switches itself off again, treat the computer as compromised and get an expert."};
        f.evidence = {std::string("RealTimeProtection = ") + (s.realTime ? "True" : "False"), std::string("AMServiceEnabled = ") + (s.amService ? "True" : "False"),
                      s.securityCenterRead ? "Other antivirus on: none" : "Other antivirus: Security Center not available"};
        f.attack = {"T1562.001"};
        out.push_back(f);
    }
    for (const auto& p : s.products) {
        if (p.isDefender) continue;
        if (!p.enabled && others.empty() && !(s.defenderRead && s.realTime)) {
            Finding f;
            f.key = "av-off:" + p.name;
            f.sev = Sev::High;
            f.title = Text{"برنامج الحماية ", "برنامج الحماية ", "Antivirus "} + quoted(p.name) +
                      Text{" متسطب بس مقفول", " مثبّت لكنه متوقف", " is installed but switched off"};
            f.why = {"برنامج حماية مقفول مش بيحمي، وكمان بيخلّي Windows يفتكر إن فيه حماية.",
                     "برنامج الحماية المتوقف لا يحمي، كما يجعل Windows يظن أن هناك حماية.",
                     "An antivirus that is off protects nothing, and it makes Windows believe there is protection."};
            f.todo = {"افتح البرنامج وشغّل الحماية، أو امسحه علشان Defender يشتغل مكانه.",
                      "افتح البرنامج وشغّل الحماية، أو احذفه ليعمل Defender مكانه.",
                      "Open it and turn protection on, or remove it so Defender takes over."};
            f.evidence = {"Product: " + p.name, "Enabled: False"};
            f.attack = {"T1562.001"};
            out.push_back(f);
        } else if (p.enabled && !p.upToDate) {
            Finding f;
            f.key = "av-outdated:" + p.name;
            f.sev = Sev::Med;
            f.title = Text{"برنامج الحماية ", "برنامج الحماية ", "Antivirus "} + quoted(p.name) + Text{" مش متحدّث", " غير محدَّث", " is out of date"};
            f.why = {"برنامج الحماية من غير تحديثات مش بيعرف البرامج الضارة الجديدة. وكتير بيحصل ده لما الاشتراك يخلص.",
                     "برنامج الحماية غير المحدَّث لا يتعرّف على البرامج الضارة الجديدة. ويحدث هذا كثيرًا عند انتهاء الاشتراك.",
                     "An antivirus without updates does not know new malware. This often happens when the subscription ends."};
            f.todo = {"حدّث البرنامج أو جدّد الاشتراك. لو مش هتجدّد، امسحه وDefender هيشتغل لوحده ببلاش.",
                      "حدّث البرنامج أو جدّد الاشتراك. وإذا لم تجدّده، فاحذفه وسيعمل Defender تلقائيًا ومجانًا.",
                      "Update it or renew the subscription. If you won't renew, remove it and Defender will take over for free."};
            f.evidence = {"Product: " + p.name, "UpToDate: False"};
            f.attack = {"T1562.001"};
            out.push_back(f);
        }
    }
    if (s.defenderRead && s.realTime && s.tamper.has_value() && !*s.tamper) {
        Finding f;
        f.key = "tamper-off";
        f.sev = Sev::High;
        f.title = {"Tamper Protection مقفولة", "الحماية من العبث (Tamper Protection) متوقفة", "Tamper Protection is off"};
        f.why = {"من غيرها أي برنامج بصلاحيات Administrator يقدر يقفل Defender.",
                 "من دونها يستطيع أي برنامج بصلاحيات المسؤول إيقاف Defender.",
                 "Without it, any program with administrator rights can switch Defender off."};
        f.todo = {"فعّلها من أمن Windows > الحماية من الفيروسات > إدارة الإعدادات.",
                  "فعّلها من أمن Windows > الحماية من الفيروسات والتهديدات > إدارة الإعدادات.",
                  "Turn it on in Windows Security > Virus & threat protection > Manage settings."};
        f.evidence = {"IsTamperProtected = False"};
        f.attack = {"T1562.001"};
        out.push_back(f);
    }
    if (s.defenderRead && s.realTime && s.signatureAgeDays > 7) {
        Finding f;
        f.key = "defender-signatures-old";
        f.sev = Sev::Med;
        const std::string days = std::to_string(s.signatureAgeDays);
        f.title = {"تعريفات Defender عمرها " + days + " يوم", "عمر تعريفات Defender " + days + " يومًا", "Defender's definitions are " + days + " days old"};
        f.why = {"التعريفات القديمة مش بتعرف البرامج الضارة الجديدة. غالبًا Windows Update واقف.",
                 "التعريفات القديمة لا تتعرّف على البرامج الضارة الجديدة. والأرجح أن Windows Update متوقف.",
                 "Old definitions do not know new malware. Windows Update has probably stopped."};
        f.todo = {"افتح أمن Windows > الحماية من الفيروسات > تحديثات الحماية، ودوس «ابحث عن تحديثات».",
                  "افتح أمن Windows > الحماية من الفيروسات والتهديدات > تحديثات الحماية، واضغط «التحقق من وجود تحديثات».",
                  "Open Windows Security > Virus & threat protection > Protection updates and click \"Check for updates\"."};
        f.evidence = {"AntivirusSignatureAge = " + std::to_string(s.signatureAgeDays)};
        f.attack = {"T1562.001"};
        out.push_back(f);
    }
    std::vector<std::string> ex;
    for (const auto& e : s.exclusions)
        if (!e.empty() && e.rfind("N/A", 0) != 0) ex.push_back(e);
    if (!ex.empty()) {
        std::vector<std::string> writable;
        for (const auto& e : ex) {
            const std::string l = lower(e);
            if (userWritable(e) || l.rfind("%appdata%", 0) == 0 || l.rfind("%localappdata%", 0) == 0 || l.rfind("%temp%", 0) == 0 ||
                l.rfind("%userprofile%", 0) == 0 || l.rfind("%programdata%", 0) == 0 || l == "c:\\" || l == "c:" || l.rfind("c:\\users", 0) == 0 ||
                l == "*.exe" || l == "*.dll" || l == "*.ps1" || l == "*.vbs" || l == "*.js" || l == "*.bat" || l == "*.scr")
                writable.push_back(e);
        }
        Finding f;
        f.key = "defender-exclusions";
        f.sev = writable.empty() ? Sev::Med : Sev::High;
        const std::string n = std::to_string(ex.size());
        f.title = Text{"Defender مستثني " + n + " من الفحص", "يستثني Defender " + n + " من الفحص", "Defender skips " + n + " exclusions when scanning"} +
                  (writable.empty() ? Text{}
                                    : Text{"، منهم أماكن أو أنواع ملفات أي برنامج يقدر يستخدمها", "، منها أماكن أو أنواع ملفات يستطيع أي برنامج استخدامها",
                                           ", some of them places or file types any program can use"});
        f.why = {"أي ملف في مكان مستثنى مش بيتفحص. والبرامج الضارة بتضيف استثناءات لنفسها، أو بتدوّر على الموجودة.",
                 "لا يُفحص أي ملف في مكان مستثنى. والبرامج الضارة تضيف استثناءات لنفسها، أو تبحث عن الاستثناءات الموجودة.",
                 "Nothing in an excluded place is scanned. Malware adds exclusions for itself, or looks for existing ones."};
        f.todo = {"راجع كل استثناء من أمن Windows > الحماية من الفيروسات > الاستثناءات. خلّي اللي إنت عارفه وشيل الباقي.",
                  "راجع كل استثناء من أمن Windows > الحماية من الفيروسات والتهديدات > الاستثناءات. أبقِ ما تعرفه واحذف الباقي.",
                  "Review each one in Windows Security > Virus & threat protection > Exclusions. Keep the ones you know and remove the rest."};
        f.evidence = {"Exclusions: " + std::to_string(ex.size())};
        for (size_t i = 0; i < ex.size() && i < 12; ++i) f.evidence.push_back("Exclusion: " + ex[i]);
        for (const auto& w : writable) f.evidence.push_back("Risky: " + w);
        f.attack = {"T1562.001"};
        out.push_back(f);
    }
    if (!s.threats.empty()) {
        Finding f;
        f.key = "defender-threats";
        f.sev = s.activeThreats ? Sev::Crit : Sev::High;
        f.ioc = s.activeThreats > 0;
        const std::string n = std::to_string(s.threats.size());
        f.title = Text{"Defender لقى " + n + " تهديد على الجهاز", "عثر Defender على " + n + " تهديد على الجهاز", "Defender found " + n + " threats on the computer"} +
                  (s.activeThreats ? Text{"، منهم اللي لسه نشط أو اشتغل", "، بعضها ما زال نشطًا أو سبق تشغيله", ", some still active or already run"} : Text{});
        f.why = {"تهديد اشتغل أو لسه نشط معناه إن فيه برنامج ضار اشتغل فعلًا على الجهاز.",
                 "التهديد الذي عمل أو ما زال نشطًا يعني أن برنامجًا ضارًا عمل فعلًا على الجهاز.",
                 "A threat that ran or is still active means malware actually ran on this computer."};
        f.todo = {"افتح أمن Windows > محفوظات الحماية، واتأكد إن كل تهديد اتشال، واعمل فحص كامل (Full scan).",
                  "افتح أمن Windows > محفوظات الحماية، وتأكد من إزالة كل تهديد، ثم أجرِ فحصًا كاملًا (Full scan).",
                  "Open Windows Security > Protection history, make sure each threat was removed, and run a full scan."};
        for (size_t i = 0; i < s.threats.size() && i < 8; ++i) f.evidence.push_back(s.threats[i]);
        f.attack = {"T1204"};
        out.push_back(f);
    }
    return out;
}

std::vector<Finding> checkFirewall(const std::vector<FirewallProfile>& profiles, const std::vector<FirewallRule>& rules) {
    std::vector<Finding> out;
    for (const auto& p : profiles) {
        const bool pub = lower(p.name) == "public";
        if (!p.enabled) {
            Finding f;
            f.key = "firewall-off:" + p.name;
            f.sev = pub ? Sev::High : Sev::Med;
            f.title = Text{"الـ Firewall مقفول على شبكات ", "جدار الحماية متوقف على شبكات ", "The firewall is off on "} + p.name +
                      Text{"", "", " networks"};
            f.why = pub ? Text{"شبكات Public زي الكافيهات والمطارات، وأي حد عليها يقدر يوصل للجهاز مباشرة.",
                               "شبكات Public مثل المقاهي والمطارات، ويستطيع أي متصل بها الوصول إلى الجهاز مباشرة.",
                               "Public networks are cafés and airports, and anyone on them can reach the computer directly."}
                        : Text{"من غير Firewall أي جهاز على نفس الشبكة يقدر يوصل للخدمات اللي على جهازك.",
                               "من دون جدار الحماية يستطيع أي جهاز على الشبكة نفسها الوصول إلى الخدمات على جهازك.",
                               "Without a firewall, any device on the same network can reach the services on your computer."};
            f.todo = {"شغّله من أمن Windows > جدار الحماية وحماية الشبكة.", "شغّله من أمن Windows > جدار الحماية وحماية الشبكة.",
                      "Turn it on in Windows Security > Firewall & network protection."};
            f.evidence = {"Profile: " + p.name, "Enabled: False"};
            f.attack = {"T1562.004"};
            out.push_back(f);
        } else if (!p.inboundBlocked) {
            Finding f;
            f.key = "firewall-inbound-allow:" + p.name;
            f.sev = pub ? Sev::High : Sev::Med;
            f.title = Text{"الـ Firewall على شبكات " + p.name + " بيسمح بأي اتصال داخل من الأول",
                           "جدار الحماية على شبكات " + p.name + " يسمح بأي اتصال وارد افتراضيًا",
                           "The firewall on " + p.name + " networks allows any incoming connection by default"};
            f.why = {"الوضع الطبيعي إنه يمنع أي اتصال داخل إلا اللي ليه قاعدة. كده هو شغال بالاسم بس.",
                     "الوضع الطبيعي أن يمنع أي اتصال وارد إلا ما له قاعدة. وبهذا الإعداد يعمل بالاسم فقط.",
                     "Normally it blocks every incoming connection that has no rule. Set like this, it is a firewall in name only."};
            f.todo = {"رجّع إعدادات الـ Firewall للافتراضي من أمن Windows > جدار الحماية > استعادة الإعدادات الافتراضية.",
                      "أعد إعدادات جدار الحماية إلى الافتراضي من أمن Windows > جدار الحماية > استعادة الإعدادات الافتراضية.",
                      "Restore the firewall defaults in Windows Security > Firewall & network protection > Restore firewalls to default."};
            f.evidence = {"Profile: " + p.name, "DefaultInboundAction: Allow"};
            f.attack = {"T1562.004"};
            out.push_back(f);
        }
    }
    std::vector<std::string> user, broad;
    for (const auto& r : rules) {
        if (r.builtIn || r.program.empty() || lower(r.program) == "any") continue;
        const std::string line = r.name + " -> " + r.program + " (" + r.profiles + ", " + r.protocol + ")";
        if (userWritable(r.program)) user.push_back(line);
        else if (lower(r.profiles) == "any" && lower(r.protocol) == "any") broad.push_back(line);
    }
    if (!user.empty()) {
        Finding f;
        f.key = "firewall-user-programs";
        f.sev = Sev::Med;
        f.title = Text{"قواعد Firewall بتسمح بالاتصالات الداخلة لبرامج في فولدرات المستخدم (",
                       "قواعد في جدار الحماية تسمح بالاتصالات الواردة لبرامج في مجلدات المستخدم (",
                       "Firewall rules allow incoming connections to programs in user folders ("} + std::to_string(user.size()) + ")";
        f.why = {"البرامج اللي في Downloads أو AppData أو Temp مش متسطبة رسميًا، وفتح الـ Firewall ليها خطر.",
                 "البرامج الموجودة في Downloads أو AppData أو Temp ليست مثبّتة رسميًا، وفتح جدار الحماية لها خطر.",
                 "Programs in Downloads, AppData or Temp are not properly installed, and opening the firewall to them is risky."};
        f.todo = {"امسح القواعد دي لو مش عارف البرنامج.", "احذف هذه القواعد إذا لم تكن تعرف البرنامج.", "Remove these rules if you don't know the program."};
        for (size_t i = 0; i < user.size() && i < 8; ++i) f.evidence.push_back(user[i]);
        f.attack = {"T1562.004"};
        out.push_back(f);
    }
    if (!broad.empty()) {
        Finding f;
        f.key = "firewall-broad";
        f.sev = Sev::Med;
        f.title = Text{"قواعد Firewall مفتوحة على كل الشبكات وكل البروتوكولات (", "قواعد في جدار الحماية مفتوحة على كل الشبكات وكل البروتوكولات (",
                       "Firewall rules open on every network and every protocol ("} + std::to_string(broad.size()) + ")";
        f.why = {"القواعد دي بتسمح بالاتصال بالبرنامج حتى وإنت على شبكة عامة زي كافيه أو مطار.",
                 "تسمح هذه القواعد بالاتصال بالبرنامج حتى وأنت على شبكة عامة مثل مقهى أو مطار.",
                 "These rules let others connect to the program even when you are on a public network such as a café or an airport."};
        f.todo = {"قصّر كل قاعدة على Private بس، أو امسحها لو البرنامج مش محتاجها.", "اقصر كل قاعدة على شبكات Private فقط، أو احذفها إذا لم يحتجها البرنامج.",
                  "Limit each rule to Private networks, or remove it if the program does not need it."};
        for (size_t i = 0; i < broad.size() && i < 8; ++i) f.evidence.push_back(broad[i]);
        f.attack = {"T1133"};
        out.push_back(f);
    }
    return out;
}

static std::string esc(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
                else o += static_cast<char>(c);
        }
    }
    return o;
}

static std::string text(const Text& t) {
    return "{\"eg\":\"" + esc(t.eg) + "\",\"ar\":\"" + esc(t.ar) + "\",\"en\":\"" + esc(t.en) + "\"}";
}

std::string toJson(const std::vector<Finding>& fs) {
    static const char* sev[] = {"low", "med", "high", "crit"};
    auto arr = [](const std::vector<std::string>& v) {
        std::string o = "[";
        for (size_t i = 0; i < v.size(); ++i) o += (i ? "," : "") + std::string("\"") + esc(v[i]) + "\"";
        return o + "]";
    };
    std::string o = "{\"findings\":[";
    for (size_t i = 0; i < fs.size(); ++i) {
        const auto& f = fs[i];
        o += (i ? "," : "");
        o += "{\"key\":\"" + esc(f.key) + "\",\"sev\":\"" + sev[static_cast<int>(f.sev)] + "\",\"ioc\":" + (f.ioc ? "true" : "false") +
             ",\"title\":" + text(f.title) + ",\"why\":" + text(f.why) + ",\"todo\":" + text(f.todo) +
             ",\"evidence\":" + arr(f.evidence) + ",\"attack\":" + arr(f.attack) + "}";
    }
    return o + "]}";
}

}  // namespace horus
