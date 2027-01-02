// See horus/lockdown.h.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/lockdown.h"

namespace horus::lockdown {

const std::vector<Lock>& locks() {
    static const std::vector<Lock> v = {
        {"network", {"اتصال أي جهاز تاني بجهازك", "اتصال أي جهاز آخر بجهازك", "Connections from other devices to this PC"},
         {"مشاركة الملفات والطابعة من جهازك، والبث عليه من الموبايل.", "مشاركة الملفات والطابعة من جهازك، والبث إليه من الهاتف.", "Sharing files or a printer from this PC, and casting to it."}},
        {"remote", {"التحكم في الجهاز بـ Remote Desktop", "التحكم في الجهاز عبر Remote Desktop", "Control of this PC by Remote Desktop"},
         {"محدش هيقدر يدخل على الجهاز من بعيد، ولا إنت.", "لن يستطيع أحد الدخول إلى الجهاز عن بُعد، ولا أنت.", "Nobody can sign in to this PC from afar, you included."}},
        {"names", {"خدعة أسماء الأجهزة على الشبكة (LLMNR)", "خدعة أسماء الأجهزة على الشبكة (LLMNR)", "Name tricks on the local network (LLMNR)"},
         {"ممكن جهاز قديم على شبكة البيت مايظهرش باسمه.", "قد لا يظهر جهاز قديم على شبكة المنزل باسمه.", "An old device at home may not be found by its name."}},
        {"sites", {"المواقع الخبيثة المعروفة", "المواقع الخبيثة المعروفة", "Known malicious websites"},
         {"نادرًا ما بيتقفل موقع سليم.", "نادرًا ما يُحجب موقع سليم.", "Rarely, a good site is blocked too."}},
        {"files", {"تغيير المستندات والصور من برنامج غير معروف", "تغيير المستندات والصور من برنامج غير معروف", "Changes to documents and pictures by unknown programs"},
         {"برنامج بيحفظ في المستندات ممكن يتمنع لحد ما تسمح له من Windows Security.", "قد يُمنع برنامج يحفظ في المستندات حتى تسمح له من Windows Security.", "A program that saves to Documents may be stopped until you allow it in Windows Security."}},
        {"scripts", {"سكربتات ويندوز (VBS وJS)", "نصوص ويندوز البرمجية (VBS وJS)", "Windows scripts (VBS, JS)"},
         {"سكربتات شغل قديمة مش هتفتح.", "لن تعمل نصوص برمجية قديمة للعمل.", "Old work scripts will not open."}},
        {"fetch", {"أدوات ويندوز اللي الفيروسات بتنزّل بيها", "أدوات ويندوز التي تستخدمها الفيروسات للتنزيل", "Windows tools that malware downloads with"},
         {"PowerShell والأدوات دي مش هتدخل النت. المتصفح وبرامجك عادي.", "لن تتصل PowerShell وهذه الأدوات بالإنترنت. المتصفح وبرامجك تعمل عاديًا.", "PowerShell and these tools stay off the internet. Your browser and programs work as usual."}},
        {"macros", {"الماكرو في ملفات Office الجاية من النت", "وحدات الماكرو في ملفات Office القادمة من الإنترنت", "Macros in Office files from the internet"},
         {"ملف Excel فيه ماكرو جالك من بره هيفتح من غير الماكرو.", "سيُفتح ملف Excel القادم من الخارج دون وحدات الماكرو.", "An Excel file with macros that came from outside opens without them."}},
        {"usb", {"التشغيل التلقائي للفلاشات", "التشغيل التلقائي لوحدات USB", "AutoPlay of USB drives"},
         {"هتفتح الفلاشة بإيدك.", "ستفتح وحدة USB بنفسك.", "You open the drive yourself."}},
    };
    return v;
}

const Lock* lock(const std::string& id) {
    for (const auto& l : locks()) if (id == l.id) return &l;
    return nullptr;
}

const std::vector<Setting>& settings() {
    static const std::vector<Setting> v = {
        {"remote", false, "SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections", 1},
        {"names", false, "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast", 0},
        {"scripts", false, "SOFTWARE\\Microsoft\\Windows Script Host\\Settings", "Enabled", 0},
        {"macros", true, "Software\\Policies\\Microsoft\\office\\16.0\\word\\security", "blockcontentexecutionfrominternet", 1},
        {"macros", true, "Software\\Policies\\Microsoft\\office\\16.0\\excel\\security", "blockcontentexecutionfrominternet", 1},
        {"macros", true, "Software\\Policies\\Microsoft\\office\\16.0\\powerpoint\\security", "blockcontentexecutionfrominternet", 1},
        {"usb", false, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoDriveTypeAutoRun", 255},
    };
    return v;
}

const std::vector<std::string>& fetchers() {
    static const std::vector<std::string> v = {"mshta.exe", "certutil.exe", "bitsadmin.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "rundll32.exe", "hh.exe",
                                               "cmstp.exe", "installutil.exe", "msbuild.exe", "WindowsPowerShell\\v1.0\\powershell.exe"};
    return v;
}

const char* name(State s) {
    switch (s) {
        case State::Closed: return "closed";
        case State::AlreadyClosed: return "already";
        case State::Unavailable: return "unavailable";
        case State::Failed: return "failed";
        case State::Opened: return "opened";
        case State::Open: break;
    }
    return "open";
}

std::optional<int64_t> until(int hours, int64_t now) {
    if (hours < 0 || hours > kMostHours || now <= 0) return std::nullopt;
    return hours ? now + int64_t{hours} * 3600 : 0;
}
bool over(int64_t u, int64_t now) { return u > 0 && now >= u; }

std::string keep(const Before& b) { return b.has ? std::to_string(b.value) : "none"; }
std::optional<Before> kept(const std::string& t) {
    if (t == "none") return Before{};
    if (t.empty() || t.size() > 10) return std::nullopt;
    uint64_t v = 0;
    for (const char c : t) { if (c < '0' || c > '9') return std::nullopt; v = v * 10 + static_cast<uint64_t>(c - '0'); }
    if (v > 0xFFFFFFFFull) return std::nullopt;
    return Before{true, static_cast<uint32_t>(v)};
}

std::vector<Text> costsHere(const Facts& f) {
    std::vector<Text> out;
    auto join = [](const std::vector<std::string>& v) { std::string s; for (size_t i = 0; i < v.size() && i < 4; ++i) s += (i ? ", " : "") + v[i]; return v.size() > 4 ? s + "…" : s; };
    if (!f.shares.empty()) {
        const std::string n = join(f.shares);
        out.push_back({"جهازك مشارك ده على الشبكة، والمشاركة هتقف: " + n, "جهازك يشارك هذا على الشبكة، وستتوقف المشاركة: " + n, "This PC shares these on the network, and sharing will stop: " + n});
    }
    if (f.remoteDesktop) out.push_back({"Remote Desktop مفتوح على جهازك دلوقتي وهيتقفل. لو إنت داخل بيه حالًا، هتخرج ومش هتعرف ترجع.", "Remote Desktop مفتوح على جهازك الآن وسيُغلق. إن كنت متصلًا به الآن فستخرج ولن تستطيع العودة.",
                                        "Remote Desktop is open on this PC and will be closed. If you are using it now, you will be cut off and cannot come back."});
    if (!f.scripts.empty()) {
        const std::string n = join(f.scripts);
        out.push_back({"سكربتات بتفتح مع ويندوز ومش هتشتغل: " + n, "نصوص برمجية تبدأ مع ويندوز ولن تعمل: " + n, "Scripts that start with Windows and will not run: " + n});
    }
    if (f.managed) out.push_back({"الجهاز ده تابع لشركة. المواقع هتفضل على إعداد الشركة.", "هذا الجهاز تابع لشركة. ستبقى المواقع على إعداد الشركة.", "This PC belongs to a company network. The website filter stays as the company set it."});
    if (!f.defender) out.push_back({"حماية المستندات محتاجة Microsoft Defender وهو مش شغّال هنا، فالباب ده هيفضل مفتوح.", "حماية المستندات تحتاج Microsoft Defender وهو لا يعمل هنا، فسيبقى هذا الباب مفتوحًا.",
                                    "Protecting documents needs Microsoft Defender, which is not running here, so that door stays open."});
    return out;
}

}  // namespace horus::lockdown
