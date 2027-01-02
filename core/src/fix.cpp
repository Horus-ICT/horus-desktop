// Fixes with consent: the portable part (which fix fits which finding). See horus/fix.h.
#include "horus/fix.h"
#include <array>

namespace horus::fix {
namespace {

struct Setting { const char* uri; Text label; };

const std::array<Setting, 8> kSettings = {{
    {"windowsdefender://threat", {"افتح أمان Windows", "افتح أمان Windows", "Open Windows Security"}},
    {"windowsdefender://threatsettings", {"افتح إعدادات الحماية من الفيروسات", "افتح إعدادات الحماية من الفيروسات", "Open virus protection settings"}},
    {"windowsdefender://network", {"افتح إعدادات الجدار الناري", "افتح إعدادات جدار الحماية", "Open firewall settings"}},
    {"ms-settings:otherusers", {"افتح إعدادات الحسابات", "افتح إعدادات الحسابات", "Open account settings"}},
    {"ms-settings:network-wifi", {"افتح إعدادات الواي فاي", "افتح إعدادات Wi-Fi", "Open Wi-Fi settings"}},
    {"ms-settings:network-proxy", {"افتح إعدادات البروكسي", "افتح إعدادات الوكيل", "Open proxy settings"}},
    {"ms-settings:startupapps", {"افتح برامج بدء التشغيل", "افتح تطبيقات بدء التشغيل", "Open startup apps"}},
    {"taskschd.msc", {"افتح جدولة المهام", "افتح برنامج جدولة المهام", "Open Task Scheduler"}},
}};

Action settings(const char* uri) {
    Action a;
    for (const auto& s : kSettings)
        if (std::string(s.uri) == uri) { a.kind = Kind::Settings; a.uri = s.uri; a.label = s.label; }
    return a;
}

bool startsWith(const std::string& s, const std::string& p) { return s.rfind(p, 0) == 0; }

}  // namespace

bool knownUri(const std::string& uri) {
    for (const auto& s : kSettings)
        if (uri == s.uri) return true;
    return false;
}

Where parseWhere(const std::string& in) {
    Where w;
    std::string s = in;
    const std::string tail = " (32-bit)";
    if (s.size() > tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0) { w.wow32 = true; s.resize(s.size() - tail.size()); }
    const auto slash = s.find('\\');
    if (slash == std::string::npos) return w;
    w.hive = s.substr(0, slash);
    w.subkey = s.substr(slash + 1);
    if (w.hive != "HKCU" && w.hive != "HKLM") return w;
    if (w.wow32 && w.hive != "HKLM") return w;
    const std::string l = lower(w.subkey);
    w.ok = l == "software\\microsoft\\windows\\currentversion\\run" || l == "software\\microsoft\\windows\\currentversion\\runonce";
    return w;
}

Action forFinding(const Finding& f) {
    const std::string& k = f.key;
    if (k == "defender-off" || k == "defender-signatures-old" || k == "defender-threats") return settings("windowsdefender://threat");
    if (k == "tamper-off" || k == "defender-exclusions") return settings("windowsdefender://threatsettings");
    if (startsWith(k, "firewall-")) return settings("windowsdefender://network");
    if (k == "guest-enabled" || k == "extra-admins" || k == "password-not-required") return settings("ms-settings:otherusers");
    if (k == "wifi-weak") return settings("ms-settings:network-wifi");
    if (k == "network-redirect") return settings("ms-settings:network-proxy");
    if (startsWith(k, "startup-") || startsWith(k, "script-host:startup:")) return settings("ms-settings:startupapps");
    if (startsWith(k, "task-") || startsWith(k, "script-host:task:")) return settings("taskschd.msc");
    std::string name;
    if (startsWith(k, "run-unsigned:")) name = k.substr(13);
    else if (startsWith(k, "run-missing:")) name = k.substr(12);
    else if (startsWith(k, "script-host:run:")) name = k.substr(16);
    if (name.empty()) return {};
    Action a;
    for (const auto& e : f.evidence)
        if (startsWith(e, "Where: ")) a.where = parseWhere(e.substr(7));
    if (!a.where.ok) return settings("ms-settings:startupapps");   // not a Run key we know: the person removes it in Settings
    a.kind = Kind::RemoveRun;
    a.value = name;
    a.admin = a.where.hive == "HKLM";
    a.label = {"شيله من بدء التشغيل", "أزله من بدء التشغيل", "Remove from startup"};
    a.confirm = Text{"Horus هيشيل ", "سيزيل Horus ", "Horus will remove "} + quoted(name) +
                Text{" من البرامج اللي بتشتغل مع الدخول. البرنامج نفسه مش هيتمسح، وHorus هيحتفظ بنسخة من الإعداد عشان ترجّعه لو حبيت.",
                     " من البرامج التي تعمل عند تسجيل الدخول. لن يُحذف البرنامج نفسه، وسيحتفظ Horus بنسخة من الإعداد لتستعيده إن أردت.",
                     " from the programs that start at sign-in. The program itself is not deleted, and Horus keeps a copy of the setting so you can undo it."} +
                (a.admin ? Text{" Windows هيطلب إذنك.", " سيطلب Windows إذنك.", " Windows will ask for your permission."} : Text{});
    return a;
}

const std::vector<Hardening>& hardenings() {
    static const std::vector<Hardening> k = {
        {"disable-rdp", "SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections", 1, false,
         {"محدش هيقدر يدخل على الجهاز ده بـ Remote Desktop، ولا إنت من بره.", "لن يستطيع أحد الدخول إلى هذا الجهاز عبر Remote Desktop، ولا أنت من الخارج.", "Nobody will be able to reach this PC with Remote Desktop, including you from outside."}},
        {"disable-smbv1", "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1", 0, false,
         {"أجهزة قديمة جدًا ممكن متشوفش الملفات المشتركة. محتاج إعادة تشغيل.", "قد لا ترى أجهزة قديمة جدًا الملفات المشتركة. يلزم إعادة التشغيل.", "Very old devices may not see shared files. Needs a restart."}},
        {"enable-smb-signing", "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "RequireSecuritySignature", 1, false,
         {"أجهزة أو طابعات قديمة ممكن متوصلش للملفات المشتركة على الجهاز ده.", "قد لا تصل أجهزة أو طابعات قديمة إلى الملفات المشتركة على هذا الجهاز.", "Old devices or scanners may not reach the files shared from this PC."}},
        {"enable-lsa-ppl", "SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL", 1, false,
         {"بعض برامج الكروت الذكية أو تسجيل الدخول القديمة ممكن تقف. محتاج إعادة تشغيل.", "قد تتوقف بعض برامج البطاقات الذكية أو تسجيل الدخول القديمة. يلزم إعادة التشغيل.", "Some old smart-card or sign-in add-ons may stop working. Needs a restart."}},
        {"enable-driver-blocklist", "SYSTEM\\CurrentControlSet\\Control\\CI\\Config", "VulnerableDriverBlocklistEnable", 1, true,
         {"تعريف قديم فيه ثغرة معروفة ممكن ميشتغلش. محتاج إعادة تشغيل.", "قد لا يعمل تعريف قديم فيه ثغرة معروفة. يلزم إعادة التشغيل.", "An old driver with a known flaw may not load. Needs a restart."}},
        {"disable-llmnr", "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast", 0, true,
         {"أجهزة في البيت ممكن متظهرش بالاسم، وتفضل شغالة بالعنوان.", "قد لا تظهر أجهزة في المنزل بالاسم، وتبقى تعمل بالعنوان.", "Some devices at home may not be found by name; they still work by address."}},
        {"disable-webclient", "SYSTEM\\CurrentControlSet\\Services\\WebClient", "Start", 4, false,
         {"فولدرات الشبكة اللي بتفتح بـ WebDAV هتقف. محتاج إعادة تشغيل.", "ستتوقف مجلدات الشبكة التي تعمل عبر WebDAV. يلزم إعادة التشغيل.", "Network folders opened over WebDAV will stop. Needs a restart."}},
        {"block-wsh", "SOFTWARE\\Microsoft\\Windows Script Host\\Settings", "Enabled", 0, true,
         {"ملفات ‎.vbs و‎.js مش هتشتغل، وده يشمل سكربتات بعض الطابعات والشركات.", "لن تعمل ملفات ‎.vbs و‎.js، ويشمل ذلك برامج نصية لبعض الطابعات والشركات.", ".vbs and .js files will not run, including the scripts some printers and companies use."}},
        {"enable-pua", "", "PUAProtection", 1, false,
         {"Defender هيوقف برامج إعلانية وبرامج كراك كان بيسيبها.", "سيوقف Defender برامج إعلانية وبرامج كسر حماية كان يتركها.", "Defender will stop adware and cracks it used to let through."}},
        {"enable-cfa", "", "EnableControlledFolderAccess", 1, false,
         {"برامج مش معروفة لـ Windows مش هتقدر تحفظ في Documents وPictures وDesktop لحد ما تسمحلها.", "لن تستطيع البرامج غير المعروفة لـ Windows الحفظ في Documents وPictures وDesktop حتى تسمح لها.", "Programs Windows does not know cannot save in Documents, Pictures or Desktop until you allow them."}},
    };
    return k;
}

const Hardening* hardening(const std::string& action) {
    for (const auto& h : hardenings()) if (action == h.action) return &h;
    return nullptr;
}

}  // namespace horus::fix
