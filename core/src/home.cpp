// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/home.h"

#include <cctype>
#include <regex>

namespace horus::home {

std::string vendor(const std::string& mac, const horus::intel::Pack& pack) {
    std::string h;
    for (char c : mac) if (std::isxdigit(static_cast<unsigned char>(c))) h += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (h.size() < 6) return {};
    const int b1 = std::stoi(h.substr(0, 2), nullptr, 16);
    if (b1 & 2) return "Random MAC (usually a phone)";
    const auto it = pack.oui.find(h.substr(0, 6));
    return it == pack.oui.end() ? std::string() : it->second;
}

std::vector<Finding> checkDevices(const std::vector<Device>& devices, const horus::intel::Pack& pack) {
    // makers of the cameras, recorders (DVR/NVR) and smart plugs common in Egyptian homes
    static const std::regex cams(R"(Hikvision|Dahua|Uniview|EZVIZ|Imou|Tuya|Reolink|Wyze|Xiongmai|Shenzhen TVT|Jovision)", std::regex::icase);
    std::vector<std::string> ev;
    for (const auto& d : devices) {
        if (d.gateway) continue;
        const std::string v = vendor(d.mac, pack);
        if (!v.empty() && std::regex_search(v, cams)) ev.push_back(d.ip + "  " + d.mac + "  " + v);
    }
    std::vector<Finding> out;
    if (ev.empty()) return out;
    Finding f;
    f.key = "iot-cameras";
    f.sev = Sev::Low;
    f.title = Text{"كاميرات أو أجهزة ذكية على شبكة البيت (", "كاميرات أو أجهزة ذكية على شبكة المنزل (", "Cameras or smart devices on the home network ("} +
              std::to_string(ev.size()) + ")";
    f.why = {"الكاميرات والأجهزة الذكية من أكتر الأجهزة اللي بتتخترق في البيوت، لأن باسوردها الافتراضي بيفضل زي ما هو والسوفت وير بتاعها مش بيتحدّث.",
             "الكاميرات والأجهزة الذكية من أكثر الأجهزة تعرضًا للاختراق في المنازل، لأن كلمة مرورها الافتراضية تبقى كما هي ولا يُحدَّث برنامجها الثابت.",
             "Cameras and smart devices are among the most hacked devices in homes, because their default password stays unchanged and their firmware is not updated."};
    f.todo = {"غيّر الباسورد الافتراضي لكل جهاز، وحدّث السوفت وير بتاعه، واقفل الوصول ليه من برّه البيت لو مش محتاجه.",
              "غيّر كلمة المرور الافتراضية لكل جهاز، وحدّث برنامجه الثابت، وأوقف الوصول إليه من خارج المنزل إذا لم تكن تحتاجه.",
              "Change each device's default password, update its firmware, and turn off access from outside the home if you don't need it."};
    f.evidence = ev;
    f.attack = {"T1133"};
    out.push_back(f);
    return out;
}

std::vector<Finding> checkPortMappings(const std::vector<PortMapping>& maps) {
    std::vector<Finding> out;
    if (maps.empty()) return out;
    // remote desktop, SMB/NetBIOS/RPC, SSH, Telnet, FTP, VNC, databases, MikroTik, TR-069, RTSP and Dahua/Hikvision camera ports
    static const std::regex risky(R"(^(3389|445|139|135|22|23|21|5900|5800|3306|1433|5432|8291|7547|554|37777|8000)$)");
    bool bad = false;
    Finding f;
    f.key = "upnp-forwards";
    for (size_t i = 0; i < maps.size(); ++i) {
        const auto& m = maps[i];
        bad = bad || std::regex_match(m.internalPort, risky) || std::regex_match(m.externalPort, risky);
        if (i < 12)
            f.evidence.push_back(m.protocol + " " + m.externalPort + " -> " + m.internalClient + ":" + m.internalPort + "  " + m.description + (m.enabled ? "" : " (disabled)"));
    }
    f.sev = bad ? Sev::High : Sev::Med;
    f.title = Text{"الراوتر فاتح بورتات من النت لأجهزة جوه البيت (", "الراوتر يفتح منافذ من الإنترنت إلى أجهزة داخل المنزل (",
                   "The router opens ports from the internet to devices at home ("} + std::to_string(maps.size()) + ")";
    f.why = bad ? Text{"فيه بورتات خطيرة مفتوحة للنت، زي Remote Desktop أو مشاركة الملفات أو الكاميرات. أي حد على النت يقدر يحاول يدخل منها.",
                       "توجد منافذ خطيرة مفتوحة على الإنترنت، مثل سطح المكتب البعيد أو مشاركة الملفات أو الكاميرات. ويستطيع أي أحد على الإنترنت محاولة الدخول منها.",
                       "Dangerous ports are open to the internet, such as Remote Desktop, file sharing or cameras. Anyone on the internet can try to get in through them."}
                : Text{"برامج فتحت بورتات على الراوتر لوحدها عن طريق UPnP، وده بيخلي أجهزة جوه البيت ظاهرة للنت.",
                       "فتحت برامج منافذ على الراوتر تلقائيًا عبر UPnP، مما يجعل أجهزة داخل المنزل ظاهرة على الإنترنت.",
                       "Programs opened ports on the router by themselves through UPnP, which makes devices at home visible from the internet."};
    f.todo = {"ادخل على صفحة الراوتر (غالبًا 192.168.1.1)، وامسح الـ port forwards اللي مش محتاجها، واقفل UPnP.",
              "ادخل إلى صفحة إعدادات الراوتر (غالبًا 192.168.1.1)، واحذف إعادة توجيه المنافذ (port forwards) التي لا تحتاجها، وأوقف UPnP.",
              "Open the router's page (often 192.168.1.1), remove the port forwards you don't need, and turn UPnP off."};
    f.attack = {"T1133", "T1190"};
    out.push_back(f);
    return out;
}

}  // namespace horus::home
