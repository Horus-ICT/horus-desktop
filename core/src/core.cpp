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
        static const std::regex ext(R"(^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|com|scr))(\s|$|,))", std::regex::icase);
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

std::string judge(const FileInfo& f) {
    if (f.path.empty()) return "none";
    if (!f.exists) return "missing";
    if (f.signature == "Valid") return "ok";
    const std::string l = lower(f.path);
    if (contains(l, "\\windowsapps\\")) return "ok";
    auto ends = [&](const char* e) { const std::string s(e); return l.size() >= s.size() && l.compare(l.size() - s.size(), s.size(), s) == 0; };
    if (ends(".lnk")) return "ok";
    for (const char* e : {".bat", ".cmd", ".ps1", ".vbs", ".js"})
        if (ends(e)) return userWritable(f.path) ? "script-writable" : "ok";
    return "unsigned";
}

static const char* kindName(const std::string& k) {
    if (k == "service") return "خدمة";
    if (k == "task") return "مهمة مجدولة";
    return "برنامج بيشتغل مع الدخول";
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
        const std::string kind = kindName(it.kind);
        const bool system = lower(it.runAs).find("system") != std::string::npos;
        Finding f;
        f.attack = attackFor(it.kind);
        if (j == "missing") {
            f.key = it.kind + "-missing:" + it.name;
            f.sev = Sev::Low;
            f.title = kind + std::string(" «") + it.name + "»: الملف اللي بيشغّله مش موجود";
            f.why = "بقايا برنامج اتشال. لو حد قدر يحط ملف في المسار ده، هيشتغل بنفس الصلاحية.";
            f.todo = "امسحه لو البرنامج مش موجود.";
            f.evidence = {"Name: " + it.name, "RunAs: " + it.runAs, "Path: " + it.file.path + "  [missing]"};
            out.push_back(f);
            continue;
        }
        ++n;
        const bool writable = userWritable(it.file.path);
        f.key = it.kind + "-unsigned:" + it.name;
        f.sev = (writable || j == "script-writable") ? Sev::High : Sev::Med;
        f.ioc = f.sev == Sev::High;
        f.title = kind + std::string(" «") + it.name + "»: الملف مش موقّع" + (system ? "، وشغال بصلاحيات SYSTEM" : "") +
                  (writable ? " من فولدر أي حد يقدر يكتب فيه" : "");
        f.why = writable ? "ملف مش موقّع، وفي مكان أي برنامج يقدر يبدّله. ده نفس الشكل اللي البرامج الضارة بتستخدمه علشان تفضل على الجهاز."
                         : "ملف مش موقّع، فمش عارفين مين اللي عامله.";
        f.todo = "دوّر على الـ SHA256 في VirusTotal. لو طلع سليم وإنت عارفه، ضيفه لقايمة السماح في حورس.";
        f.evidence = {"Name: " + it.name, "Where: " + it.where, "RunAs: " + it.runAs, "Path: " + it.file.path,
                      "Signature: " + it.file.signature, "SHA256: " + it.file.sha256};
        out.push_back(f);
    }
    if (unsignedCount) *unsignedCount = n;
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
        f.title = "برنامج تحكم عن بُعد بيشتغل مع الجهاز: " + tool;
        f.why = "برامج زي AnyDesk وTeamViewer بتخلّي حد تاني يشوف شاشتك ويتحكم في الجهاز. النصابين بيطلبوا تسطيبها بحجة الدعم الفني أو البنك.";
        f.todo = "لو إنت اللي مسطّبه وعارف مين بيدخل، سيبه. لو مش عارفه أو حد طلب منك تسطّبه في مكالمة، امسحه وغيّر باسورداتك من جهاز تاني.";
        f.evidence = ev;
        f.attack = {"T1219"};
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
             ",\"title\":\"" + esc(f.title) + "\",\"why\":\"" + esc(f.why) + "\",\"todo\":\"" + esc(f.todo) +
             "\",\"evidence\":" + arr(f.evidence) + ",\"attack\":" + arr(f.attack) + "}";
    }
    return o + "]}";
}

}  // namespace horus
