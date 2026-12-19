// USB worm signs, each on its own so weakening one rule fails here; plus a clean drive that must stay quiet.
#include "horus/usb.h"
#include "lang.h"

#include <cstdio>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static std::string keys(const std::vector<Finding>& fs) {
    std::string s;
    for (const auto& f : fs) s += f.key + "|";
    return s;
}
static usb::Entry file(const char* name, const char* sig = "NotSigned", const char* sha = "") {
    usb::Entry e;
    e.drive = "E:";
    e.name = name;
    e.file.exists = true;
    e.file.signature = sig;
    e.file.sha256 = sha;
    return e;
}

int main() {
    intel::Pack pack;
    pack.malwareSha256.insert("aa11");
    // a clean drive: documents, photos, a signed installer, an ordinary folder
    {
        std::vector<usb::Entry> d = {file("CV.docx"), file("photo.jpg"), file("setup.exe", "Valid"), file("Notes.lnk")};
        d.back().lnkTarget = "E:\\Notes.txt";
        usb::Entry dir;
        dir.drive = "E:";
        dir.name = "Projects";
        dir.dir = true;
        d.push_back(dir);
        CHECK(usb::check(d, pack).empty());
    }
    // the worm's pattern: the person's folder hidden, a shortcut with the same name that runs a script first
    {
        usb::Entry hidden;
        hidden.drive = "E:";
        hidden.name = "Documents";
        hidden.dir = hidden.hidden = hidden.system = true;
        usb::Entry lnk = file("Documents.lnk");
        lnk.lnkTarget = "E:\\Documents\\sys.exe";
        const auto f = usb::check({hidden, lnk}, pack);
        CHECK(keys(f) == "usb-shortcut:E::Documents.lnk|" && f[0].ioc && f[0].sev == Sev::High && threeLanguages(f));
    }
    // a shortcut that runs a command interpreter (Raspberry Robin)
    {
        usb::Entry lnk = file("USB Drive.lnk");
        lnk.lnkTarget = "C:\\Windows\\System32\\cmd.exe";
        lnk.lnkArgs = "/c start explorer & msiexec /q /i http://x";
        CHECK(keys(usb::check({lnk}, pack)) == "usb-shortcut:E::USB Drive.lnk|");
    }
    CHECK(keys(usb::check({file("invoice.pdf.exe")}, pack)) == "usb-double-ext:E::invoice.pdf.exe|");
    {
        usb::Entry h = file("x.vbs");
        h.hidden = true;
        const auto f = usb::check({h}, pack);
        CHECK(keys(f) == "usb-hidden-program:E::x.vbs|" && f[0].ioc);
    }
    {
        usb::Entry a = file("autorun.inf");
        a.autorunCommand = "open=RECYCLER\\run.exe";
        const auto f = usb::check({a}, pack);
        CHECK(keys(f) == "usb-autorun:E:|" && f[0].sev == Sev::High && threeLanguages(f));
        CHECK(usb::check({file("autorun.inf")}, pack).empty());   // an autorun.inf with only an icon or a label
    }
    {
        const auto f = usb::check({file("tool.exe", "NotSigned", "aa11")}, pack);
        CHECK(keys(f) == "known-malware:usb:tool.exe|" && f[0].sev == Sev::Crit && f[0].ioc);
    }
    {
        const auto f = usb::check({file("game.exe"), file("start.bat")}, pack);
        CHECK(keys(f) == "usb-unsigned:E:|" && f[0].sev == Sev::Med && !f[0].ioc && f[0].evidence.size() == 2 && threeLanguages(f));
    }
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
