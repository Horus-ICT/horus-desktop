// Home devices by maker (the pack's OUI list) and router port forwards.
#include "lang.h"
#include "horus/home.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;
using namespace horus::home;

int main() {
    auto pack = intel::parse(R"({"schema":1,"generatedAt":"x","oui":{"00BC99":"Hangzhou Hikvision Digital T","0853B1":"Hangzhou Ezviz Software Co.,",
        "00337A":"Tuya Smart Inc.","F4F5E8":"Google, Inc.","A0F3C1":"TP-LINK TECHNOLOGIES CO.,LTD.","001E10":"HUAWEI TECHNOLOGIES CO.,LTD"}})");
    CHECK(pack.oui.size() == 6);
    CHECK(vendor("00-BC-99-12-34-56", pack) == "Hangzhou Hikvision Digital T");
    CHECK(vendor("00:bc:99:12:34:56", pack) == "Hangzhou Hikvision Digital T");
    CHECK(vendor("DA-11-22-33-44-55", pack) == "Random MAC (usually a phone)");   // locally administered: a phone's private address
    CHECK(vendor("12-34", pack).empty() && vendor("A8-CD-EF-00-00-00", pack).empty());

    std::vector<Device> home = {{"192.168.1.1", "00-1E-10-00-00-01", true}, {"192.168.1.5", "F4-F5-E8-00-00-02"}, {"192.168.1.9", "DA-11-22-33-44-55"}};
    CHECK(checkDevices(home, pack).empty());
    home.push_back({"192.168.1.20", "00-BC-99-AA-BB-CC"});
    home.push_back({"192.168.1.21", "08-53-B1-AA-BB-CD"});   // EZVIZ, any letter case
    home.push_back({"192.168.1.22", "00-33-7A-AA-BB-CE"});
    auto d = checkDevices(home, pack);
    CHECK(threeLanguages(d));
    CHECK(d.size() == 1 && d[0].key == "iot-cameras" && d[0].sev == Sev::Low && d[0].evidence.size() == 3);
    CHECK(checkDevices(home, intel::Pack{}).empty());

    CHECK(checkPortMappings({}).empty());
    auto m = checkPortMappings({{"UDP", "51413", "192.168.1.5", "51413", "Transmission", true}});
    CHECK(threeLanguages(m));
    CHECK(m.size() == 1 && m[0].sev == Sev::Med);
    auto h = checkPortMappings({{"UDP", "51413", "192.168.1.5", "51413", "Transmission", true}, {"TCP", "8080", "192.168.1.20", "37777", "DVR", false}});
    CHECK(threeLanguages(h));
    CHECK(h.size() == 1 && h[0].sev == Sev::High && h[0].evidence[1] == "TCP 8080 -> 192.168.1.20:37777  DVR (disabled)");
    auto r = checkPortMappings({{"TCP", "3389", "192.168.1.5", "3389", "", true}});
    CHECK(threeLanguages(r));
    CHECK(r.size() == 1 && r[0].sev == Sev::High);

    // normalizeMac + router audit (Telnet/TR-069 High, SSH Med, weak Wi-Fi High, clean router quiet)
    CHECK(normalizeMac("00-bc-99-12-34-56") == "00:BC:99:12:34:56");
    CHECK(normalizeMac("bad").empty());
    CHECK(isCameraVendor("Hangzhou Hikvision Digital T") && !isCameraVendor("Apple, Inc."));
    RouterInfo cleanRouter{"192.168.1.1", "00:1E:10:00:00:01", "HUAWEI", {80, 443}, {"1.1.1.1"}, "HomeWiFi", "WPA2-Personal"};
    CHECK(auditRouter(cleanRouter).empty());
    RouterInfo riskyRouter{"192.168.1.1", "00:1E:10:00:00:01", "HUAWEI", {23, 7547, 80}, {"192.168.1.1"}, "OldWiFi", "WEP"};
    auto ra = auditRouter(riskyRouter);
    CHECK(threeLanguages(ra));
    CHECK(ra.size() == 2 && ra[0].key == "router-risky-ports" && ra[0].sev == Sev::High && ra[1].key == "router-weak-wifi" && ra[1].sev == Sev::High);

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
