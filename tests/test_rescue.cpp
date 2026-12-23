// Unit tests for horus::rescue (Offline Ransomware Identifier, Known-Plaintext XOR Decryptor, Evil Twin Wi-Fi Detector).
#include "horus/rescue.h"

#include <cstdio>
#include <map>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus::rescue;

int main() {
    // 1. Offline Ransomware Family Identification (No More Ransom 2026 catalog)
    {
        const auto m = identify("contract.pdf.rhysida", "");
        CHECK(m.matched && m.family == "Rhysida" && m.hasFreeDecryptor);
    }
    {
        const auto m = identify("photo.jpg.faust", "");
        CHECK(m.matched && m.family == "Phobos / 8Base" && m.hasFreeDecryptor);
    }
    {
        const auto m = identify("akira_readme.txt", "Welcome to Akira ransomware");
        CHECK(m.matched && m.family == "Akira" && m.hasFreeDecryptor);
    }
    {
        const auto m = identify("normal_document.pdf", "%PDF-1.7 Hello World");
        CHECK(!m.matched);
    }

    // 2. Known-Plaintext Repeating-Key XOR Decryptor
    {
        const std::string key = "HorusKey!";
        const std::string plain1 = "Known plaintext sample file used for XOR keystream recovery 12345.";
        const std::string plain2 = "%PDF-1.7 Secret Financial Report Recovered Cleanly!";
        auto enc = [&](const std::string& s) {
            std::string r = s;
            for (size_t i = 0; i < r.size(); ++i) r[i] = static_cast<char>(r[i] ^ key[i % key.size()]);
            return r;
        };
        const std::string dec = tryRepeatingXorDecrypt(plain1, enc(plain1), enc(plain2));
        CHECK(dec == plain2);
    }

    // 3. Wi-Fi Evil Twin / Rogue AP Detector
    {
        std::map<std::string, WifiPin> pins;
        pins["Home_WiFi"] = {"aa:bb:cc:11:22:33", "WPA2-Personal"};
        CHECK(!checkEvilTwin("Home_WiFi", "aa:bb:cc:11:22:33", "WPA2-Personal", pins).alert);
        const auto downgrade = checkEvilTwin("Home_WiFi", "aa:bb:cc:11:22:33", "Open", pins);
        CHECK(downgrade.alert && downgrade.downgraded);
        const auto spoof = checkEvilTwin("Home_WiFi", "de:ad:be:ef:00:01", "WPA2-Personal", pins);
        CHECK(spoof.alert && spoof.bssidChanged);
    }

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
