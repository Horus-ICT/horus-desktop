// Unit tests for horus::rescue (Offline Ransomware Identifier, Known-Plaintext XOR Decryptor, Evil Twin Wi-Fi Detector).
#include "horus/rescue.h"

#include <cstdio>
#include <map>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus::rescue;

int main() {
    // 1. Which ransomware an encrypted file or a ransom note looks like
    const char* const real[][2] = {{"contract.pdf.rhysida", "Rhysida"}, {"photo.jpg.id[1A2B3C4D-3483].[x@y.z].faust", "Phobos / 8Base"}, {"a.docx.akira", "Akira"},
                                   {"b.xlsx.lockbit", "LockBit 3.0"}, {"c.jpg.id-1234ABCD.[x@y.z].wallet", "Dharma"}, {"d.pdf.djvu", "STOP / Djvu"}};
    for (const auto& r : real) {
        const auto m = identify(r[0], "");
        CHECK(m.matched && m.family == r[1] && m.hasTool && m.officialUrl.rfind("https://www.nomoreransom.org/", 0) == 0);
        // every answer is a guess with a limit, in the three languages; it never promises the files back
        CHECK(m.hint.eg.find("احتمال") != std::string::npos && m.hint.ar.find("احتمال") != std::string::npos && m.hint.en.find("not a certainty") != std::string::npos);
        CHECK(m.hint.eg.find("بس ") != std::string::npos && m.hint.ar.find("لكنها") != std::string::npos && m.hint.en.find(", but ") != std::string::npos);
    }
    CHECK(identify("a.docx.akira", "").hint.en.find("2023") != std::string::npos);
    CHECK(identify("b.xlsx.lockbit", "").hint.en.find("police") != std::string::npos);
    CHECK(identify("akira_readme.txt", "Hi friends, your network is encrypted by Akira. To decrypt, install Tor Browser.").family == "Akira");
    // ordinary files are not called ransomware
    CHECK(!identify("notes.txt", "my son loves the Akira film").matched);
    CHECK(!identify("article.txt", "Akira ransomware encrypted hospitals and asked for bitcoin to decrypt.").matched);
    CHECK(!identify("report.pdf", "%PDF-1.7 Rhysida, LockBit: your files are encrypted, decrypt with bitcoin").matched);
    CHECK(!identify("electrum.wallet", "x").matched);
    CHECK(!identify("normal_document.pdf", "%PDF-1.7 Hello World").matched);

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
