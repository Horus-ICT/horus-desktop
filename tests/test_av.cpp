// Unit tests for horus::av (Shannon entropy, FAV format integrity, PE/script zero-day heuristics, Quarantine Vault).
#include "horus/av.h"

#include <cstdio>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus::av;

int main() {
    // 1. Shannon entropy
    CHECK(shannonEntropy(std::string(1024, 'A')) < 0.01);
    std::string uniform;
    for (int i = 0; i < 256; ++i) uniform.push_back(static_cast<char>(i));
    CHECK(shannonEntropy(uniform) > 7.99);

    // 2. Format-Aware Validation (FAV)
    CHECK(formatIntact("report.pdf", "%PDF-1.7\n1 0 obj\n%%EOF"));
    CHECK(!formatIntact("report.pdf", "RANDOM_ENCRYPTED_GARBAGE_BYTES_123456"));
    CHECK(formatIntact("budget.xlsx", std::string("PK\x03\x04\x14\x00\x00\x00", 8)));
    CHECK(!formatIntact("budget.xlsx", "ENCRYPTED_FILE_PAYLOAD_9999"));
    CHECK(formatIntact("photo.jpg", std::string("\xFF\xD8\xFF\xE0\x00\x10JFIF", 10)));
    CHECK(!formatIntact("photo.jpg", "NOT_A_JPEG_ANYMORE_12345"));

    // 3. Double extension
    CHECK(hasDoubleExtension("invoice.pdf.exe"));
    CHECK(hasDoubleExtension("IMG_001.JPG.vbs"));
    CHECK(!hasDoubleExtension("HorusShield-setup.exe"));

    // 4. Multi-layer analysis
    {
        const auto clean = analyze("notes.txt", "Hello Horus Shield", true, false, false);
        CHECK(clean.level == "clean" && clean.score == 0);
    }
    {
        const auto mal = analyze("evil.exe", "MZ" + std::string(100, '\0'), false, true, false);
        CHECK(mal.level == "danger" && mal.score >= 95);
    }
    {
        const std::string pe = "MZ" + std::string(70, '\0') + "VirtualAllocEx WriteProcessMemory CreateRemoteThread";
        const auto inj = analyze("dropper.exe", pe, false, false, true);
        CHECK(inj.isPe && inj.score >= 60);
    }
    {
        const auto ps = analyze("update.ps1", "powershell -EncodedCommand AAA; (New-Object Net.WebClient).DownloadString('x')", false, false, true);
        CHECK(ps.score >= 55 && ps.level != "clean");
    }
    {
        const std::string eicar = std::string("X5O!P%@AP[4\\PZX54(P^)7CC)7}$") + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        const auto e = analyze("eicar.com", eicar, false, false, false);
        CHECK(e.level == "danger");
    }

    // 5. Quarantine Vault round-trip
    {
        const std::string orig = "MZ\x90\x00OriginalPayloadBytes1234567890";
        const std::string key = "9f86d081884c7d659a2feaa0c55ad015";
        const std::string locked = vaultTransform(orig, key);
        CHECK(locked != orig);
        CHECK(vaultTransform(locked, key) == orig);
    }

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
