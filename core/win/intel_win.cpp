// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "intel_win.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <winhttp.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "shell32.lib")

namespace horus::win::intel {

using horus::intel::base64Decode;

bool verify(const std::string& modB64, const std::string& expB64, const std::string& data, const std::string& sigB64) {
    try {
        std::string mod = base64Decode(modB64), exp = base64Decode(expB64), sig = base64Decode(sigB64);
        while (!mod.empty() && mod.front() == '\0') mod.erase(mod.begin());
        while (!exp.empty() && exp.front() == '\0') exp.erase(exp.begin());
        if (mod.size() < 256 || exp.empty() || sig.size() != mod.size()) return false;   // RSA-2048 or more, signature as long as the key

        std::vector<unsigned char> blob(sizeof(BCRYPT_RSAKEY_BLOB) + exp.size() + mod.size());
        auto* h = reinterpret_cast<BCRYPT_RSAKEY_BLOB*>(blob.data());
        h->Magic = BCRYPT_RSAPUBLIC_MAGIC;
        h->BitLength = static_cast<ULONG>(mod.size() * 8);
        h->cbPublicExp = static_cast<ULONG>(exp.size());
        h->cbModulus = static_cast<ULONG>(mod.size());
        h->cbPrime1 = h->cbPrime2 = 0;
        memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB), exp.data(), exp.size());
        memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB) + exp.size(), mod.data(), mod.size());

        BCRYPT_ALG_HANDLE rsa = nullptr, sha = nullptr;
        BCRYPT_KEY_HANDLE key = nullptr;
        bool ok = false;
        unsigned char digest[32] = {};
        if (BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
            const bool hashed = BCryptHash(sha, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()),
                                           digest, sizeof digest) == 0;
            BCryptCloseAlgorithmProvider(sha, 0);
            if (hashed && BCryptOpenAlgorithmProvider(&rsa, BCRYPT_RSA_ALGORITHM, nullptr, 0) == 0) {
                if (BCryptImportKeyPair(rsa, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, blob.data(), static_cast<ULONG>(blob.size()), 0) == 0) {
                    BCRYPT_PKCS1_PADDING_INFO pad = {BCRYPT_SHA256_ALGORITHM};
                    ok = BCryptVerifySignature(key, &pad, digest, sizeof digest, reinterpret_cast<PUCHAR>(sig.data()), static_cast<ULONG>(sig.size()),
                                               BCRYPT_PAD_PKCS1) == 0;
                    BCryptDestroyKey(key);
                }
                BCryptCloseAlgorithmProvider(rsa, 0);
            }
        }
        return ok;
    } catch (...) {
        return false;
    }
}

static std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
static std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

struct Handle {
    HINTERNET h = nullptr;
    explicit Handle(HINTERNET x) : h(x) {}
    ~Handle() { if (h) WinHttpCloseHandle(h); }
};

std::string download(const std::string& urlIn, size_t max) {
    Handle session(WinHttpOpen(L"HorusShield-Windows", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.h) throw std::runtime_error("WinHttpOpen failed");
    DWORD tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(session.h, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof tls)) {
        tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;   // older Windows without TLS 1.3 in WinHTTP
        WinHttpSetOption(session.h, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof tls);
    }
    WinHttpSetTimeouts(session.h, 15000, 15000, 60000, 60000);
    std::wstring url = wide(urlIn);
    for (int hop = 0; hop < 6; ++hop) {
        URL_COMPONENTS uc = {};
        uc.dwStructSize = sizeof uc;
        wchar_t host[256] = {}, path[4096] = {};
        uc.lpszHostName = host; uc.dwHostNameLength = 256;
        uc.lpszUrlPath = path; uc.dwUrlPathLength = 4096;
        wchar_t extra[4096] = {};
        uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 4096;
        if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) throw std::runtime_error("bad URL");
        if (uc.nScheme != INTERNET_SCHEME_HTTPS) throw std::runtime_error("not HTTPS");
        if (!horus::intel::allowedHost(narrow(host))) throw std::runtime_error("host not allowed: " + narrow(host));
        Handle conn(WinHttpConnect(session.h, host, uc.nPort, 0));
        if (!conn.h) throw std::runtime_error("connect failed");
        const std::wstring target = std::wstring(path) + extra;
        Handle req(WinHttpOpenRequest(conn.h, L"GET", target.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
        if (!req.h) throw std::runtime_error("request failed");
        DWORD never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;   // each redirect is checked here
        WinHttpSetOption(req.h, WINHTTP_OPTION_REDIRECT_POLICY, &never, sizeof never);
        if (!WinHttpSendRequest(req.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !WinHttpReceiveResponse(req.h, nullptr))
            throw std::runtime_error("send failed: " + std::to_string(GetLastError()));
        DWORD status = 0, sz = sizeof status;
        WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
        if (status >= 300 && status < 400) {
            DWORD len = 0;
            WinHttpQueryHeaders(req.h, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &len, WINHTTP_NO_HEADER_INDEX);
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) throw std::runtime_error("redirect without location");
            std::wstring loc(len / sizeof(wchar_t), L'\0');
            if (!WinHttpQueryHeaders(req.h, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, loc.data(), &len, WINHTTP_NO_HEADER_INDEX))
                throw std::runtime_error("redirect without location");
            loc.resize(len / sizeof(wchar_t));
            if (!loc.empty() && loc.front() == L'/') loc = L"https://" + std::wstring(host) + loc;
            url = loc;
            continue;
        }
        if (status != 200) throw std::runtime_error("HTTP " + std::to_string(status));
        std::string out;
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(req.h, &avail)) throw std::runtime_error("read failed");
            if (avail == 0) break;
            const size_t at = out.size();
            out.resize(at + avail);
            DWORD got = 0;
            if (!WinHttpReadData(req.h, out.data() + at, avail, &got)) throw std::runtime_error("read failed");
            out.resize(at + got);
            if (out.size() > max) throw std::runtime_error("too large");
        }
        return out;
    }
    throw std::runtime_error("too many redirects");
}

std::wstring cacheDir() {
    wchar_t* p = nullptr;
    std::wstring d;
    if (SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p) == S_OK) d = std::wstring(p) + L"\\HorusShield\\intel";
    CoTaskMemFree(p);
    return d;
}

static bool readFile(const std::filesystem::path& p, std::string& out) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    std::ostringstream s;
    s << f.rdbuf();
    out = s.str();
    return true;
}

/** The cached popular.bin in place of the pack's inline list, when it is exactly the file the verified pack describes. */
static void usePopularFile(horus::intel::Pack& pack, const std::filesystem::path& dir) {
    std::string bits;
    if (pack.popularFileSha256.empty() || !readFile(dir / L"popular.bin", bits)) return;
    auto b = horus::intel::popularFrom(pack.popularFileSha256, pack.popularFileM, pack.popularFileK, bits);
    if (b.m > 0) pack.popular = std::move(b);
}

horus::intel::Pack loadCached(std::string* why) {
    const std::filesystem::path dir = cacheDir();
    std::string data, sig;
    if (dir.empty() || !readFile(dir / L"horus-intel.json", data) || !readFile(dir / L"horus-intel.sig", sig)) {
        if (why) *why = "no cached pack";
        return {};
    }
    if (!verify(horus::intel::kModulus, horus::intel::kExponent, data, sig)) {
        if (why) *why = "cached pack failed the signature check, ignored";
        return {};
    }
    try {
        auto pack = horus::intel::parse(data);
        usePopularFile(pack, dir);
        return pack;
    } catch (const std::exception& e) { if (why) *why = e.what(); return {}; }
}

horus::intel::Pack update(std::string* why) {
    const auto current = loadCached();
    std::string err;
    for (const char* base : horus::intel::kBases) {
        try {
            const std::string data = download(std::string(base) + "horus-intel.json", 40'000'000);
            const std::string sig = download(std::string(base) + "horus-intel.sig", 10'000);
            if (!verify(horus::intel::kModulus, horus::intel::kExponent, data, sig)) { err = "signature check failed"; continue; }
            auto pack = horus::intel::parse(data);
            if (current.loaded && !horus::intel::newerOrSame(pack.generatedAt, current.generatedAt)) {
                if (why) *why = "downloaded pack is older than the cached one, kept the cache";
                return current;
            }
            const std::filesystem::path dir = cacheDir();
            std::error_code ec;
            std::filesystem::create_directories(dir, ec);
            for (const auto& [name, bytes] : {std::pair<const wchar_t*, const std::string*>{L"horus-intel.json", &data}, {L"horus-intel.sig", &sig}}) {
                const auto part = dir / (std::wstring(name) + L".part");
                { std::ofstream o(part, std::ios::binary | std::ios::trunc); o.write(bytes->data(), static_cast<std::streamsize>(bytes->size())); }
                std::filesystem::rename(part, dir / name, ec);
            }
            // the monthly popular list (about 4 MB), only when the pack names a different one than the cache holds; a bad or
            // failed download changes nothing (the pack's inline list is used)
            std::string have;
            const bool current = readFile(dir / L"popular.bin", have) &&
                                 horus::intel::popularFrom(pack.popularFileSha256, pack.popularFileM, pack.popularFileK, have).m > 0;
            std::string popularNote;
            if (!pack.popularFileSha256.empty() && !current) {
                try {
                    const std::string bits = download(std::string(base) + "popular.bin", 16'000'000);
                    if (horus::intel::popularFrom(pack.popularFileSha256, pack.popularFileM, pack.popularFileK, bits).m > 0) {
                        const auto part = dir / L"popular.bin.part";
                        { std::ofstream o(part, std::ios::binary | std::ios::trunc); o.write(bits.data(), static_cast<std::streamsize>(bits.size())); }
                        std::filesystem::rename(part, dir / L"popular.bin", ec);
                        popularNote = ", popular list updated";
                    } else popularNote = ", popular list did not match the pack, ignored";
                } catch (const std::exception&) { popularNote = ", popular list not downloaded"; }
            }
            usePopularFile(pack, dir);
            if (why) *why = "updated" + popularNote;
            return pack;
        } catch (const std::exception& e) {
            err = e.what();
        }
    }
    if (why) *why = "update failed (" + err + "), " + (current.loaded ? "kept the cache" : "no pack");
    return current;
}

}  // namespace horus::win::intel
