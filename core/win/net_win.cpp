// The online link check's network on Windows: getaddrinfo for names, WinHTTP for one request at a time.
// No redirects are followed here (the core follows them itself, checking each hop first), no cookies are kept or sent,
// at most the asked number of bytes is read, 7-8 second timeouts, the system proxy as the browser would use it.
#include "net_win.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>

#include <memory>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")

namespace horus::win {

namespace {
std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
struct Handle {
    HINTERNET h = nullptr;
    explicit Handle(HINTERNET x) : h(x) {}
    ~Handle() { if (h) WinHttpCloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};
std::wstring header(HINTERNET req, DWORD which) {
    DWORD size = 0;
    WinHttpQueryHeaders(req, which, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) return {};
    std::wstring v(size / sizeof(wchar_t), L'\0');
    if (!WinHttpQueryHeaders(req, which, WINHTTP_HEADER_NAME_BY_INDEX, v.data(), &size, WINHTTP_NO_HEADER_INDEX)) return {};
    v.resize(size / sizeof(wchar_t));
    return v;
}
}  // namespace

std::vector<std::string> WinNet::resolve(const std::string& host) const {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    std::vector<std::string> out;
    addrinfoW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfoW* res = nullptr;
    if (GetAddrInfoW(wide(host).c_str(), nullptr, &hints, &res) == 0) {
        for (auto* p = res; p; p = p->ai_next) {
            wchar_t buf[INET6_ADDRSTRLEN] = {};
            const void* addr = p->ai_family == AF_INET ? static_cast<const void*>(&reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr)
                                                       : static_cast<const void*>(&reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr);
            if ((p->ai_family == AF_INET || p->ai_family == AF_INET6) && InetNtopW(p->ai_family, addr, buf, INET6_ADDRSTRLEN)) out.push_back(narrow(buf));
        }
        FreeAddrInfoW(res);
    }
    WSACleanup();
    return out;
}

horus::url::Net::Response WinNet::request(const std::string& method, const std::string& url, const std::string& accept, size_t maxBytes, bool follow) const {
    Response r;
    const std::wstring wurl = wide(url);
    // split the URL in place: host, path and query (pointers into wurl)
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof uc;
    uc.dwHostNameLength = static_cast<DWORD>(-1);
    uc.dwUrlPathLength = static_cast<DWORD>(-1);
    uc.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc) || !uc.lpszHostName || uc.dwHostNameLength == 0) return r;
    const std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
    const std::wstring obj = (uc.lpszUrlPath ? std::wstring(uc.lpszUrlPath, uc.dwUrlPathLength) : L"") + (uc.lpszExtraInfo ? std::wstring(uc.lpszExtraInfo, uc.dwExtraInfoLength) : L"");
    Handle session(WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
                               WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.h) return r;
    WinHttpSetTimeouts(session.h, 7000, 7000, 7000, 8000);
    Handle conn(WinHttpConnect(session.h, host.c_str(), uc.nPort, 0));
    if (!conn.h) return r;
    Handle req(WinHttpOpenRequest(conn.h, wide(method).c_str(), obj.empty() ? L"/" : obj.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                  uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0));
    if (!req.h) return r;
    DWORD off = (follow ? 0 : WINHTTP_DISABLE_REDIRECTS) | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    if (follow) {   // only to another https address
        DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
        WinHttpSetOption(req.h, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof policy);
    }
    WinHttpSetOption(req.h, WINHTTP_OPTION_DISABLE_FEATURE, &off, sizeof off);
    const std::wstring hdr = accept.empty() ? L"" : L"Accept: " + wide(accept);
    if (!WinHttpSendRequest(req.h, hdr.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdr.c_str(), hdr.empty() ? 0 : static_cast<DWORD>(-1), WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
        return r;
    if (!WinHttpReceiveResponse(req.h, nullptr)) return r;
    DWORD code = 0, size = sizeof code;
    WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &size, WINHTTP_NO_HEADER_INDEX);
    r.ok = true;
    r.code = static_cast<int>(code);
    const std::wstring loc = header(req.h, WINHTTP_QUERY_LOCATION);
    r.hasLocation = !loc.empty();
    r.location = narrow(loc);
    r.contentType = narrow(header(req.h, WINHTTP_QUERY_CONTENT_TYPE));
    if (method != "HEAD" && maxBytes > 0) {
        std::string body;
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(req.h, &avail) || avail == 0) break;
            std::string chunk(avail, '\0');
            DWORD got = 0;
            if (!WinHttpReadData(req.h, chunk.data(), avail, &got) || got == 0) break;
            body.append(chunk.data(), got);
            if (body.size() >= maxBytes) { body.resize(maxBytes); break; }
        }
        r.body = std::move(body);
    }
    return r;
}

}  // namespace horus::win
