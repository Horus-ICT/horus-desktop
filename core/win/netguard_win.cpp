// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "netguard_win.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <wlanapi.h>
#include <natupnp.h>
#include <netfw.h>
#include <oleauto.h>
#include <shellapi.h>

#include <cstdio>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wlanapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shell32.lib")

namespace horus::win::netguard {

namespace {

std::string fmtMac(const BYTE* m) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string addrToStr(const SOCKET_ADDRESS& sa) {
    if (!sa.lpSockaddr) return {};
    char buf[INET6_ADDRSTRLEN] = {};
    if (sa.lpSockaddr->sa_family == AF_INET) {
        auto* v4 = reinterpret_cast<const sockaddr_in*>(sa.lpSockaddr);
        if (inet_ntop(AF_INET, &v4->sin_addr, buf, sizeof buf)) return buf;
    } else if (sa.lpSockaddr->sa_family == AF_INET6) {
        auto* v6 = reinterpret_cast<const sockaddr_in6*>(sa.lpSockaddr);
        if (inet_ntop(AF_INET6, &v6->sin6_addr, buf, sizeof buf)) return buf;
    }
    return {};
}

struct UpnpDelJob {
    std::string proto;
    int port = 0;
    bool ok = false;
    std::string err;
};

DWORD WINAPI upnpDeleteThread(LPVOID p) {
    auto* job = static_cast<UpnpDelJob*>(p);
    const HRESULT ci = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (SUCCEEDED(ci)) {
        IUPnPNAT* nat = nullptr;
        if (SUCCEEDED(CoCreateInstance(__uuidof(UPnPNAT), nullptr, CLSCTX_INPROC_SERVER, __uuidof(IUPnPNAT), reinterpret_cast<void**>(&nat))) && nat) {
            IStaticPortMappingCollection* col = nullptr;
            if (SUCCEEDED(nat->get_StaticPortMappingCollection(&col)) && col) {
                BSTR bProto = SysAllocString(wide(job->proto).c_str());
                const HRESULT hr = col->Remove(static_cast<long>(job->port), bProto);
                SysFreeString(bProto);
                if (SUCCEEDED(hr)) {
                    job->ok = true;
                } else {
                    job->err = "Router refused UPnP DeletePortMapping (hr=" + std::to_string(static_cast<long>(hr)) + ")";
                }
                col->Release();
            } else {
                job->err = "Router did not expose UPnP port mapping collection";
            }
            nat->Release();
        } else {
            job->err = "UPnP NAT service unavailable";
        }
        CoUninitialize();
    } else {
        job->err = "COM initialization failed";
    }
    return 0;
}

}  // namespace

std::vector<horus::netguard::ArpEntry> collectArpTable() {
    std::vector<horus::netguard::ArpEntry> out;
    std::set<std::string> gws;
    PMIB_IPFORWARD_TABLE2 rt = nullptr;
    if (GetIpForwardTable2(AF_INET, &rt) == NO_ERROR && rt) {
        for (ULONG i = 0; i < rt->NumEntries; ++i) {
            const auto& r = rt->Table[i];
            if (r.DestinationPrefix.PrefixLength != 0) continue;
            char ip[32] = {};
            if (inet_ntop(AF_INET, &r.NextHop.Ipv4.sin_addr, ip, sizeof ip) && std::string(ip) != "0.0.0.0") {
                gws.insert(ip);
            }
        }
        FreeMibTable(rt);
    }

    PMIB_IPNET_TABLE2 nt = nullptr;
    if (GetIpNetTable2(AF_INET, &nt) == NO_ERROR && nt) {
        for (ULONG i = 0; i < nt->NumEntries; ++i) {
            const auto& r = nt->Table[i];
            const bool active = (r.State == NlnsReachable || r.State == NlnsStale || r.State == NlnsPermanent);
            if (!active || r.PhysicalAddressLength != 6) continue;
            const BYTE* m = r.PhysicalAddress;
            const bool zero = !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5]);
            const bool bcast = (m[0] & m[1] & m[2] & m[3] & m[4] & m[5]) == 0xFF;
            const bool mcast = (m[0] == 0x01 && m[1] == 0x00 && m[2] == 0x5E);
            if (zero || bcast || mcast) continue;
            char ip[32] = {};
            if (!inet_ntop(AF_INET, &r.Address.Ipv4.sin_addr, ip, sizeof ip)) continue;
            const std::string s = ip;
            if (s.rfind("224.", 0) == 0 || s.rfind("239.", 0) == 0 || s.rfind("255.", 0) == 0 ||
                (s.size() > 4 && s.compare(s.size() - 4, 4, ".255") == 0)) continue;
            out.push_back({s, fmtMac(m), gws.count(s) > 0, true});
        }
        FreeMibTable(nt);
    }
    return out;
}

horus::netguard::WifiCurrent collectWifiCurrent(const std::string& gatewayMac) {
    horus::netguard::WifiCurrent cur;
    cur.gatewayMac = horus::home::normalizeMac(gatewayMac);
    DWORD ver = 0;
    HANDLE wl = nullptr;
    if (WlanOpenHandle(2, nullptr, &ver, &wl) != ERROR_SUCCESS || !wl) return cur;

    PWLAN_INTERFACE_INFO_LIST il = nullptr;
    if (WlanEnumInterfaces(wl, nullptr, &il) == ERROR_SUCCESS && il) {
        for (DWORD i = 0; i < il->dwNumberOfItems; ++i) {
            if (il->InterfaceInfo[i].isState != wlan_interface_state_connected) continue;
            const GUID guid = il->InterfaceInfo[i].InterfaceGuid;
            DWORD sz = 0;
            PWLAN_CONNECTION_ATTRIBUTES attr = nullptr;
            if (WlanQueryInterface(wl, &guid, wlan_intf_opcode_current_connection, nullptr, &sz, reinterpret_cast<PVOID*>(&attr), nullptr) == ERROR_SUCCESS && attr) {
                const auto& ssid = attr->wlanAssociationAttributes.dot11Ssid;
                cur.ssid.assign(reinterpret_cast<const char*>(ssid.ucSSID), ssid.uSSIDLength);
                cur.bssid = fmtMac(attr->wlanAssociationAttributes.dot11Bssid);
                const auto auth = attr->wlanSecurityAttributes.dot11AuthAlgorithm;
                cur.auth = auth == DOT11_AUTH_ALGO_80211_OPEN ? "Open"
                         : auth == DOT11_AUTH_ALGO_80211_SHARED_KEY ? "WEP"
                         : (auth == DOT11_AUTH_ALGO_WPA || auth == DOT11_AUTH_ALGO_WPA_PSK) ? "WPA-PSK"
                         : (auth == DOT11_AUTH_ALGO_RSNA || auth == DOT11_AUTH_ALGO_RSNA_PSK) ? "WPA2-Personal"
                         : "WPA3-SAE";

                // Scan cached BSS list for other access points broadcasting the exact same SSID
                PWLAN_BSS_LIST bss = nullptr;
                DOT11_SSID querySsid = ssid;
                if (WlanGetNetworkBssList(wl, &guid, &querySsid, dot11_BSS_type_infrastructure, attr->wlanSecurityAttributes.bSecurityEnabled, nullptr, &bss) == ERROR_SUCCESS && bss) {
                    for (DWORD j = 0; j < bss->dwNumberOfItems; ++j) {
                        const std::string nb = fmtMac(bss->wlanBssEntries[j].dot11Bssid);
                        if (!nb.empty() && nb != cur.bssid) cur.nearbySameSsidBssids.push_back(nb);
                    }
                    WlanFreeMemory(bss);
                }
                WlanFreeMemory(attr);
                break;
            }
        }
        WlanFreeMemory(il);
    }
    WlanCloseHandle(wl, nullptr);
    return cur;
}

horus::netguard::DhcpDnsSnapshot collectDhcpDns() {
    horus::netguard::DhcpDnsSnapshot snap;
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG bufLen = 32768;
    std::vector<BYTE> buf(bufLen);
    ULONG ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return snap;

    std::set<std::string> seenDns;
    for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (!a->FirstGatewayAddress) continue;   // only adapters with a default route
        if (snap.gatewayIp.empty()) {
            snap.gatewayIp = addrToStr(a->FirstGatewayAddress->Address);
        }
        if (snap.dhcpServerIp.empty() && a->Dhcpv4Enabled && a->Dhcpv4Server.lpSockaddr) {
            const std::string dh = addrToStr(a->Dhcpv4Server);
            if (!dh.empty() && dh != "0.0.0.0" && dh != "255.255.255.255") snap.dhcpServerIp = dh;
        }
        for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
            const std::string ds = addrToStr(d->Address);
            if (!ds.empty() && seenDns.insert(ds).second) snap.dnsServers.push_back(ds);
        }
    }
    return snap;
}

namespace {
std::string narrowBstr(BSTR b) {
    if (!b) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, b, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, b, -1, s.data(), n - 1, nullptr, nullptr);
    return s;
}
struct UpnpListJob {
    std::vector<horus::home::PortMapping> maps;
    bool answered = false;
};
DWORD WINAPI upnpListThread(LPVOID p) {
    auto* job = static_cast<UpnpListJob*>(p);
    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {
        IUPnPNAT* nat = nullptr;
        if (SUCCEEDED(CoCreateInstance(__uuidof(UPnPNAT), nullptr, CLSCTX_INPROC_SERVER, __uuidof(IUPnPNAT), reinterpret_cast<void**>(&nat))) && nat) {
            IStaticPortMappingCollection* col = nullptr;
            if (SUCCEEDED(nat->get_StaticPortMappingCollection(&col)) && col) {
                job->answered = true;
                IUnknown* unk = nullptr;
                IEnumVARIANT* en = nullptr;
                if (SUCCEEDED(col->get__NewEnum(&unk)) && unk) {
                    if (SUCCEEDED(unk->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void**>(&en))) && en) {
                        for (;;) {
                            VARIANT v;
                            VariantInit(&v);
                            ULONG got = 0;
                            if (en->Next(1, &v, &got) != S_OK || !got) break;
                            IStaticPortMapping* m = nullptr;
                            if (v.vt == VT_DISPATCH && v.pdispVal)
                                v.pdispVal->QueryInterface(__uuidof(IStaticPortMapping), reinterpret_cast<void**>(&m));
                            VariantClear(&v);
                            if (!m) continue;
                            long ext = 0, in = 0;
                            VARIANT_BOOL on = VARIANT_TRUE;
                            BSTR proto = nullptr, client = nullptr, desc = nullptr;
                            m->get_ExternalPort(&ext);
                            m->get_InternalPort(&in);
                            m->get_Enabled(&on);
                            m->get_Protocol(&proto);
                            m->get_InternalClient(&client);
                            m->get_Description(&desc);
                            job->maps.push_back({narrowBstr(proto), std::to_string(ext), narrowBstr(client), std::to_string(in), narrowBstr(desc), on != VARIANT_FALSE});
                            if (proto) SysFreeString(proto);
                            if (client) SysFreeString(client);
                            if (desc) SysFreeString(desc);
                            m->Release();
                        }
                        en->Release();
                    }
                    unk->Release();
                }
                col->Release();
            }
            nat->Release();
        }
        CoUninitialize();
    }
    return 0;
}
}  // namespace

std::vector<horus::home::PortMapping> collectUpnpMappings(bool* routerAnswered) {
    auto* job = new UpnpListJob();
    HANDLE t = CreateThread(nullptr, 0, upnpListThread, job, 0, nullptr);
    std::vector<horus::home::PortMapping> out;
    if (!t) { delete job; return out; }
    const bool done = WaitForSingleObject(t, 12000) == WAIT_OBJECT_0;
    CloseHandle(t);
    if (!done) return out;
    out = std::move(job->maps);
    if (routerAnswered) *routerAnswered = job->answered;
    delete job;
    return out;
}

bool deleteUpnpPortMapping(const std::string& protocol, int externalPort, std::string* errOut) {
    if (externalPort <= 0 || externalPort > 65535 || (protocol != "TCP" && protocol != "UDP")) {
        if (errOut) *errOut = "Invalid UPnP port or protocol";
        return false;
    }
    auto* job = new UpnpDelJob{protocol, externalPort, false, {}};
    HANDLE t = CreateThread(nullptr, 0, upnpDeleteThread, job, 0, nullptr);
    if (!t) {
        delete job;
        if (errOut) *errOut = "Failed to start UPnP worker";
        return false;
    }
    const bool done = WaitForSingleObject(t, 15000) == WAIT_OBJECT_0;
    CloseHandle(t);
    if (!done) {
        if (errOut) *errOut = "Router did not answer UPnP DeletePortMapping in time";
        return false;
    }
    const bool ok = job->ok;
    if (errOut && !ok) *errOut = job->err;
    delete job;
    return ok;
}

namespace {
// Windows Firewall's own "block all incoming connections, including those in the list of allowed apps": every port, TCP and UDP,
// while what this PC asks for still comes back. Up to 1.4.2 six rules closed some ports and left others (LLMNR, mDNS, SSDP) open.
struct Firewall {
    INetFwPolicy2* p = nullptr;
    bool com = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
    Firewall() { CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&p)); }
    ~Firewall() { if (p) p->Release(); if (com) CoUninitialize(); }
    Firewall(const Firewall&) = delete;
    Firewall& operator=(const Firewall&) = delete;
};
constexpr NET_FW_PROFILE_TYPE2 kProfiles[] = {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC};
// what each profile had before, where only an administrator can write
const wchar_t* const kBefore = L"SOFTWARE\\HorusShield\\StealthBefore";

void dropOldRules(INetFwPolicy2* p) {
    INetFwRules* rules = nullptr;
    if (FAILED(p->get_Rules(&rules)) || !rules) return;
    for (const wchar_t* n : {L"SMB", L"NetBIOS", L"RPC", L"RDP", L"WinRM", L"ICMP"}) {
        BSTR name = SysAllocString((std::wstring(L"HorusShield_Stealth_") + n).c_str());
        rules->Remove(name);
        SysFreeString(name);
    }
    rules->Release();
}
}  // namespace

bool isStealthModeEnabled() {
    Firewall f;
    if (!f.p) return false;
    for (const auto k : kProfiles) {
        VARIANT_BOOL on = VARIANT_FALSE, all = VARIANT_FALSE;
        if (FAILED(f.p->get_FirewallEnabled(k, &on)) || !on || FAILED(f.p->get_BlockAllInboundTraffic(k, &all)) || !all) return false;
    }
    return true;
}

Stealth setStealthMode(bool enable) {
    Firewall f;
    if (!f.p) return Stealth::Failed;
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kBefore, 0, nullptr, 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key, nullptr) != ERROR_SUCCESS) return Stealth::Failed;   // not an administrator
    bool ok = true, off = false;
    for (const auto k : kProfiles) {
        const std::wstring name = std::to_wstring(static_cast<int>(k));
        VARIANT_BOOL on = VARIANT_FALSE, all = VARIANT_FALSE;
        if (FAILED(f.p->get_FirewallEnabled(k, &on)) || FAILED(f.p->get_BlockAllInboundTraffic(k, &all))) { ok = false; continue; }
        if (enable && !on) { off = true; continue; }
        DWORD before = 0, size = sizeof before;
        const bool kept = RegQueryValueExW(key, name.c_str(), nullptr, nullptr, reinterpret_cast<BYTE*>(&before), &size) == ERROR_SUCCESS;
        if (enable) {
            if (!kept) { before = all ? 1 : 0; if (RegSetValueExW(key, name.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&before), sizeof before) != ERROR_SUCCESS) { ok = false; continue; } }
            ok = SUCCEEDED(f.p->put_BlockAllInboundTraffic(k, VARIANT_TRUE)) && ok;
        } else {
            // back to what it was; nothing remembered: turned on outside Horus, or by an older version
            const bool done = SUCCEEDED(f.p->put_BlockAllInboundTraffic(k, kept && before ? VARIANT_TRUE : VARIANT_FALSE));
            if (done) RegDeleteValueW(key, name.c_str());
            ok = done && ok;
        }
    }
    RegCloseKey(key);
    dropOldRules(f.p);
    if (off) { setStealthMode(false); return Stealth::FirewallOff; }   // not half on
    return ok && (!enable || isStealthModeEnabled()) ? Stealth::Done : Stealth::Failed;
}

}  // namespace horus::win::netguard
