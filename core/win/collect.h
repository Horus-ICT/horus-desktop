// Windows collectors: read only. Copyright (c) 2026 Horus ICT. All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"
#include "horus/intel.h"
#include "horus/system.h"
#include "horus/net.h"
#include "horus/home.h"

namespace horus::win {
/** Run and RunOnce values (current user and all users, 64- and 32-bit views) and Startup-folder items. */
std::vector<Autostart> runKeysAndStartup();
/** Services whose program is not part of Windows itself (outside \Windows\, or svchost hosting a third-party DLL is left for later). */
std::vector<Autostart> services();
/** Scheduled tasks outside \Microsoft\ (as v0.7), one item per program action, read through the Task Scheduler COM API. */
std::vector<Autostart> scheduledTasks();
/** Defender (status, exclusions, threats) and Security Center's antivirus list, through WMI. */
AvState antivirus();
/** Firewall profiles and the enabled inbound allow rules, through the firewall COM API. */
void firewall(std::vector<FirewallProfile>& profiles, std::vector<FirewallRule>& inboundAllow);
/** Kernel drivers registered with the Service Control Manager, with signature and SHA-256 of each file. */
std::vector<horus::intel::DriverItem> drivers();
/** Vulnerable Driver Blocklist (registry) and Memory integrity (Win32_DeviceGuard). */
horus::intel::KernelProtection kernelProtection();
/** Installed programs from the Uninstall keys (all users 64- and 32-bit, current user), one per name and version. */
std::vector<horus::intel::InstalledApp> installedApps();
/** This Windows: build, UBR, edition, installation type (Client/Server), Insider. */
horus::intel::OsInfo osInfo();
/** Today's local date as YYYY-MM-DD. */
std::string today();
/** Local accounts (NetUserEnum), which are in Administrators (by SID S-1-5-32-544), and the scanning user's SID. */
std::vector<horus::sys::Account> accounts(std::string* currentSid);
/** Winlogon (HKLM, HKCU), AppInit_DLLs (64- and 32-bit), IFEO Debugger and SilentProcessExit MonitorProcess values. */
horus::sys::Hijacks hijacks();
/** CommandLineEventConsumer and ActiveScriptEventConsumer in ROOT\subscription. */
std::vector<horus::sys::WmiConsumer> wmiConsumers();
/** hosts, proxy, DNS servers and cache, established TCP connections, saved Wi-Fi networks, trusted roots and whether
 *  each is in Microsoft's Trusted Root Program (authroot CTL kept by Windows). */
horus::net::State netState();
/** Devices in the IPv4 neighbour table (ARP), with the default gateways marked. */
std::vector<horus::home::Device> homeDevices();
/** Port forwards the router reports over UPnP (Windows' NATUPnP object), waited for at most 20 seconds. */
std::vector<horus::home::PortMapping> portMappings(bool* routerAnswered, bool* timedOut);
/** Fills exists, Authenticode status, signer and SHA-256 for a path (signature checked from the file, no network). */
FileInfo fileInfo(const std::string& path);
/** Environment variables in a command line expanded the way Windows does. */
std::string expand(const std::string& s);
}
