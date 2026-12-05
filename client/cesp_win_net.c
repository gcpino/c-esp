/**
 * @file cesp_win_net.c
 * @brief Windows Wintun adapter, IP/DNS configuration, split/full-tunnel routing,
 *        kill-switch, and automatic MOBIKE network-change watcher.
 */
#ifdef _WIN32

#include "cesp_win_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef WINTUN_ADAPTER_HANDLE (WINAPI *PFN_WintunCreateAdapter)(LPCWSTR, LPCWSTR, const GUID *);
typedef void (WINAPI *PFN_WintunCloseAdapter)(WINTUN_ADAPTER_HANDLE);
typedef void (WINAPI *PFN_WintunGetAdapterLUID)(WINTUN_ADAPTER_HANDLE, NET_LUID *);
typedef WINTUN_SESSION_HANDLE (WINAPI *PFN_WintunStartSession)(WINTUN_ADAPTER_HANDLE, DWORD);
typedef void (WINAPI *PFN_WintunEndSession)(WINTUN_SESSION_HANDLE);
typedef HANDLE (WINAPI *PFN_WintunGetReadWaitEvent)(WINTUN_SESSION_HANDLE);
typedef BYTE *(WINAPI *PFN_WintunReceivePacket)(WINTUN_SESSION_HANDLE, DWORD *);
typedef void (WINAPI *PFN_WintunReleaseReceivePacket)(WINTUN_SESSION_HANDLE, const BYTE *);
typedef BYTE *(WINAPI *PFN_WintunAllocateSendPacket)(WINTUN_SESSION_HANDLE, DWORD);
typedef void (WINAPI *PFN_WintunSendPacket)(WINTUN_SESSION_HANDLE, const BYTE *);

static PFN_WintunCreateAdapter        g_WintunCreateAdapter;
static PFN_WintunCloseAdapter         g_WintunCloseAdapter;
static PFN_WintunGetAdapterLUID       g_WintunGetAdapterLUID;
static PFN_WintunStartSession         g_WintunStartSession;
static PFN_WintunEndSession           g_WintunEndSession;
static PFN_WintunGetReadWaitEvent     g_WintunGetReadWaitEvent;
static PFN_WintunReceivePacket        g_WintunReceivePacket;
static PFN_WintunReleaseReceivePacket g_WintunReleaseReceivePacket;
static PFN_WintunAllocateSendPacket   g_WintunAllocateSendPacket;
static PFN_WintunSendPacket           g_WintunSendPacket;

static int load_wintun(cesp_win_net_t *net, char *err_buf, size_t err_cap) {
    net->wintun_dll = LoadLibraryExA("wintun.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!net->wintun_dll) {
        net->wintun_dll = LoadLibraryA("wintun.dll");
    }
    if (!net->wintun_dll) {
        if (err_buf) snprintf(err_buf, err_cap, "wintun.dll not found (place wintun.dll next to cesp-vpn.exe)");
        return -1;
    }
    g_WintunCreateAdapter        = (PFN_WintunCreateAdapter)(void *)GetProcAddress(net->wintun_dll, "WintunCreateAdapter");
    g_WintunCloseAdapter         = (PFN_WintunCloseAdapter)(void *)GetProcAddress(net->wintun_dll, "WintunCloseAdapter");
    g_WintunGetAdapterLUID       = (PFN_WintunGetAdapterLUID)(void *)GetProcAddress(net->wintun_dll, "WintunGetAdapterLUID");
    g_WintunStartSession         = (PFN_WintunStartSession)(void *)GetProcAddress(net->wintun_dll, "WintunStartSession");
    g_WintunEndSession           = (PFN_WintunEndSession)(void *)GetProcAddress(net->wintun_dll, "WintunEndSession");
    g_WintunGetReadWaitEvent     = (PFN_WintunGetReadWaitEvent)(void *)GetProcAddress(net->wintun_dll, "WintunGetReadWaitEvent");
    g_WintunReceivePacket        = (PFN_WintunReceivePacket)(void *)GetProcAddress(net->wintun_dll, "WintunReceivePacket");
    g_WintunReleaseReceivePacket = (PFN_WintunReleaseReceivePacket)(void *)GetProcAddress(net->wintun_dll, "WintunReleaseReceivePacket");
    g_WintunAllocateSendPacket   = (PFN_WintunAllocateSendPacket)(void *)GetProcAddress(net->wintun_dll, "WintunAllocateSendPacket");
    g_WintunSendPacket           = (PFN_WintunSendPacket)(void *)GetProcAddress(net->wintun_dll, "WintunSendPacket");
    if (!g_WintunCreateAdapter || !g_WintunStartSession || !g_WintunReceivePacket || !g_WintunSendPacket) {
        if (err_buf) snprintf(err_buf, err_cap, "wintun.dll missing required exports");
        return -1;
    }
    return 0;
}

static void WINAPI on_unicast_ip_change(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW row,
                                        MIB_NOTIFICATION_TYPE ntype) {
    cesp_win_net_t *net = (cesp_win_net_t *)ctx;
    (void)ntype;
    if (net == NULL || row == NULL) return;
    /* Ignore changes on our own Wintun adapter */
    if (row->InterfaceLuid.Value == net->luid.Value) return;
    InterlockedExchange(&net->roam_needed, 1);
}

int cesp_win_resolve_ipv4(const char *host, uint32_t *out_ip_host) {
    struct addrinfo hints, *res = NULL;
    if (cesp_parse_ipv4(host, out_ip_host) == 0) {
        return 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL) {
        return -1;
    }
    *out_ip_host = ntohl(((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr);
    freeaddrinfo(res);
    return 0;
}

int cesp_win_query_local_ip(uint32_t dst_ip_host, uint32_t *out_local_ip_host) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in dst, local;
    int llen = (int)sizeof(local);
    if (s == INVALID_SOCKET) return -1;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(4500u);
    dst.sin_addr.s_addr = htonl(dst_ip_host);
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) != 0 ||
        getsockname(s, (struct sockaddr *)&local, &llen) != 0) {
        closesocket(s);
        return -1;
    }
    *out_local_ip_host = ntohl(local.sin_addr.s_addr);
    closesocket(s);
    return 0;
}

int cesp_win_net_open(cesp_win_net_t *net, const char *adapter_name,
                      char *err_buf, size_t err_cap) {
    WCHAR wname[64];
    static const GUID CESP_ADAPTER_GUID = {
        0xc359a1b2u, 0x4e7du, 0x4c91u, {0x9au, 0x33u, 0x7eu, 0x11u, 0x45u, 0x00u, 0xc3u, 0x59u}
    };

    memset(net, 0, sizeof(*net));
    snprintf(net->adapter_name, sizeof(net->adapter_name), "%s",
             (adapter_name && adapter_name[0]) ? adapter_name : "c-esp VPN");

    if (load_wintun(net, err_buf, err_cap) != 0) {
        return -1;
    }

    MultiByteToWideChar(CP_UTF8, 0, net->adapter_name, -1, wname, 64);
    net->adapter = g_WintunCreateAdapter(wname, L"c-esp PQ IPsec", &CESP_ADAPTER_GUID);
    if (!net->adapter) {
        if (err_buf) {
            snprintf(err_buf, err_cap, "WintunCreateAdapter failed (err=%lu — run as Administrator)",
                     (unsigned long)GetLastError());
        }
        return -1;
    }

    g_WintunGetAdapterLUID(net->adapter, &net->luid);
    (void)ConvertInterfaceLuidToIndex(&net->luid, &net->if_index);

    net->session = g_WintunStartSession(net->adapter, 0x400000u); /* 4 MiB ring */
    if (!net->session) {
        if (err_buf) snprintf(err_buf, err_cap, "WintunStartSession failed (err=%lu)", (unsigned long)GetLastError());
        g_WintunCloseAdapter(net->adapter);
        net->adapter = NULL;
        return -1;
    }
    net->read_event = g_WintunGetReadWaitEvent(net->session);

    (void)NotifyUnicastIpAddressChange(AF_INET, on_unicast_ip_change, net, FALSE, &net->net_notify_handle);
    return 0;
}

static void run_netsh_hidden(const char *args) {
    char cmd[512];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    snprintf(cmd, sizeof(cmd), "netsh.exe %s", args);
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 4000u);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

int cesp_win_net_refresh_bypass_route(cesp_win_net_t *net) {
    SOCKADDR_INET dst, best_src;
    MIB_IPFORWARD_ROW2 best_route;

    if (net->has_bypass_route) {
        (void)DeleteIpForwardEntry2(&net->bypass_route);
        net->has_bypass_route = 0;
    }
    if (net->endpoint_ip_host == 0u || (net->endpoint_ip_host >> 24) == 127u) {
        return 0; /* Loopback needs no bypass route */
    }

    memset(&dst, 0, sizeof(dst));
    dst.Ipv4.sin_family      = AF_INET;
    dst.Ipv4.sin_addr.s_addr = htonl(net->endpoint_ip_host);

    if (GetBestRoute2(NULL, 0, NULL, &dst, 0, &best_route, &best_src) != NO_ERROR) {
        return -1;
    }
    if (best_route.InterfaceLuid.Value == net->luid.Value) {
        return -1;
    }

    InitializeIpForwardEntry(&net->bypass_route);
    net->bypass_route.InterfaceLuid = best_route.InterfaceLuid;
    net->bypass_route.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    net->bypass_route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(net->endpoint_ip_host);
    net->bypass_route.DestinationPrefix.PrefixLength = 32u;
    net->bypass_route.NextHop = best_route.NextHop;
    net->bypass_route.Metric  = 5u;

    if (CreateIpForwardEntry2(&net->bypass_route) == NO_ERROR) {
        net->has_bypass_route = 1;
        return 0;
    }
    return -1;
}

static void add_tun_route(cesp_win_net_t *net, uint32_t network_host, uint8_t prefix_len) {
    MIB_IPFORWARD_ROW2 *row;
    if (net->tun_route_count >= (CESP_MAX_ALLOWED_IPS + 2u)) return;
    row = &net->tun_routes[net->tun_route_count];
    InitializeIpForwardEntry(row);
    row->InterfaceLuid = net->luid;
    row->DestinationPrefix.Prefix.Ipv4.sin_family      = AF_INET;
    row->DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(network_host);
    row->DestinationPrefix.PrefixLength                = prefix_len;
    row->NextHop.Ipv4.sin_family                       = AF_INET;
    row->NextHop.Ipv4.sin_addr.s_addr                  = 0u;
    row->Metric                                        = 5u;
    if (CreateIpForwardEntry2(row) == NO_ERROR) {
        net->tun_route_count++;
    }
}

int cesp_win_net_configure(cesp_win_net_t *net,
                           uint32_t virtual_ip_host, uint8_t prefix_len, uint16_t mtu,
                           const uint32_t dns_host[2], uint8_t dns_count,
                           uint32_t endpoint_ip_host,
                           const cesp_cidr_t *allowed_ips, size_t allowed_count,
                           char *err_buf, size_t err_cap) {
    MIB_UNICASTIPADDRESS_ROW ip_row;
    MIB_IPINTERFACE_ROW if_row;
    size_t i;
    int is_full_tunnel = 0;

    net->endpoint_ip_host = endpoint_ip_host;

    /* 1. Assign IPv4 address to Wintun */
    InitializeUnicastIpAddressEntry(&ip_row);
    ip_row.InterfaceLuid                  = net->luid;
    ip_row.Address.Ipv4.sin_family        = AF_INET;
    ip_row.Address.Ipv4.sin_addr.s_addr   = htonl(virtual_ip_host);
    ip_row.OnLinkPrefixLength             = (prefix_len > 0u && prefix_len <= 32u) ? prefix_len : 32u;
    ip_row.DadState                       = IpDadStatePreferred;
    if (CreateUnicastIpAddressEntry(&ip_row) != NO_ERROR &&
        GetLastError() != ERROR_OBJECT_ALREADY_EXISTS) {
        if (err_buf) snprintf(err_buf, err_cap, "CreateUnicastIpAddressEntry failed");
        return -1;
    }

    /* 2. Set MTU and low interface metric */
    InitializeIpInterfaceEntry(&if_row);
    if_row.Family        = AF_INET;
    if_row.InterfaceLuid = net->luid;
    if (GetIpInterfaceEntry(&if_row) == NO_ERROR) {
        if_row.NlMtu                  = mtu ? mtu : 1380u;
        if_row.UseAutomaticMetric     = FALSE;
        if_row.Metric                 = 5u;
        if_row.SitePrefixLength       = 0u;
        (void)SetIpInterfaceEntry(&if_row);
    }

    /* 3. Configure DNS servers on Wintun adapter */
    if (dns_count > 0u && dns_host != NULL) {
        char ip_s[16], args[256];
        cesp_format_ipv4(dns_host[0], ip_s);
        snprintf(args, sizeof(args), "interface ip set dns name=\"%s\" static %s validate=no",
                 net->adapter_name, ip_s);
        run_netsh_hidden(args);
        if (dns_count > 1u && dns_host[1] != 0u) {
            cesp_format_ipv4(dns_host[1], ip_s);
            snprintf(args, sizeof(args), "interface ip add dns name=\"%s\" %s index=2 validate=no",
                     net->adapter_name, ip_s);
            run_netsh_hidden(args);
        }
    }

    /* 4. Check if full-tunnel (0.0.0.0/0) is requested -> add /32 endpoint bypass first */
    for (i = 0u; i < allowed_count; ++i) {
        if (allowed_ips[i].prefix_len == 0u) {
            is_full_tunnel = 1;
            break;
        }
    }
    if (is_full_tunnel) {
        (void)cesp_win_net_refresh_bypass_route(net);
        /* Split 0.0.0.0/0 into 0.0.0.0/1 + 128.0.0.0/1 so original default route stays untouched */
        add_tun_route(net, 0x00000000u, 1u);
        add_tun_route(net, 0x80000000u, 1u);
    } else {
        for (i = 0u; i < allowed_count; ++i) {
            add_tun_route(net, allowed_ips[i].network, allowed_ips[i].prefix_len);
        }
    }
    return 0;
}

void cesp_win_net_close(cesp_win_net_t *net) {
    size_t i;
    if (net == NULL) return;

    if (net->net_notify_handle != NULL) {
        CancelMibChangeNotify2(net->net_notify_handle);
        net->net_notify_handle = NULL;
    }
    for (i = 0u; i < net->tun_route_count; ++i) {
        (void)DeleteIpForwardEntry2(&net->tun_routes[i]);
    }
    net->tun_route_count = 0u;

    if (net->has_bypass_route) {
        (void)DeleteIpForwardEntry2(&net->bypass_route);
        net->has_bypass_route = 0;
    }

    if (net->session != NULL && g_WintunEndSession != NULL) {
        g_WintunEndSession(net->session);
        net->session = NULL;
    }
    if (net->adapter != NULL && g_WintunCloseAdapter != NULL) {
        g_WintunCloseAdapter(net->adapter);
        net->adapter = NULL;
    }
    if (net->wintun_dll != NULL) {
        FreeLibrary(net->wintun_dll);
        net->wintun_dll = NULL;
    }
}

BYTE *cesp_win_net_recv(cesp_win_net_t *net, DWORD *out_size) {
    if (!net || !net->session) return NULL;
    return g_WintunReceivePacket(net->session, out_size);
}

void cesp_win_net_release_recv(cesp_win_net_t *net, const BYTE *pkt) {
    if (net && net->session && pkt) {
        g_WintunReleaseReceivePacket(net->session, pkt);
    }
}

int cesp_win_net_send(cesp_win_net_t *net, const uint8_t *pkt, size_t len) {
    BYTE *dst;
    if (!net || !net->session || len == 0u || len > 65535u) return -1;
    dst = g_WintunAllocateSendPacket(net->session, (DWORD)len);
    if (!dst) return -1;
    memcpy(dst, pkt, len);
    g_WintunSendPacket(net->session, dst);
    return 0;
}

#endif /* _WIN32 */
