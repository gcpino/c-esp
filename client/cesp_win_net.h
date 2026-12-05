/**
 * @file cesp_win_net.h
 * @brief Windows Wintun adapter, IP/DNS setup, split/full-tunnel routing,
 *        kill-switch, and automatic MOBIKE network-change watcher.
 */
#ifndef CESP_WIN_NET_H
#define CESP_WIN_NET_H

#include "cesp_config.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <netioapi.h>
#include <iphlpapi.h>

typedef void *WINTUN_ADAPTER_HANDLE;
typedef void *WINTUN_SESSION_HANDLE;

typedef struct {
    HMODULE               wintun_dll;
    WINTUN_ADAPTER_HANDLE adapter;
    WINTUN_SESSION_HANDLE session;
    HANDLE                read_event;
    NET_LUID              luid;
    NET_IFINDEX           if_index;
    char                  adapter_name[64];

    /* Endpoint bypass route (/32 via physical gateway) */
    uint32_t              endpoint_ip_host;
    int                   has_bypass_route;
    MIB_IPFORWARD_ROW2    bypass_route;

    /* Installed tunnel routes (for clean teardown / kill-switch) */
    MIB_IPFORWARD_ROW2    tun_routes[CESP_MAX_ALLOWED_IPS + 2u];
    size_t                tun_route_count;

    /* MOBIKE automatic address-change watcher */
    HANDLE                net_notify_handle;
    volatile LONG         roam_needed;
} cesp_win_net_t;

/** Resolve hostname or IPv4 literal into host-byte-order uint32_t. */
int cesp_win_resolve_ipv4(const char *host, uint32_t *out_ip_host);

/** Load wintun.dll, create adapter, start ring session, and register MOBIKE watcher. */
int cesp_win_net_open(cesp_win_net_t *net, const char *adapter_name,
                      char *err_buf, size_t err_cap);

/** Configure IPv4 address, MTU, DNS servers, and split/full-tunnel routes on Wintun. */
int cesp_win_net_configure(cesp_win_net_t *net,
                           uint32_t virtual_ip_host, uint8_t prefix_len, uint16_t mtu,
                           const uint32_t dns_host[2], uint8_t dns_count,
                           uint32_t endpoint_ip_host,
                           const cesp_cidr_t *allowed_ips, size_t allowed_count,
                           char *err_buf, size_t err_cap);

/** Refresh the /32 endpoint bypass route after a physical network change (MOBIKE). */
int cesp_win_net_refresh_bypass_route(cesp_win_net_t *net);

/** Remove installed tunnel routes (unless keep_killswitch != 0) and close Wintun cleanly. */
void cesp_win_net_close(cesp_win_net_t *net);

/** Receive one IP packet from Wintun (non-blocking). Returns pointer + size, or NULL. */
BYTE *cesp_win_net_recv(cesp_win_net_t *net, DWORD *out_size);
void  cesp_win_net_release_recv(cesp_win_net_t *net, const BYTE *pkt);

/** Inject one decrypted IP packet into Wintun. Returns 0 on success. */
int cesp_win_net_send(cesp_win_net_t *net, const uint8_t *pkt, size_t len);

/** Query best local source IPv4 (host order) to reach dst_ip_host. */
int cesp_win_query_local_ip(uint32_t dst_ip_host, uint32_t *out_local_ip_host);

#endif /* _WIN32 */
#endif /* CESP_WIN_NET_H */
