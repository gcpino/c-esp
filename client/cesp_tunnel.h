/**
 * @file cesp_tunnel.h
 * @brief Thread-safe Road-Warrior VPN tunnel engine (Wintun + UDP/4500 + IKEv2 PQ + MOBIKE)
 *        shared by both cesp-vpn.exe (CLI) and cesp-vpn-tray.exe (Win32 Tray GUI).
 */
#ifndef CESP_TUNNEL_H
#define CESP_TUNNEL_H

#include "cesp_config.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>

#define CESP_LOG_LINES 16u
#define CESP_LOG_LEN   128u

typedef enum {
    CESP_TUN_DISCONNECTED = 0,
    CESP_TUN_CONNECTING   = 1,
    CESP_TUN_ESTABLISHED  = 2,
    CESP_TUN_ROAMING      = 3,
    CESP_TUN_REKEYING     = 4,
    CESP_TUN_RECONNECTING = 5,
    CESP_TUN_ERROR        = 6
} cesp_tun_state_t;

typedef struct {
    cesp_tun_state_t state;
    uint32_t         virtual_ip;
    uint32_t         dns[2];
    uint8_t          dns_count;
    uint32_t         endpoint_ip;
    uint16_t         endpoint_port;
    uint8_t          mobike_active;
    uint8_t          pq_active;
    uint8_t          killswitch_active;
    char             cipher_label[32];
    char             pq_label[32];
    char             auth_label[24];
    char             last_error[160];

    uint64_t         tx_bytes;
    uint64_t         rx_bytes;
    double           tx_mbps;
    double           rx_mbps;
    uint32_t         rekeys_child;
    uint32_t         rekeys_ike;
    uint32_t         mobike_roams;
    uint32_t         sec_drops;
    uint64_t         uptime_sec;

    char             logs[CESP_LOG_LINES][CESP_LOG_LEN];
    uint32_t         log_seq;
} cesp_tunnel_stats_t;

typedef struct cesp_tunnel cesp_tunnel_t;

/** OS CSPRNG callback backed by Windows BCryptGenRandom. */
int cesp_win_csprng(void *ctx, uint8_t *out, size_t len);

/** Allocate and initialize a tunnel controller (call WSAStartup once before use). */
cesp_tunnel_t *cesp_tunnel_create(void);
void           cesp_tunnel_destroy(cesp_tunnel_t *t);

/** Start VPN tunnel asynchronously using the provided profile. Returns 0 on launch. */
int  cesp_tunnel_start(cesp_tunnel_t *t, const cesp_vpn_profile_t *profile);

/** Gracefully stop VPN tunnel (sends IKE Delete, cleans routes/Wintun, wipes keys). */
void cesp_tunnel_stop(cesp_tunnel_t *t);

/** Thread-safe snapshot of live tunnel status, throughput, and recent log lines. */
void cesp_tunnel_snapshot(cesp_tunnel_t *t, cesp_tunnel_stats_t *out);

/** Human-readable name for cesp_tun_state_t. */
const char *cesp_tun_state_name(cesp_tun_state_t st);

#endif /* _WIN32 */
#endif /* CESP_TUNNEL_H */
