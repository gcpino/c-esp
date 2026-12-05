/**
 * @file cesp_cli.c
 * @brief Road-Warrior VPN CLI client (cesp-vpn.exe) for Windows Wintun.
 *
 * Usage:
 *   cesp-vpn.exe keygen
 *   cesp-vpn.exe up <profile.conf>
 */
#ifdef _WIN32

#include "cesp_config.h"
#include "cesp_tunnel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_quit = 0;

static BOOL WINAPI on_ctrl_c(DWORD ctrl_type) {
    (void)ctrl_type;
    InterlockedExchange(&g_quit, 1);
    return TRUE;
}

static void print_usage(void) {
    printf("c-esp Road-Warrior PQ IPsec VPN Client\n");
    printf("Usage:\n");
    printf("  cesp-vpn.exe keygen              Generate Ed25519 keypair + strongSwan SPKI PEM\n");
    printf("  cesp-vpn.exe up <profile.conf>   Connect VPN tunnel (run as Administrator)\n");
}

int main(int argc, char **argv) {
    WSADATA wsa;
    cesp_vpn_profile_t profile;
    cesp_tunnel_t *tun;
    char err_buf[256];
    uint32_t last_log_seq = 0u;

    if (argc < 2) {
        print_usage();
        return 1;
    }

    if (strcmp(argv[1], "keygen") == 0) {
        return cesp_print_ed25519_keygen(cesp_win_csprng, NULL) == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "up") != 0 || argc < 3) {
        print_usage();
        return 1;
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[ERR] WSAStartup failed\n");
        return 1;
    }

    if (cesp_profile_load(argv[2], &profile, err_buf, sizeof(err_buf)) != 0) {
        fprintf(stderr, "[ERR] %s\n", err_buf);
        WSACleanup();
        return 1;
    }

    SetConsoleCtrlHandler(on_ctrl_c, TRUE);
    tun = cesp_tunnel_create();
    if (!tun || cesp_tunnel_start(tun, &profile) != 0) {
        fprintf(stderr, "[ERR] Failed to start tunnel engine\n");
        cesp_profile_wipe(&profile);
        WSACleanup();
        return 1;
    }

    printf("c-esp VPN starting (%s -> %s:%u)... Press Ctrl+C to disconnect.\n",
           argv[2], profile.endpoint_host, (unsigned)profile.endpoint_port);

    while (!InterlockedCompareExchange(&g_quit, 0, 0)) {
        cesp_tunnel_stats_t st;
        cesp_tunnel_snapshot(tun, &st);

        while (last_log_seq < st.log_seq) {
            if (st.log_seq - last_log_seq > CESP_LOG_LINES) {
                last_log_seq = st.log_seq - CESP_LOG_LINES;
            }
            printf("\r%-100s\r%s\n", "", st.logs[last_log_seq % CESP_LOG_LINES]);
            last_log_seq++;
        }

        {
            char ip_s[16];
            cesp_format_ipv4(st.virtual_ip, ip_s);
            printf("\r[%s] IP=%s | %s | %s | TX=%.2f RX=%.2f Mbps | rekeys=%u/%u roams=%u sec=%u   ",
                   cesp_tun_state_name(st.state),
                   st.virtual_ip ? ip_s : "-",
                   st.cipher_label, st.pq_label,
                   st.tx_mbps, st.rx_mbps,
                   (unsigned)st.rekeys_child, (unsigned)st.rekeys_ike,
                   (unsigned)st.mobike_roams, (unsigned)st.sec_drops);
            fflush(stdout);
        }

        if (st.state == CESP_TUN_ERROR) {
            printf("\n[ERR] %s\n", st.last_error);
            break;
        }
        Sleep(250u);
    }

    printf("\nDisconnecting...\n");
    cesp_tunnel_destroy(tun);
    cesp_profile_wipe(&profile);
    WSACleanup();
    return 0;
}

#else
#include <stdio.h>
int main(void) {
    fprintf(stderr, "cesp-vpn CLI is currently built for Windows Wintun (see examples/linux_udp_tun.c for Linux).\n");
    return 1;
}
#endif
