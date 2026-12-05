/**
 * @file win_wintun_vpn.c
 * @brief Native Windows Layer-3 IPsec ESP + Post-Quantum X-Wing IKEv2 VPN tunnel
 *        using WireGuard's Wintun driver (wintun.dll loaded dynamically), Winsock2
 *        UDP/4500 (RFC 3948 NAT-T + RFC 7383 Fragmentation), and Windows BCryptGenRandom.
 *
 * Usage (run client/server with Wintun in an Administrator terminal):
 *   1) Single-PC live test (real Wintun interface + real Windows ping.exe):
 *        Terminal 1:       win_wintun_vpn.exe server --echo 4500
 *        Terminal 2 (Adm): win_wintun_vpn.exe client 127.0.0.1 4500 10.99.0.2
 *        Terminal 3:       ping -t 10.99.0.1
 *
 *   2) Two-machine L3 VPN tunnel (both terminals as Administrator):
 *        Machine A:        win_wintun_vpn.exe server 4500 10.99.0.1
 *        Machine B:        win_wintun_vpn.exe client <MachineA_IP> 4500 10.99.0.2
 *        Machine B:        ping 10.99.0.1
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp/esp.h"
#include "esp/esp_ikev2.h"

/* --------------------------------------------------------------------------
 * Minimal Wintun Dynamic Loader (zero external headers or .lib required)
 * -------------------------------------------------------------------------- */

typedef struct _WINTUN_ADAPTER *WINTUN_ADAPTER_HANDLE;
typedef struct _TUN_SESSION    *WINTUN_SESSION_HANDLE;

typedef WINTUN_ADAPTER_HANDLE (WINAPI *fn_WintunCreateAdapter)(LPCWSTR, LPCWSTR, const GUID *);
typedef VOID                  (WINAPI *fn_WintunCloseAdapter)(WINTUN_ADAPTER_HANDLE);
typedef VOID                  (WINAPI *fn_WintunGetAdapterLUID)(WINTUN_ADAPTER_HANDLE, NET_LUID *);
typedef WINTUN_SESSION_HANDLE (WINAPI *fn_WintunStartSession)(WINTUN_ADAPTER_HANDLE, DWORD);
typedef VOID                  (WINAPI *fn_WintunEndSession)(WINTUN_SESSION_HANDLE);
typedef HANDLE                (WINAPI *fn_WintunGetReadWaitEvent)(WINTUN_SESSION_HANDLE);
typedef BYTE *                (WINAPI *fn_WintunReceivePacket)(WINTUN_SESSION_HANDLE, DWORD *);
typedef VOID                  (WINAPI *fn_WintunReleaseReceivePacket)(WINTUN_SESSION_HANDLE, const BYTE *);
typedef BYTE *                (WINAPI *fn_WintunAllocateSendPacket)(WINTUN_SESSION_HANDLE, DWORD);
typedef VOID                  (WINAPI *fn_WintunSendPacket)(WINTUN_SESSION_HANDLE, const BYTE *);

static struct {
    HMODULE                        dll;
    fn_WintunCreateAdapter         CreateAdapter;
    fn_WintunCloseAdapter          CloseAdapter;
    fn_WintunGetAdapterLUID        GetAdapterLUID;
    fn_WintunStartSession          StartSession;
    fn_WintunEndSession            EndSession;
    fn_WintunGetReadWaitEvent      GetReadWaitEvent;
    fn_WintunReceivePacket         ReceivePacket;
    fn_WintunReleaseReceivePacket  ReleaseReceivePacket;
    fn_WintunAllocateSendPacket    AllocateSendPacket;
    fn_WintunSendPacket            SendPacket;
} g_wt;

static int wintun_load(void) {
    g_wt.dll = LoadLibraryExA("wintun.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!g_wt.dll) {
        g_wt.dll = LoadLibraryA("wintun.dll");
    }
    if (!g_wt.dll) {
        fprintf(stderr, "[ERR] Could not load wintun.dll (err=%lu). Place wintun.dll next to the exe.\n",
                (unsigned long)GetLastError());
        return -1;
    }
#define LOAD_SYM(name) \
    do { \
        FARPROC p = GetProcAddress(g_wt.dll, "Wintun" #name); \
        if (!p) { fprintf(stderr, "[ERR] Missing symbol Wintun" #name "\n"); return -1; } \
        memcpy(&g_wt.name, &p, sizeof(p)); \
    } while (0)

    LOAD_SYM(CreateAdapter);
    LOAD_SYM(CloseAdapter);
    LOAD_SYM(GetAdapterLUID);
    LOAD_SYM(StartSession);
    LOAD_SYM(EndSession);
    LOAD_SYM(GetReadWaitEvent);
    LOAD_SYM(ReceivePacket);
    LOAD_SYM(ReleaseReceivePacket);
    LOAD_SYM(AllocateSendPacket);
    LOAD_SYM(SendPacket);
#undef LOAD_SYM
    return 0;
}

static int configure_adapter_ipv4(WINTUN_ADAPTER_HANDLE adapter, const char *ip_str, uint8_t prefix_len) {
    MIB_UNICASTIPADDRESS_ROW row;
    InitializeUnicastIpAddressEntry(&row);
    g_wt.GetAdapterLUID(adapter, &row.InterfaceLuid);
    row.Address.Ipv4.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip_str, &row.Address.Ipv4.sin_addr) != 1) {
        fprintf(stderr, "[ERR] Invalid IPv4 address: %s\n", ip_str);
        return -1;
    }
    row.OnLinkPrefixLength = prefix_len;
    row.DadState           = IpDadStatePreferred;

    DWORD rc = CreateUnicastIpAddressEntry(&row);
    if (rc != ERROR_SUCCESS && rc != ERROR_OBJECT_ALREADY_EXISTS) {
        fprintf(stderr, "[ERR] CreateUnicastIpAddressEntry(%s/%u) failed (err=%lu)\n",
                ip_str, (unsigned)prefix_len, (unsigned long)rc);
        return -1;
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * OS RNG (BCryptGenRandom), Monotonic Clock, Ctrl+C & ICMP Echo Helper
 * -------------------------------------------------------------------------- */

static volatile LONG g_running = 1;

static BOOL WINAPI on_ctrl_c(DWORD type) {
    (void)type;
    InterlockedExchange(&g_running, 0);
    return TRUE;
}

static int win_csprng(void *user_ctx, uint8_t *out, size_t len) {
    (void)user_ctx;
    NTSTATUS st = BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (st == 0) ? 0 : -1;
}

static uint64_t now_ns(void) {
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER c;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&c);
    return (uint64_t)((double)c.QuadPart * 1e9 / (double)freq.QuadPart);
}

static uint16_t inet_csum(const uint8_t *buf, size_t len) {
    uint32_t sum = 0u;
    for (size_t i = 0u; i + 1u < len; i += 2u) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1u];
    }
    if (len & 1u) {
        sum += (uint32_t)buf[len - 1u] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

/* Turn an IPv4 ICMP Echo Request (type 8) into an Echo Reply (type 0) in place. */
static int make_icmp_echo_reply(uint8_t *pkt, size_t len) {
    if (len < 28u || (pkt[0] >> 4) != 4u || pkt[9] != 1u) {
        return 0;
    }
    size_t ihl = (size_t)(pkt[0] & 0x0Fu) * 4u;
    if (ihl < 20u || ihl + 8u > len || pkt[ihl] != 8u) {
        return 0;
    }
    /* Swap src & dst IPv4 */
    uint8_t tmp[4];
    memcpy(tmp, pkt + 12u, 4u);
    memcpy(pkt + 12u, pkt + 16u, 4u);
    memcpy(pkt + 16u, tmp, 4u);

    /* Recompute IPv4 header checksum */
    pkt[10] = 0u;
    pkt[11] = 0u;
    uint16_t ip_sum = inet_csum(pkt, ihl);
    pkt[10] = (uint8_t)(ip_sum >> 8);
    pkt[11] = (uint8_t)(ip_sum & 0xFFu);

    /* Convert ICMP type 8 -> 0 and recompute ICMP checksum */
    pkt[ihl]      = 0u;
    pkt[ihl + 2u] = 0u;
    pkt[ihl + 3u] = 0u;
    uint16_t icmp_sum = inet_csum(pkt + ihl, len - ihl);
    pkt[ihl + 2u] = (uint8_t)(icmp_sum >> 8);
    pkt[ihl + 3u] = (uint8_t)(icmp_sum & 0xFFu);
    return 1;
}

static void send_ike_and_fragments(SOCKET sock, const struct sockaddr_in *peer,
                                   esp_ike_ctx_t *ike,
                                   const uint8_t *first_pkt, size_t first_len) {
    uint8_t frag[ESP_IKE_MAX_MSG_SIZE];
    size_t flen = 0u;
    int count = 0;

    if (first_len > 0u) {
        (void)sendto(sock, (const char *)first_pkt, (int)first_len, 0,
                     (const struct sockaddr *)peer, sizeof(*peer));
        count = 1;
    }
    while (esp_ike_next_fragment(ike, frag, sizeof(frag), &flen) == ESP_IKE_OK && flen > 0u) {
        (void)sendto(sock, (const char *)frag, (int)flen, 0,
                     (const struct sockaddr *)peer, sizeof(*peer));
        count++;
    }
    if (count > 1) {
        printf("[IKEv2] sent %d RFC 7383 SKF fragments (<= %u B)\n",
               count, (unsigned)ike->max_frag_size);
        fflush(stdout);
    }
}

/* Recompute IPv4 + TCP/UDP checksums after single-host --nat-loopback address rewrite. */
static uint16_t inet_csum_fold(uint32_t sum)
{
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum);
}

static uint32_t inet_csum_add(uint32_t sum, const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += ((uint32_t)buf[i] << 8) | buf[i + 1];
    }
    if (len & 1u) {
        sum += ((uint32_t)buf[len - 1] << 8);
    }
    return sum;
}

static void nat_rewrite_ipv4(uint8_t *pkt, size_t len, int inbound)
{
    if (len < 20u || (pkt[0] >> 4) != 4u) return;
    size_t ihl = (size_t)(pkt[0] & 0x0Fu) * 4u;
    if (ihl < 20u || ihl > len) return;

    static const uint8_t ip_0_1[4] = { 10, 99, 0, 1 };
    static const uint8_t ip_0_2[4] = { 10, 99, 0, 2 };
    static const uint8_t ip_1_1[4] = { 10, 99, 1, 1 };
    static const uint8_t ip_1_2[4] = { 10, 99, 1, 2 };

    if (inbound) {
        if (memcmp(pkt + 12, ip_0_2, 4) != 0 || memcmp(pkt + 16, ip_0_1, 4) != 0) return;
        memcpy(pkt + 12, ip_1_1, 4);
        memcpy(pkt + 16, ip_1_2, 4);
    } else {
        if (memcmp(pkt + 12, ip_1_2, 4) != 0 || memcmp(pkt + 16, ip_1_1, 4) != 0) return;
        memcpy(pkt + 12, ip_0_1, 4);
        memcpy(pkt + 16, ip_0_2, 4);
    }

    /* Recompute IPv4 header checksum */
    pkt[10] = 0; pkt[11] = 0;
    uint16_t ip_csum = inet_csum_fold(inet_csum_add(0u, pkt, ihl));
    pkt[10] = (uint8_t)(ip_csum >> 8);
    pkt[11] = (uint8_t)(ip_csum & 0xFFu);

    /* Recompute TCP (6) or UDP (17) L4 checksum */
    uint8_t proto = pkt[9];
    size_t l4_len = len - ihl;
    if ((proto == 6u && l4_len >= 20u) || (proto == 17u && l4_len >= 8u)) {
        size_t csum_off = (proto == 6u) ? (ihl + 16u) : (ihl + 6u);
        pkt[csum_off] = 0; pkt[csum_off + 1u] = 0;
        uint32_t sum = inet_csum_add(0u, pkt + 12, 8u); /* src + dst IP */
        sum += (uint32_t)proto + (uint32_t)l4_len;
        sum = inet_csum_add(sum, pkt + ihl, l4_len);
        uint16_t l4_csum = inet_csum_fold(sum);
        if (proto == 17u && l4_csum == 0u) l4_csum = 0xFFFFu;
        pkt[csum_off]      = (uint8_t)(l4_csum >> 8);
        pkt[csum_off + 1u] = (uint8_t)(l4_csum & 0xFFu);
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  Single-PC live test (Wintun + real ping.exe):\n"
            "    %s server --echo <port> [psk]\n"
            "    %s client <server_ip> <port> <tun_ip> [psk]\n"
            "  Two-machine VPN tunnel (both as Administrator):\n"
            "    %s server <port> <tun_ip> [psk]\n"
            "    %s client <server_ip> <port> <tun_ip> [psk]\n",
            prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    int is_server = 0;
    int echo_mode = 0;
    int sink_mode = 0;
    int bench_mode = 0;
    int nat_loopback = 0;
    const char *server_ip = "0.0.0.0";
    const char *tun_ip    = NULL;
    const char *psk_str   = "c-esp-xwing-wintun-psk-2026";
    uint16_t port         = 4500u;

    if (argc < 4) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "server") == 0) {
        is_server = 1;
        if (strcmp(argv[2], "--echo") == 0) {
            echo_mode = 1;
            port = (uint16_t)atoi(argv[3]);
            if (argc >= 5) psk_str = argv[4];
        } else if (strcmp(argv[2], "--sink") == 0) {
            sink_mode  = 1;
            bench_mode = 1;
            port = (uint16_t)atoi(argv[3]);
            if (argc >= 5) psk_str = argv[4];
        } else {
            port   = (uint16_t)atoi(argv[2]);
            tun_ip = argv[3];
            if (argc >= 5 && strcmp(argv[4], "--nat-loopback") == 0) {
                nat_loopback = 1;
                bench_mode   = 1;
            } else if (argc >= 5) {
                psk_str = argv[4];
            }
        }
    } else if (strcmp(argv[1], "client") == 0) {
        if (argc < 5) {
            print_usage(argv[0]);
            return 1;
        }
        server_ip = argv[2];
        port      = (uint16_t)atoi(argv[3]);
        tun_ip    = argv[4];
        if (argc >= 6 && strcmp(argv[5], "--bench") == 0) {
            bench_mode = 1;
        } else if (argc >= 6) {
            psk_str = argv[5];
        }
    } else {
        print_usage(argv[0]);
        return 1;
    }

    SetConsoleCtrlHandler(on_ctrl_c, TRUE);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[ERR] WSAStartup failed\n");
        return 1;
    }

    WINTUN_ADAPTER_HANDLE adapter = NULL;
    WINTUN_SESSION_HANDLE session = NULL;
    HANDLE tun_ev = NULL;
    uint64_t tx_pkts = 0u, rx_pkts = 0u;
    uint64_t replay_drops = 0u, auth_drops = 0u;

    if (!echo_mode && !sink_mode) {
        if (wintun_load() != 0) {
            WSACleanup();
            return 1;
        }
        const wchar_t *name = is_server ? L"c-esp-server" : L"c-esp-client";
        adapter = g_wt.CreateAdapter(name, L"c-esp", NULL);
        if (!adapter) {
            fprintf(stderr, "[ERR] WintunCreateAdapter failed (err=%lu). Run as Administrator!\n",
                    (unsigned long)GetLastError());
            WSACleanup();
            return 1;
        }
        if (configure_adapter_ipv4(adapter, tun_ip, 24u) != 0) {
            g_wt.CloseAdapter(adapter);
            WSACleanup();
            return 1;
        }
        session = g_wt.StartSession(adapter, 0x400000u); /* 4 MiB ring */
        if (!session) {
            fprintf(stderr, "[ERR] WintunStartSession failed (err=%lu)\n", (unsigned long)GetLastError());
            g_wt.CloseAdapter(adapter);
            WSACleanup();
            return 1;
        }
        tun_ev = g_wt.GetReadWaitEvent(session);
        printf("[WINTUN] Adapter '%s' up at %s/24\n", is_server ? "c-esp-server" : "c-esp-client", tun_ip);
    } else {
        printf("[ECHO] Responder running in userspace ICMP echo mode (no Wintun adapter needed)\n");
    }

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        fprintf(stderr, "[ERR] socket() failed\n");
        goto cleanup;
    }

    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family      = AF_INET;
    local_addr.sin_addr.s_addr = INADDR_ANY;
    local_addr.sin_port        = is_server ? htons(port) : 0u;
    if (bind(sock, (struct sockaddr *)&local_addr, sizeof(local_addr)) == SOCKET_ERROR) {
        fprintf(stderr, "[ERR] bind(port=%u) failed (err=%d)\n", (unsigned)port, WSAGetLastError());
        goto cleanup;
    }

    u_long nonblock = 1u;
    ioctlsocket(sock, FIONBIO, &nonblock);
    {
        int sock_buf = 4 * 1024 * 1024;
        (void)setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&sock_buf, sizeof(sock_buf));
        (void)setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (const char *)&sock_buf, sizeof(sock_buf));
    }
    WSAEVENT sock_ev = WSACreateEvent();
    WSAEventSelect(sock, sock_ev, FD_READ);

    struct sockaddr_in peer_addr;
    memset(&peer_addr, 0, sizeof(peer_addr));
    int has_peer = 0;
    if (!is_server) {
        peer_addr.sin_family = AF_INET;
        peer_addr.sin_port   = htons(port);
        if (inet_pton(AF_INET, server_ip, &peer_addr.sin_addr) != 1) {
            fprintf(stderr, "[ERR] Invalid server IP: %s\n", server_ip);
            goto cleanup;
        }
        has_peer = 1;
    }

    static esp_context_t esp_ctx;
    static esp_ike_ctx_t ike_ctx;
    (void)esp_context_init(&esp_ctx, 1u);

    esp_ike_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role                 = is_server ? ESP_IKE_ROLE_RESPONDER : ESP_IKE_ROLE_INITIATOR;
    cfg.aead                 = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg.kem                  = ESP_IKE_KEM_XWING;
    cfg.id_type              = ESP_IKE_ID_FQDN;
    cfg.psk                  = (const uint8_t *)psk_str;
    cfg.psk_len              = strlen(psk_str);
    cfg.local_id             = (const uint8_t *)(is_server ? "server.c-esp" : "client.c-esp");
    cfg.local_id_len         = 12u;
    cfg.peer_id              = (const uint8_t *)(is_server ? "client.c-esp" : "server.c-esp");
    cfg.peer_id_len          = 12u;
    cfg.child_lifetime.soft_packets = bench_mode ? 50000u : 100u;
    cfg.child_lifetime.hard_packets = bench_mode ? 100000u : 200u;
    cfg.rekey_overlap_ns     = 10000000000ULL;
    cfg.retransmit_base_ns   = 2000000000ULL;
    cfg.dpd_interval_ns      = 15000000000ULL;
    cfg.enable_natt          = 1u;
    cfg.enable_mobike        = 1u;
    cfg.local_ip             = 0x7F000001u;
    cfg.local_port           = port;
    cfg.peer_ip              = 0x7F000001u;
    cfg.peer_port            = port;
    cfg.max_frag_size        = 576u;          /* exercise RFC 7383 fragmentation on X-Wing rekeys */
    cfg.rng                  = win_csprng;

    if (esp_ike_init(&ike_ctx, &esp_ctx, &cfg) != ESP_IKE_OK) {
        fprintf(stderr, "[ERR] esp_ike_init failed\n");
        goto cleanup;
    }

    printf("[c-esp] Mode=%s | KEM=X-Wing (ML-KEM-768+X25519) | AEAD=ChaCha20-Poly1305 | NAT-T=UDP/%u | Frag=576B\n",
           is_server ? (echo_mode ? "SERVER-ECHO" : "SERVER") : "CLIENT", (unsigned)port);
    fflush(stdout);

    uint8_t udp_buf[2048];
    uint8_t ike_out[ESP_IKE_MAX_MSG_SIZE];
    uint8_t esp_frame[2048];
    uint64_t rx_bytes = 0u, last_stat_ns = now_ns(), last_stat_bytes = 0u, last_stat_pkts = 0u;

    if (!is_server) {
        size_t out_len = 0u;
        if (esp_ike_initiate(&ike_ctx, ike_out, sizeof(ike_out), &out_len) == ESP_IKE_OK) {
            send_ike_and_fragments(sock, &peer_addr, &ike_ctx, ike_out, out_len);
            printf("[IKEv2] -> IKE_SA_INIT sent (%zu B, X-Wing pk=1216 B)\n", out_len);
            fflush(stdout);
        }
    }

    while (InterlockedCompareExchange(&g_running, 1, 1)) {
        HANDLE waits[2];
        DWORD nwaits = 0u;
        waits[nwaits++] = sock_ev;
        if (tun_ev != NULL) {
            waits[nwaits++] = tun_ev;
        }
        (void)WaitForMultipleObjects(nwaits, waits, FALSE, 50u);
        WSAResetEvent(sock_ev);

        uint64_t tnow = now_ns();

        /* 1. Drain inbound UDP/4500 packets (IKEv2 or ESP) */
        for (;;) {
            struct sockaddr_in from;
            int from_len = (int)sizeof(from);
            int n = recvfrom(sock, (char *)udp_buf, (int)sizeof(udp_buf), 0,
                             (struct sockaddr *)&from, &from_len);
            if (n <= 0) {
                break;
            }
            if (!has_peer) {
                peer_addr = from;
                has_peer  = 1;
            }

            if (esp_ike_is_natt_ike(udp_buf, (size_t)n)) {
                size_t out_len = 0u;
                esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
                esp_ike_err_t err = esp_ike_recv(&ike_ctx, udp_buf, (size_t)n, tnow,
                                                 ike_out, sizeof(ike_out), &out_len, &ev);
                if (out_len > 0u) {
                    send_ike_and_fragments(sock, &peer_addr, &ike_ctx, ike_out, out_len);
                }
                if (ev == ESP_IKE_EVENT_SA_ESTABLISHED) {
                    printf("[IKEv2] SA ESTABLISHED! (X-Wing PQ + RFC 7383 frag=%u, tx_spi=0x%08X, rx_spi=0x%08X)\n",
                           (unsigned)ike_ctx.frag_negotiated,
                           (unsigned)esp_ctx.tx_sa.spi,
                           (unsigned)ike_ctx.local_child_spi);
                    fflush(stdout);
                } else if (ev == ESP_IKE_EVENT_CHILD_SA_REKEYED) {
                    printf("[IKEv2] PQ-PFS CHILD SA REKEYED (#%u, new tx_spi=0x%08X)\n",
                           (unsigned)ike_ctx.rekey_count, (unsigned)esp_ctx.tx_sa.spi);
                    fflush(stdout);
                } else if (ev == ESP_IKE_EVENT_CLOSED) {
                    printf("[IKEv2] Peer closed tunnel cleanly.\n");
                    InterlockedExchange(&g_running, 0);
                } else if (err != ESP_IKE_OK) {
                    printf("[IKEv2] recv err=%d (len=%d)\n", (int)err, n);
                    fflush(stdout);
                }
            } else if (ike_ctx.state == ESP_IKE_STATE_ESTABLISHED ||
                       ike_ctx.state == ESP_IKE_STATE_REKEY_SENT) {
                size_t off = 0u, plen = 0u;
                uint8_t nh = 0u;
                esp_event_t eev = ESP_EVENT_NONE;
                esp_err_t derr = esp_decrypt_in_place(&esp_ctx, udp_buf, (size_t)n, tnow,
                                                      &off, &plen, &nh, &eev);
                if (derr == ESP_OK && nh == 4u) {
                    rx_pkts++;
                    rx_bytes += (uint64_t)plen;
                    if (sink_mode) {
                        /* High-throughput sink: count decrypted bytes without per-packet I/O */
                    } else if (echo_mode) {
                        if (make_icmp_echo_reply(udp_buf + off, plen) && plen <= 1500u) {
                            size_t flen = 0u;
                            esp_event_t tx_ev = ESP_EVENT_NONE;
                            memcpy(esp_frame + ESP_HDR_SIZE, udp_buf + off, plen);
                            if (esp_encrypt_in_place(&esp_ctx, esp_frame, sizeof(esp_frame),
                                                     ESP_HDR_SIZE, plen, 4u, tnow, &flen, &tx_ev) == ESP_OK) {
                                (void)sendto(sock, (const char *)esp_frame, (int)flen, 0,
                                             (const struct sockaddr *)&peer_addr, sizeof(peer_addr));
                                tx_pkts++;
                                printf("[ESP]  rx #%llu (%zu B) -> ICMP Echo Reply tx #%llu (spi=0x%08X)\n",
                                       (unsigned long long)rx_pkts, plen,
                                       (unsigned long long)tx_pkts, (unsigned)esp_ctx.tx_sa.spi);
                                fflush(stdout);
                            }
                        }
                    } else if (session != NULL) {
                        if (nat_loopback) {
                            nat_rewrite_ipv4(udp_buf + off, plen, 1);
                        }
                        BYTE *out_pkt = g_wt.AllocateSendPacket(session, (DWORD)plen);
                        if (out_pkt != NULL) {
                            memcpy(out_pkt, udp_buf + off, plen);
                            g_wt.SendPacket(session, out_pkt);
                        }
                        if (!bench_mode && (rx_pkts <= 5u || (rx_pkts % 25u) == 0u)) {
                            printf("[ESP]  rx #%llu (%zu B decrypted -> Wintun)\n",
                                   (unsigned long long)rx_pkts, plen);
                            fflush(stdout);
                        }
                    }
                } else if (derr == ESP_ERR_REPLAY) {
                    replay_drops++;
                    if (!sink_mode) {
                        printf("[SEC]  REJECTED replay packet (total_replays=%llu)\n",
                               (unsigned long long)replay_drops);
                        fflush(stdout);
                    }
                } else if (derr == ESP_ERR_AUTH_FAILED || derr == ESP_ERR_BAD_PADDING) {
                    auth_drops++;
                    if (!sink_mode) {
                        printf("[SEC]  REJECTED tampered packet err=%d (total_auth_fail=%llu)\n",
                               (int)derr, (unsigned long long)auth_drops);
                        fflush(stdout);
                    }
                }
            }
        }

        /* 2. Drain outbound IPv4 packets from Wintun -> ESP -> UDP/4500 */
        if (session != NULL && has_peer &&
            (ike_ctx.state == ESP_IKE_STATE_ESTABLISHED || ike_ctx.state == ESP_IKE_STATE_REKEY_SENT)) {
            for (;;) {
                DWORD pkt_sz = 0u;
                BYTE *pkt = g_wt.ReceivePacket(session, &pkt_sz);
                if (!pkt) {
                    break;
                }
                if (pkt_sz >= 20u && pkt_sz <= 1500u && (pkt[0] >> 4) == 4u) {
                    size_t flen = 0u;
                    esp_event_t tx_ev = ESP_EVENT_NONE;
                    memcpy(esp_frame + ESP_HDR_SIZE, pkt, (size_t)pkt_sz);
                    if (nat_loopback) {
                        nat_rewrite_ipv4(esp_frame + ESP_HDR_SIZE, (size_t)pkt_sz, 0);
                    }
                    if (esp_encrypt_in_place(&esp_ctx, esp_frame, sizeof(esp_frame),
                                             ESP_HDR_SIZE, (size_t)pkt_sz, 4u, tnow,
                                             &flen, &tx_ev) == ESP_OK) {
                        (void)sendto(sock, (const char *)esp_frame, (int)flen, 0,
                                     (const struct sockaddr *)&peer_addr, sizeof(peer_addr));
                        tx_pkts++;
                        if (!bench_mode && (tx_pkts <= 5u || (tx_pkts % 25u) == 0u)) {
                            printf("[ESP]  tx #%llu (%lu B -> %zu B ESP, spi=0x%08X)\n",
                                   (unsigned long long)tx_pkts, (unsigned long)pkt_sz,
                                   flen, (unsigned)esp_ctx.tx_sa.spi);
                            fflush(stdout);
                        }
                        if (tx_ev == ESP_EVENT_SA_SOFT_EXPIRE &&
                            ike_ctx.state == ESP_IKE_STATE_ESTABLISHED) {
                            size_t rlen = 0u;
                            printf("[IKEv2] Soft lifetime reached -> triggering live PQ-PFS X-Wing rekey...\n");
                            fflush(stdout);
                            if (esp_ike_rekey_child_sa(&ike_ctx, ike_out, sizeof(ike_out), &rlen) == ESP_IKE_OK) {
                                send_ike_and_fragments(sock, &peer_addr, &ike_ctx, ike_out, rlen);
                            }
                        }
                    }
                }
                g_wt.ReleaseReceivePacket(session, pkt);
            }
        }

        /* 3. Advance Sans-IO timers (retransmits, DPD, RFC 3948 0xFF NAT keepalive) */
        if (sink_mode && (tnow - last_stat_ns) >= 1000000000ULL) {
            double dt = (double)(tnow - last_stat_ns) / 1e9;
            uint64_t dbytes = rx_bytes - last_stat_bytes;
            uint64_t dpkts  = rx_pkts  - last_stat_pkts;
            if (dpkts > 0u) {
                double mbps = ((double)dbytes * 8.0) / (dt * 1e6);
                double kpps = ((double)dpkts) / (dt * 1e3);
                printf("[BENCH] %.1f Mbps  |  %.1f kpps  |  total=%llu pkts (%.1f MB)  |  rekeys=%u\n",
                       mbps, kpps, (unsigned long long)rx_pkts,
                       (double)rx_bytes / (1024.0 * 1024.0), (unsigned)ike_ctx.rekey_count);
                fflush(stdout);
            }
            last_stat_ns    = tnow;
            last_stat_bytes = rx_bytes;
            last_stat_pkts  = rx_pkts;
        }
        if (has_peer) {
            uint64_t next_dl = 0u;
            size_t plen = 0u;
            esp_ike_event_t pev = ESP_IKE_EVENT_NONE;
            if (esp_ike_poll(&ike_ctx, tnow, &next_dl, ike_out, sizeof(ike_out), &plen, &pev) == ESP_IKE_OK &&
                plen > 0u) {
                send_ike_and_fragments(sock, &peer_addr, &ike_ctx, ike_out, plen);
            }
        }
    }

    if (has_peer && ike_ctx.state == ESP_IKE_STATE_ESTABLISHED) {
        size_t clen = 0u;
        if (esp_ike_close(&ike_ctx, ike_out, sizeof(ike_out), &clen) == ESP_IKE_OK && clen > 0u) {
            send_ike_and_fragments(sock, &peer_addr, &ike_ctx, ike_out, clen);
        }
    }
    esp_ike_wipe(&ike_ctx);
    esp_context_wipe(&esp_ctx);
    WSACloseEvent(sock_ev);

cleanup:
    if (sock != INVALID_SOCKET) closesocket(sock);
    if (session) g_wt.EndSession(session);
    if (adapter) g_wt.CloseAdapter(adapter);
    if (g_wt.dll) FreeLibrary(g_wt.dll);
    WSACleanup();
    printf("[c-esp] Tunnel shut down & keys wiped (tx=%llu, rx=%llu).\n",
           (unsigned long long)tx_pkts, (unsigned long long)rx_pkts);
    return 0;
}
