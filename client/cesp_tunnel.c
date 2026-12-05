/**
 * @file cesp_tunnel.c
 * @brief Road-Warrior VPN tunnel engine for Windows (Wintun + UDP/4500 NAT-T +
 *        IKEv2 PQ ML-KEM-768/X-Wing + CP IP/DNS + MOBIKE auto-roam + Kill-Switch).
 */
#ifdef _WIN32

#include "cesp_tunnel.h"
#include "cesp_win_net.h"

#include "esp/esp.h"
#include "esp/esp_ikev2.h"

#include <bcrypt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct cesp_tunnel {
    CRITICAL_SECTION    lock;
    HANDLE              thread;
    volatile LONG       stop_flag;
    cesp_vpn_profile_t  profile;
    cesp_tunnel_stats_t stats;

    /* Heavy crypto/IKE contexts heap-owned by controller (core remains zero-alloc) */
    esp_context_t       esp;
    esp_ike_ctx_t       ike;
    cesp_win_net_t      net;
};

int cesp_win_csprng(void *ctx, uint8_t *out, size_t len) {
    (void)ctx;
    return (BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) ? 0 : -1;
}

static uint64_t monotonic_ns(void) {
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER now;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&now);
    return (uint64_t)((now.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
}

const char *cesp_tun_state_name(cesp_tun_state_t st) {
    switch (st) {
        case CESP_TUN_DISCONNECTED: return "DISCONNECTED";
        case CESP_TUN_CONNECTING:   return "CONNECTING";
        case CESP_TUN_ESTABLISHED:  return "CONNECTED";
        case CESP_TUN_ROAMING:      return "ROAMING (MOBIKE)";
        case CESP_TUN_REKEYING:     return "REKEYING";
        case CESP_TUN_RECONNECTING: return "RECONNECTING";
        case CESP_TUN_ERROR:        return "ERROR";
        default:                    return "UNKNOWN";
    }
}

static void tun_log(cesp_tunnel_t *t, const char *fmt, ...) {
    char msg[CESP_LOG_LEN];
    SYSTEMTIME st;
    int prefix_len;
    va_list ap;

    GetLocalTime(&st);
    prefix_len = snprintf(msg, sizeof(msg), "[%02u:%02u:%02u] ",
                          (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    va_start(ap, fmt);
    if (prefix_len > 0 && (size_t)prefix_len < sizeof(msg)) {
        vsnprintf(msg + prefix_len, sizeof(msg) - (size_t)prefix_len, fmt, ap);
    }
    va_end(ap);

    EnterCriticalSection(&t->lock);
    snprintf(t->stats.logs[t->stats.log_seq % CESP_LOG_LINES], CESP_LOG_LEN, "%s", msg);
    t->stats.log_seq++;
    LeaveCriticalSection(&t->lock);
}

static void tun_set_state(cesp_tunnel_t *t, cesp_tun_state_t st, const char *err) {
    EnterCriticalSection(&t->lock);
    t->stats.state = st;
    if (err != NULL) {
        snprintf(t->stats.last_error, sizeof(t->stats.last_error), "%s", err);
    }
    LeaveCriticalSection(&t->lock);
}

static SOCKET open_udp_socket(uint16_t *out_port) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in bind_addr;
    int alen = (int)sizeof(bind_addr);
    u_long nonblock = 1u;
    int buf_sz = 4 * 1024 * 1024;

    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family      = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind_addr.sin_port        = 0u;
    if (bind(s, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0 ||
        getsockname(s, (struct sockaddr *)&bind_addr, &alen) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    (void)ioctlsocket(s, FIONBIO, &nonblock);
    (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_sz, (int)sizeof(buf_sz));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_sz, (int)sizeof(buf_sz));
    *out_port = ntohs(bind_addr.sin_port);
    return s;
}

static void send_all_ike(SOCKET sock, const struct sockaddr_in *peer,
                         esp_ike_ctx_t *ike, const uint8_t *first, size_t first_len) {
    uint8_t frag[ESP_IKE_MAX_MSG_SIZE];
    if (first_len > 0u) {
        (void)sendto(sock, (const char *)first, (int)first_len, 0,
                     (const struct sockaddr *)peer, (int)sizeof(*peer));
    }
    for (;;) {
        size_t flen = 0u;
        if (esp_ike_next_fragment(ike, frag, sizeof(frag), &flen) != ESP_IKE_OK || flen == 0u) {
            break;
        }
        (void)sendto(sock, (const char *)frag, (int)flen, 0,
                     (const struct sockaddr *)peer, (int)sizeof(*peer));
    }
}

static DWORD WINAPI tunnel_thread_proc(LPVOID arg) {
    cesp_tunnel_t *t = (cesp_tunnel_t *)arg;
    const cesp_vpn_profile_t *p = &t->profile;
    uint32_t endpoint_ip = 0u;
    struct sockaddr_in peer;
    SOCKET sock = INVALID_SOCKET;
    uint16_t local_port = 0u;
    uint32_t local_ip = 0x7F000001u;
    int net_opened = 0;
    int net_configured = 0;
    uint8_t rx_buf[4096];
    uint8_t tx_buf[ESP_IKE_MAX_MSG_SIZE];
    uint8_t esp_buf[2048];
    uint32_t backoff_ms = 1000u;

    tun_set_state(t, CESP_TUN_CONNECTING, "");
    tun_log(t, "Resolving %s:%u...", p->endpoint_host, (unsigned)p->endpoint_port);

    if (cesp_win_resolve_ipv4(p->endpoint_host, &endpoint_ip) != 0) {
        tun_log(t, "DNS resolution failed for %s", p->endpoint_host);
        tun_set_state(t, CESP_TUN_ERROR, "Cannot resolve endpoint hostname");
        return 1;
    }

    {
        char ep_s[16];
        cesp_format_ipv4(endpoint_ip, ep_s);
        tun_log(t, "Endpoint resolved: %s:%u", ep_s, (unsigned)p->endpoint_port);
    }

    memset(&peer, 0, sizeof(peer));
    peer.sin_family      = AF_INET;
    peer.sin_port        = htons(p->endpoint_port);
    peer.sin_addr.s_addr = htonl(endpoint_ip);

    EnterCriticalSection(&t->lock);
    t->stats.endpoint_ip       = endpoint_ip;
    t->stats.endpoint_port     = p->endpoint_port;
    t->stats.killswitch_active = (uint8_t)(p->enable_killswitch ? 1u : 0u);
    snprintf(t->stats.cipher_label, sizeof(t->stats.cipher_label), "%s",
             (p->aead == ESP_IKE_AEAD_AES256_GCM) ? "AES-256-GCM (AES-NI)" : "ChaCha20-Poly1305");
    snprintf(t->stats.pq_label, sizeof(t->stats.pq_label), "%s",
             (p->addke1 == ESP_IKE_KEM_MLKEM768_IANA) ? "RFC 9370 ML-KEM-768" :
             (p->kem == ESP_IKE_KEM_XWING)            ? "X-Wing Hybrid PQ" : "X25519 Classical");
    snprintf(t->stats.auth_label, sizeof(t->stats.auth_label), "%s",
             (p->has_local_ed25519 && p->has_peer_ed25519) ? "Ed25519 (RFC 7427)" : "IKEv2 PSK");
    LeaveCriticalSection(&t->lock);

    while (!InterlockedCompareExchange(&t->stop_flag, 0, 0)) {
        esp_ike_config_t cfg;
        size_t tx_len = 0u;
        uint64_t connected_ns = 0u;
        uint64_t last_rate_ns = monotonic_ns();
        uint64_t last_tx_bytes = 0u, last_rx_bytes = 0u;
        uint64_t next_ike_rekey_ns = 0u;
        int need_reconnect = 0;

        (void)cesp_win_query_local_ip(endpoint_ip, &local_ip);
        sock = open_udp_socket(&local_port);
        if (sock == INVALID_SOCKET) {
            tun_log(t, "Failed to open UDP socket");
            Sleep(backoff_ms);
            continue;
        }

        (void)esp_context_init(&t->esp, 1u);
        memset(&cfg, 0, sizeof(cfg));
        cfg.role                     = ESP_IKE_ROLE_INITIATOR;
        cfg.aead                     = p->aead;
        cfg.kem                      = p->kem;
        cfg.addke1                   = p->addke1;
        cfg.id_type                  = ESP_IKE_ID_FQDN;
        cfg.local_id                 = (const uint8_t *)p->local_id;
        cfg.local_id_len             = strlen(p->local_id);
        cfg.peer_id                  = (const uint8_t *)p->peer_id;
        cfg.peer_id_len              = strlen(p->peer_id);
        cfg.enable_natt              = 1u;
        cfg.enable_mobike            = (uint8_t)(p->enable_mobike ? 1u : 0u);
        cfg.request_virtual_ip       = (uint8_t)(p->static_ip == 0u ? 1u : 0u);
        cfg.local_ip                 = local_ip;
        cfg.local_port               = local_port;
        cfg.peer_ip                  = endpoint_ip;
        cfg.peer_port                = p->endpoint_port;
        cfg.max_frag_size            = 1200u;
        cfg.retransmit_base_ns       = 2000000000ULL;
        cfg.max_retransmits          = 5u;
        cfg.dpd_interval_ns          = (uint64_t)p->dpd_seconds * 1000000000ULL;
        cfg.nat_keepalive_interval_ns = 20000000000ULL;
        cfg.child_lifetime.soft_time_ns = (uint64_t)p->rekey_seconds * 1000000000ULL;
        cfg.child_lifetime.hard_time_ns = (uint64_t)(p->rekey_seconds + 300u) * 1000000000ULL;
        cfg.rekey_overlap_ns         = 15000000000ULL;
        cfg.rng                      = cesp_win_csprng;

        if (p->has_local_ed25519 && p->has_peer_ed25519) {
            cfg.auth_method        = ESP_IKE_AUTH_ED25519;
            cfg.local_ed25519_seed = p->local_ed25519_seed;
            cfg.peer_ed25519_pk    = p->peer_ed25519_pk;
        } else {
            cfg.auth_method = ESP_IKE_AUTH_PSK;
            cfg.psk         = p->psk;
            cfg.psk_len     = p->psk_len;
        }

        if (esp_ike_init(&t->ike, &t->esp, &cfg) != ESP_IKE_OK ||
            esp_ike_initiate(&t->ike, tx_buf, sizeof(tx_buf), &tx_len) != ESP_IKE_OK) {
            tun_log(t, "IKEv2 init failed");
            closesocket(sock);
            Sleep(backoff_ms);
            continue;
        }

        tun_log(t, "IKE_SA_INIT -> %s:%u (UDP/%u)", p->endpoint_host, (unsigned)p->endpoint_port, (unsigned)local_port);
        send_all_ike(sock, &peer, &t->ike, tx_buf, tx_len);

        while (!InterlockedCompareExchange(&t->stop_flag, 0, 0) && !need_reconnect) {
            uint64_t now_ns = monotonic_ns();
            int did_work = 0;

            /* 1. Drain UDP socket (IKEv2 NAT-T or ESP) */
            for (;;) {
                struct sockaddr_in from;
                int flen = (int)sizeof(from);
                int r = recvfrom(sock, (char *)rx_buf, (int)sizeof(rx_buf), 0,
                                 (struct sockaddr *)&from, &flen);
                if (r <= 0) break;
                did_work = 1;

                /* 1-byte NAT-T keepalive or 4-byte Non-ESP marker -> IKEv2 control plane */
                if (r == 1 || (r >= 4 && rx_buf[0] == 0u && rx_buf[1] == 0u &&
                               rx_buf[2] == 0u && rx_buf[3] == 0u)) {
                    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
                    size_t reply_len = 0u;
                    esp_ike_err_t ierr = esp_ike_recv(&t->ike, rx_buf, (size_t)r, now_ns,
                                                      tx_buf, sizeof(tx_buf), &reply_len, &ev);
                    if (reply_len > 0u) {
                        send_all_ike(sock, &peer, &t->ike, tx_buf, reply_len);
                    }
                    if (ierr != ESP_IKE_OK) {
                        tun_log(t, "[SEC] IKEv2 rejected packet (err=%d, notify=%u)",
                                (int)ierr, (unsigned)t->ike.last_notify_type);
                        EnterCriticalSection(&t->lock);
                        t->stats.sec_drops++;
                        LeaveCriticalSection(&t->lock);
                        if (ierr == ESP_IKE_ERR_AUTH_FAILED && t->ike.state != ESP_IKE_STATE_ESTABLISHED) {
                            tun_set_state(t, CESP_TUN_ERROR, "Authentication failed (check keys/ID)");
                            need_reconnect = 1;
                            break;
                        }
                        continue;
                    }

                    if (ev == ESP_IKE_EVENT_SA_ESTABLISHED) {
                        uint32_t vip = (t->ike.assigned_ip != 0u) ? t->ike.assigned_ip : p->static_ip;
                        uint8_t prefix = (t->ike.assigned_ip != 0u) ? 32u :
                                         (p->static_prefix_len ? p->static_prefix_len : 24u);
                        const uint32_t *dns_arr = (t->ike.assigned_dns_count > 0u) ? t->ike.assigned_dns : p->static_dns;
                        uint8_t dns_cnt = (t->ike.assigned_dns_count > 0u) ? t->ike.assigned_dns_count : p->static_dns_count;
                        char vip_s[16], err_s[160];

                        backoff_ms = 1000u;
                        connected_ns = now_ns;
                        next_ike_rekey_ns = (p->ike_rekey_seconds > 0u)
                                                ? (now_ns + (uint64_t)p->ike_rekey_seconds * 1000000000ULL)
                                                : 0u;

                        if (!net_opened) {
                            if (cesp_win_net_open(&t->net, p->adapter_name, err_s, sizeof(err_s)) != 0) {
                                tun_log(t, "[ERR] %s", err_s);
                                tun_set_state(t, CESP_TUN_ERROR, err_s);
                                InterlockedExchange(&t->stop_flag, 1);
                                break;
                            }
                            net_opened = 1;
                        }
                        if (!net_configured && vip != 0u) {
                            if (cesp_win_net_configure(&t->net, vip, prefix, p->mtu,
                                                       dns_arr, dns_cnt, endpoint_ip,
                                                       p->allowed_ips, p->allowed_ip_count,
                                                       err_s, sizeof(err_s)) != 0) {
                                tun_log(t, "[ERR] %s", err_s);
                                tun_set_state(t, CESP_TUN_ERROR, err_s);
                                InterlockedExchange(&t->stop_flag, 1);
                                break;
                            }
                            net_configured = 1;
                        }

                        cesp_format_ipv4(vip, vip_s);
                        tun_log(t, "CONNECTED! IP=%s PQ=%u MOBIKE=%u",
                                vip_s, (unsigned)(t->ike.intermediate_negotiated || p->kem == ESP_IKE_KEM_XWING),
                                (unsigned)t->ike.mobike_negotiated);

                        EnterCriticalSection(&t->lock);
                        t->stats.state         = CESP_TUN_ESTABLISHED;
                        t->stats.virtual_ip    = vip;
                        t->stats.dns_count     = dns_cnt;
                        if (dns_cnt > 0u) t->stats.dns[0] = dns_arr[0];
                        if (dns_cnt > 1u) t->stats.dns[1] = dns_arr[1];
                        t->stats.mobike_active = t->ike.mobike_negotiated;
                        t->stats.pq_active     = (uint8_t)((t->ike.intermediate_negotiated || p->kem == ESP_IKE_KEM_XWING) ? 1u : 0u);
                        t->stats.last_error[0] = '\0';
                        LeaveCriticalSection(&t->lock);
                    } else if (ev == ESP_IKE_EVENT_CHILD_SA_REKEYED) {
                        tun_log(t, "Child SA PFS rekeyed (new TX SPI=0x%08X)", (unsigned)t->esp.tx_sa.spi);
                        EnterCriticalSection(&t->lock);
                        t->stats.rekeys_child++;
                        t->stats.state = CESP_TUN_ESTABLISHED;
                        LeaveCriticalSection(&t->lock);
                    } else if (ev == ESP_IKE_EVENT_IKE_REKEYED) {
                        tun_log(t, "IKE_SA rotated (RFC 7296 §2.18, new SPIi=0x%016llX)",
                                (unsigned long long)t->ike.spi_i);
                        next_ike_rekey_ns = (p->ike_rekey_seconds > 0u)
                                                ? (now_ns + (uint64_t)p->ike_rekey_seconds * 1000000000ULL)
                                                : 0u;
                        EnterCriticalSection(&t->lock);
                        t->stats.rekeys_ike++;
                        t->stats.state = CESP_TUN_ESTABLISHED;
                        LeaveCriticalSection(&t->lock);
                    } else if (ev == ESP_IKE_EVENT_MOBIKE_UPDATED) {
                        tun_log(t, "MOBIKE address roam confirmed (UDP/%u)", (unsigned)local_port);
                        EnterCriticalSection(&t->lock);
                        t->stats.mobike_roams++;
                        t->stats.state = CESP_TUN_ESTABLISHED;
                        LeaveCriticalSection(&t->lock);
                    } else if (ev == ESP_IKE_EVENT_CLOSED) {
                        tun_log(t, "Peer closed IKE_SA; reconnecting...");
                        need_reconnect = 1;
                        break;
                    }
                } else if (t->ike.state == ESP_IKE_STATE_ESTABLISHED && net_configured) {
                    /* ESP data-plane packet */
                    size_t poff = 0u, plen = 0u;
                    uint8_t nh = 0u;
                    esp_event_t esp_ev = ESP_EVENT_NONE;
                    esp_err_t rc = esp_decrypt_in_place(&t->esp, rx_buf, (size_t)r, now_ns,
                                                        &poff, &plen, &nh, &esp_ev);
                    if (rc == ESP_OK && plen > 0u) {
                        (void)cesp_win_net_send(&t->net, rx_buf + poff, plen);
                        EnterCriticalSection(&t->lock);
                        t->stats.rx_bytes += plen;
                        LeaveCriticalSection(&t->lock);
                    } else {
                        EnterCriticalSection(&t->lock);
                        t->stats.sec_drops++;
                        LeaveCriticalSection(&t->lock);
                    }
                }
            }

            /* 2. Drain Wintun TX packets -> ESP encrypt -> UDP/4500 */
            if (t->ike.state == ESP_IKE_STATE_ESTABLISHED && net_configured) {
                for (;;) {
                    DWORD pkt_sz = 0u;
                    BYTE *pkt = cesp_win_net_recv(&t->net, &pkt_sz);
                    if (!pkt) break;
                    did_work = 1;
                    if (pkt_sz >= 20u && pkt_sz <= 1600u && (pkt[0] >> 4) == 4u) {
                        size_t flen = 0u;
                        esp_event_t esp_ev = ESP_EVENT_NONE;
                        memcpy(esp_buf + ESP_HDR_SIZE, pkt, pkt_sz);
                        if (esp_encrypt_in_place(&t->esp, esp_buf, sizeof(esp_buf),
                                                 ESP_HDR_SIZE, pkt_sz, 4u /* IPv4 */,
                                                 now_ns, &flen, &esp_ev) == ESP_OK) {
                            (void)sendto(sock, (const char *)esp_buf, (int)flen, 0,
                                         (const struct sockaddr *)&peer, (int)sizeof(peer));
                            EnterCriticalSection(&t->lock);
                            t->stats.tx_bytes += pkt_sz;
                            LeaveCriticalSection(&t->lock);
                            if (esp_ev == ESP_EVENT_SA_SOFT_EXPIRE && !t->ike.awaiting_reply) {
                                size_t rk_len = 0u;
                                if (esp_ike_rekey_child_sa(&t->ike, tx_buf, sizeof(tx_buf), &rk_len) == ESP_IKE_OK) {
                                    tun_set_state(t, CESP_TUN_REKEYING, NULL);
                                    send_all_ike(sock, &peer, &t->ike, tx_buf, rk_len);
                                }
                            }
                        }
                    }
                    cesp_win_net_release_recv(&t->net, pkt);
                }

                /* 3. Automatic MOBIKE roam if Windows reported a physical IP/interface change */
                if (InterlockedExchange(&t->net.roam_needed, 0) &&
                    t->ike.mobike_negotiated && !t->ike.awaiting_reply) {
                    uint16_t new_port = 0u;
                    SOCKET new_sock;
                    (void)cesp_win_net_refresh_bypass_route(&t->net);
                    (void)cesp_win_query_local_ip(endpoint_ip, &local_ip);
                    new_sock = open_udp_socket(&new_port);
                    if (new_sock != INVALID_SOCKET) {
                        size_t mb_len = 0u;
                        closesocket(sock);
                        sock = new_sock;
                        local_port = new_port;
                        if (esp_ike_update_addresses(&t->ike, local_ip, local_port,
                                                     tx_buf, sizeof(tx_buf), &mb_len) == ESP_IKE_OK) {
                            tun_set_state(t, CESP_TUN_ROAMING, NULL);
                            tun_log(t, "Network change detected -> MOBIKE roaming (UDP/%u)", (unsigned)local_port);
                            send_all_ike(sock, &peer, &t->ike, tx_buf, mb_len);
                        }
                    }
                }

                /* 4. Periodic RFC 7296 §2.18 IKE_SA rekey */
                if (next_ike_rekey_ns > 0u && now_ns >= next_ike_rekey_ns && !t->ike.awaiting_reply) {
                    size_t irk_len = 0u;
                    if (esp_ike_rekey_ike_sa(&t->ike, tx_buf, sizeof(tx_buf), &irk_len) == ESP_IKE_OK) {
                        tun_set_state(t, CESP_TUN_REKEYING, NULL);
                        send_all_ike(sock, &peer, &t->ike, tx_buf, irk_len);
                        next_ike_rekey_ns = now_ns + 60000000000ULL;
                    }
                }
            }

            /* 5. IKEv2 Sans-IO timers (retransmit, DPD, NAT-T keepalive) */
            {
                esp_ike_event_t pev = ESP_IKE_EVENT_NONE;
                size_t plen = 0u;
                uint64_t next_dl = 0u;
                (void)esp_ike_poll(&t->ike, now_ns, &next_dl, tx_buf, sizeof(tx_buf), &plen, &pev);
                if (plen > 0u) {
                    send_all_ike(sock, &peer, &t->ike, tx_buf, plen);
                }
                if (pev == ESP_IKE_EVENT_PEER_DEAD) {
                    tun_log(t, "Peer dead (DPD/retransmit timeout) -> reconnecting");
                    need_reconnect = 1;
                    break;
                }
            }

            /* 6. Update Mbps & uptime telemetry every 500 ms */
            if (now_ns - last_rate_ns >= 500000000ULL) {
                double dt = (double)(now_ns - last_rate_ns) / 1e9;
                EnterCriticalSection(&t->lock);
                t->stats.tx_mbps = ((double)(t->stats.tx_bytes - last_tx_bytes) * 8.0) / (dt * 1e6);
                t->stats.rx_mbps = ((double)(t->stats.rx_bytes - last_rx_bytes) * 8.0) / (dt * 1e6);
                last_tx_bytes = t->stats.tx_bytes;
                last_rx_bytes = t->stats.rx_bytes;
                if (connected_ns > 0u && t->stats.state == CESP_TUN_ESTABLISHED) {
                    t->stats.uptime_sec = (now_ns - connected_ns) / 1000000000ULL;
                }
                LeaveCriticalSection(&t->lock);
                last_rate_ns = now_ns;
            }

            if (!did_work) {
                if (net_opened && t->net.read_event != NULL) {
                    WaitForSingleObject(t->net.read_event, 2u);
                } else {
                    Sleep(2u);
                }
            }
        }

        /* Clean INFORMATIONAL Delete if user requested stop */
        if (InterlockedCompareExchange(&t->stop_flag, 0, 0) && t->ike.state == ESP_IKE_STATE_ESTABLISHED) {
            size_t dlen = 0u;
            if (esp_ike_close(&t->ike, tx_buf, sizeof(tx_buf), &dlen) == ESP_IKE_OK && dlen > 0u) {
                send_all_ike(sock, &peer, &t->ike, tx_buf, dlen);
            }
        }
        esp_ike_wipe(&t->ike);
        esp_context_wipe(&t->esp);
        if (sock != INVALID_SOCKET) {
            closesocket(sock);
            sock = INVALID_SOCKET;
        }

        if (!InterlockedCompareExchange(&t->stop_flag, 0, 0)) {
            /* Kill-switch: keep Wintun routes up while reconnecting if enabled */
            if (!p->enable_killswitch && net_opened) {
                cesp_win_net_close(&t->net);
                net_opened = 0;
                net_configured = 0;
            }
            tun_set_state(t, CESP_TUN_RECONNECTING, NULL);
            Sleep(backoff_ms);
            if (backoff_ms < 16000u) backoff_ms *= 2u;
        }
    }

    if (net_opened) {
        cesp_win_net_close(&t->net);
    }
    tun_log(t, "Disconnected cleanly (routes & keys wiped)");
    EnterCriticalSection(&t->lock);
    t->stats.state   = CESP_TUN_DISCONNECTED;
    t->stats.tx_mbps = 0.0;
    t->stats.rx_mbps = 0.0;
    LeaveCriticalSection(&t->lock);
    return 0;
}

cesp_tunnel_t *cesp_tunnel_create(void) {
    cesp_tunnel_t *t = (cesp_tunnel_t *)calloc(1u, sizeof(cesp_tunnel_t));
    if (!t) return NULL;
    InitializeCriticalSection(&t->lock);
    return t;
}

void cesp_tunnel_destroy(cesp_tunnel_t *t) {
    if (!t) return;
    cesp_tunnel_stop(t);
    cesp_profile_wipe(&t->profile);
    DeleteCriticalSection(&t->lock);
    free(t);
}

int cesp_tunnel_start(cesp_tunnel_t *t, const cesp_vpn_profile_t *profile) {
    if (!t || !profile) return -1;
    cesp_tunnel_stop(t);
    t->profile = *profile;
    InterlockedExchange(&t->stop_flag, 0);
    EnterCriticalSection(&t->lock);
    memset(&t->stats, 0, sizeof(t->stats));
    t->stats.state = CESP_TUN_CONNECTING;
    LeaveCriticalSection(&t->lock);

    t->thread = CreateThread(NULL, 0u, tunnel_thread_proc, t, 0u, NULL);
    return (t->thread != NULL) ? 0 : -1;
}

void cesp_tunnel_stop(cesp_tunnel_t *t) {
    if (!t || !t->thread) return;
    InterlockedExchange(&t->stop_flag, 1);
    WaitForSingleObject(t->thread, 5000u);
    CloseHandle(t->thread);
    t->thread = NULL;
}

void cesp_tunnel_snapshot(cesp_tunnel_t *t, cesp_tunnel_stats_t *out) {
    if (!t || !out) return;
    EnterCriticalSection(&t->lock);
    *out = t->stats;
    LeaveCriticalSection(&t->lock);
}

#endif /* _WIN32 */
