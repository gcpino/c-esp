/**
 * @file cesp_tunnel.c
 * @brief Real Linux /dev/net/tun userspace IPsec VPN daemon powered by freestanding
 *        libcesp.a + libcesp_ike.a (RFC 7296 IKEv2 + X-Wing ML-KEM-768/X25519 PQ KEM
 *        + RFC 3948 UDP-encapsulated ESP + live make-before-break PFS rekeying).
 *
 * Build (Linux):
 *   make tunnel
 *
 * Usage:
 *   ./build/cesp_tunnel --role responder --tun tun0 --bind 10.99.0.2:4500 \
 *       --peer 10.99.0.1:4500 --psk secret [--aead chacha|aesgcm] [--rekey-packets 500]
 */
#if !defined(__linux__)
#include <stdio.h>
int main(void) {
    fprintf(stderr, "[cesp_tunnel] Linux-only (/dev/net/tun required).\n");
    return 1;
}
#else

#define _POSIX_C_SOURCE 200809L

#include "esp/esp_ikev2.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int urandom_rng(void *ctx, uint8_t *out, size_t len) {
    int fd = *(int *)ctx;
    size_t got = 0u;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int parse_ipv4_port(const char *spec, struct sockaddr_in *out) {
    const char *colon = strchr(spec, ':');
    char ip_buf[64];
    size_t ip_len;
    unsigned long port;
    char *endp = NULL;

    if (!colon) return -1;
    ip_len = (size_t)(colon - spec);
    if (ip_len == 0u || ip_len >= sizeof(ip_buf)) return -1;
    memcpy(ip_buf, spec, ip_len);
    ip_buf[ip_len] = '\0';

    port = strtoul(colon + 1, &endp, 10);
    if (!endp || *endp != '\0' || port == 0UL || port > 65535UL) return -1;

    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port   = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip_buf, &out->sin_addr) != 1) return -1;
    return 0;
}

static int open_tun(const char *ifname) {
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) return -1;

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)(IFF_TUN | IFF_NO_PI);
    if (ifname && ifname[0] != '\0') {
        size_t n = strlen(ifname);
        if (n >= IFNAMSIZ) n = IFNAMSIZ - 1u;
        memcpy(ifr.ifr_name, ifname, n);
        ifr.ifr_name[n] = '\0';
    }
    if (ioctl(fd, TUNSETIFF, (void *)&ifr) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void send_ike_udp(int udp_fd, const struct sockaddr_in *peer,
                         const uint8_t *ike_msg, size_t ike_len) {
    uint8_t pkt[ESP_IKE_NATT_MARKER_SIZE + ESP_IKE_MAX_MSG_SIZE];
    if (ike_len == 0u || ike_len > ESP_IKE_MAX_MSG_SIZE) return;
    pkt[0] = 0u;
    pkt[1] = 0u;
    pkt[2] = 0u;
    pkt[3] = 0u;
    memcpy(pkt + ESP_IKE_NATT_MARKER_SIZE, ike_msg, ike_len);
    (void)sendto(udp_fd, pkt, ESP_IKE_NATT_MARKER_SIZE + ike_len, 0,
                 (const struct sockaddr *)peer, (socklen_t)sizeof(*peer));
}

int main(int argc, char **argv) {
    esp_ike_role_t role = ESP_IKE_ROLE_INITIATOR;
    esp_ike_aead_t aead = ESP_IKE_AEAD_CHACHA20_POLY1305;
    const char *tun_name = "tun0";
    const char *bind_str = NULL;
    const char *peer_str = NULL;
    const char *psk_str  = "cesp-xwing-tunnel-psk";
    uint64_t rekey_packets = 10000ULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) {
            ++i;
            if (strcmp(argv[i], "initiator") == 0) role = ESP_IKE_ROLE_INITIATOR;
            else if (strcmp(argv[i], "responder") == 0) role = ESP_IKE_ROLE_RESPONDER;
            else { fprintf(stderr, "Invalid --role: %s\n", argv[i]); return 1; }
        } else if (strcmp(argv[i], "--tun") == 0 && i + 1 < argc) {
            tun_name = argv[++i];
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_str = argv[++i];
        } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
            peer_str = argv[++i];
        } else if (strcmp(argv[i], "--psk") == 0 && i + 1 < argc) {
            psk_str = argv[++i];
        } else if (strcmp(argv[i], "--aead") == 0 && i + 1 < argc) {
            ++i;
            if (strcmp(argv[i], "chacha") == 0) aead = ESP_IKE_AEAD_CHACHA20_POLY1305;
            else if (strcmp(argv[i], "aesgcm") == 0) aead = ESP_IKE_AEAD_AES256_GCM;
            else { fprintf(stderr, "Invalid --aead: %s\n", argv[i]); return 1; }
        } else if (strcmp(argv[i], "--rekey-packets") == 0 && i + 1 < argc) {
            rekey_packets = strtoull(argv[++i], NULL, 10);
            if (rekey_packets < 10ULL) rekey_packets = 10ULL;
        }
    }

    if (!bind_str || !peer_str) {
        fprintf(stderr, "Usage: %s --role initiator|responder --tun <if> --bind <ip:port> --peer <ip:port> [--psk <key>]\n", argv[0]);
        return 1;
    }

    struct sockaddr_in bind_addr, peer_addr;
    if (parse_ipv4_port(bind_str, &bind_addr) != 0 || parse_ipv4_port(peer_str, &peer_addr) != 0) {
        fprintf(stderr, "[cesp_tunnel] Invalid --bind or --peer address.\n");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int rng_fd = open("/dev/urandom", O_RDONLY);
    if (rng_fd < 0) {
        perror("open(/dev/urandom)");
        return 1;
    }

    int tun_fd = open_tun(tun_name);
    if (tun_fd < 0) {
        perror("open_tun");
        close(rng_fd);
        return 1;
    }

    int udp_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp_fd < 0) {
        perror("socket");
        close(tun_fd);
        close(rng_fd);
        return 1;
    }
    int opt = 1;
    (void)setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, (socklen_t)sizeof(opt));
    int buf_sz = 1024 * 1024;
    (void)setsockopt(udp_fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
    (void)setsockopt(udp_fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, (socklen_t)sizeof(buf_sz));

    if (bind(udp_fd, (const struct sockaddr *)&bind_addr, (socklen_t)sizeof(bind_addr)) != 0) {
        perror("bind");
        close(udp_fd);
        close(tun_fd);
        close(rng_fd);
        return 1;
    }

    static const uint8_t id_init[] = "initiator.cesp.tunnel";
    static const uint8_t id_resp[] = "responder.cesp.tunnel";

    esp_context_t esp_ctx;
    esp_ike_ctx_t ike_ctx;
    esp_ike_config_t cfg;

    if (esp_context_init(&esp_ctx, 1u) != ESP_OK) {
        fprintf(stderr, "[cesp_tunnel] esp_context_init failed.\n");
        close(udp_fd);
        close(tun_fd);
        close(rng_fd);
        return 1;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.role                        = role;
    cfg.aead                        = aead;
    cfg.kem                         = ESP_IKE_KEM_XWING; /* Hybrid ML-KEM-768 + X25519 */
    cfg.psk                         = (const uint8_t *)psk_str;
    cfg.psk_len                     = strlen(psk_str);
    cfg.local_id                    = (role == ESP_IKE_ROLE_INITIATOR) ? id_init : id_resp;
    cfg.local_id_len                = (role == ESP_IKE_ROLE_INITIATOR) ? (sizeof(id_init) - 1u) : (sizeof(id_resp) - 1u);
    cfg.peer_id                     = (role == ESP_IKE_ROLE_INITIATOR) ? id_resp : id_init;
    cfg.peer_id_len                 = (role == ESP_IKE_ROLE_INITIATOR) ? (sizeof(id_resp) - 1u) : (sizeof(id_init) - 1u);
    cfg.child_lifetime.soft_packets = rekey_packets;
    cfg.child_lifetime.hard_packets = rekey_packets * 4ULL;
    cfg.child_lifetime.soft_bytes   = 1ULL << 34;
    cfg.child_lifetime.hard_bytes   = 1ULL << 35;
    cfg.child_lifetime.soft_time_ns = 300000000000ULL;
    cfg.child_lifetime.hard_time_ns = 600000000000ULL;
    cfg.rekey_overlap_ns            = 10000000000ULL;
    cfg.retransmit_base_ns          = 1000000000ULL;
    cfg.max_retransmits             = 10u;
    cfg.dpd_interval_ns             = 15000000000ULL;
    cfg.rng                         = urandom_rng;
    cfg.rng_ctx                     = &rng_fd;

    if (esp_ike_init(&ike_ctx, &esp_ctx, &cfg) != ESP_IKE_OK) {
        fprintf(stderr, "[cesp_tunnel] esp_ike_init failed.\n");
        esp_context_wipe(&esp_ctx);
        close(udp_fd);
        close(tun_fd);
        close(rng_fd);
        return 1;
    }

    printf("[cesp_tunnel:%s] tun=%s bind=%s peer=%s kem=X-Wing aead=%s rekey_pkts=%llu\n",
           role == ESP_IKE_ROLE_INITIATOR ? "init" : "resp",
           tun_name, bind_str, peer_str,
           aead == ESP_IKE_AEAD_CHACHA20_POLY1305 ? "ChaCha20-Poly1305" : "AES-256-GCM",
           (unsigned long long)rekey_packets);
    fflush(stdout);

    uint8_t wire[ESP_IKE_MAX_MSG_SIZE];
    size_t wire_len = 0u;
    if (role == ESP_IKE_ROLE_INITIATOR) {
        if (esp_ike_initiate(&ike_ctx, wire, sizeof(wire), &wire_len) == ESP_IKE_OK && wire_len > 0u) {
            send_ike_udp(udp_fd, &peer_addr, wire, wire_len);
        }
    }

    uint64_t tx_pkts = 0ULL, rx_pkts = 0ULL;
    uint64_t tx_bytes = 0ULL, rx_bytes = 0ULL;
    uint64_t rekey_count = 0ULL;
    uint8_t buf[2048];
    uint8_t reply[ESP_IKE_MAX_MSG_SIZE];

    while (!g_stop) {
        struct pollfd pfds[2];
        pfds[0].fd = udp_fd;
        pfds[0].events = POLLIN;
        pfds[1].fd = tun_fd;
        pfds[1].events = (ike_ctx.state == ESP_IKE_STATE_ESTABLISHED ||
                          ike_ctx.state == ESP_IKE_STATE_REKEY_SENT) ? POLLIN : 0;

        int rc = poll(pfds, 2, 50);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }

        uint64_t now_ns = monotonic_ns();

        /* 1. Inbound UDP (IKEv2 Non-ESP Marker or ESP data frame) */
        if (rc > 0 && (pfds[0].revents & POLLIN)) {
            struct sockaddr_in src;
            socklen_t slen = (socklen_t)sizeof(src);
            ssize_t n = recvfrom(udp_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
            if (n > 0) {
                size_t rlen = (size_t)n;
                if (rlen > ESP_IKE_NATT_MARKER_SIZE &&
                    buf[0] == 0u && buf[1] == 0u && buf[2] == 0u && buf[3] == 0u) {
                    /* RFC 3948 Non-ESP Marker -> IKEv2 control plane */
                    size_t reply_len = 0u;
                    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
                    esp_ike_err_t err = esp_ike_recv(
                        &ike_ctx, buf + ESP_IKE_NATT_MARKER_SIZE, rlen - ESP_IKE_NATT_MARKER_SIZE,
                        now_ns, reply, sizeof(reply), &reply_len, &ev);
                    if (err == ESP_IKE_OK) {
                        if (reply_len > 0u) {
                            send_ike_udp(udp_fd, &src, reply, reply_len);
                        }
                        if (ev == ESP_IKE_EVENT_SA_ESTABLISHED) {
                            peer_addr = src;
                            printf("[cesp_tunnel:%s] IKEv2+X-Wing ESTABLISHED (tx_spi=0x%08X)\n",
                                   role == ESP_IKE_ROLE_INITIATOR ? "init" : "resp",
                                   esp_ctx.tx_sa.spi);
                            fflush(stdout);
                        } else if (ev == ESP_IKE_EVENT_CHILD_SA_REKEYED) {
                            ++rekey_count;
                            printf("[cesp_tunnel:%s] Live PQ-PFS REKEY #%llu (new tx_spi=0x%08X)\n",
                                   role == ESP_IKE_ROLE_INITIATOR ? "init" : "resp",
                                   (unsigned long long)rekey_count,
                                   esp_ctx.tx_sa.spi);
                            fflush(stdout);
                        } else if (ev == ESP_IKE_EVENT_CLOSED) {
                            printf("[cesp_tunnel:%s] Peer closed session cleanly.\n",
                                   role == ESP_IKE_ROLE_INITIATOR ? "init" : "resp");
                            fflush(stdout);
                            break;
                        }
                    }
                } else if (rlen >= ESP_HDR_SIZE + 2u + ESP_ICV_SIZE &&
                           (ike_ctx.state == ESP_IKE_STATE_ESTABLISHED ||
                            ike_ctx.state == ESP_IKE_STATE_REKEY_SENT)) {
                    /* ESP data packet -> in-place AEAD decryption -> TUN */
                    size_t off = 0u, plen = 0u;
                    uint8_t nh = 0u;
                    esp_event_t ev = ESP_EVENT_NONE;
                    if (esp_decrypt_in_place(&esp_ctx, buf, rlen, now_ns, &off, &plen, &nh, &ev) == ESP_OK) {
                        if (nh == 4u && plen >= 20u) {
                            ssize_t wn = write(tun_fd, buf + off, plen);
                            if (wn > 0) {
                                ++rx_pkts;
                                rx_bytes += plen;
                            }
                        }
                    }
                }
            }
        }

        /* 2. Outbound TUN IPv4 packet -> in-place ESP encryption -> UDP */
        if (rc > 0 && (pfds[1].revents & POLLIN)) {
            ssize_t n = read(tun_fd, buf + ESP_HDR_SIZE, sizeof(buf) - ESP_HDR_SIZE - 64u);
            if (n >= 20) {
                /* Only encapsulate IPv4 packets */
                if ((buf[ESP_HDR_SIZE] >> 4u) == 4u) {
                    size_t flen = 0u;
                    esp_event_t ev = ESP_EVENT_NONE;
                    if (esp_encrypt_in_place(&esp_ctx, buf, sizeof(buf), ESP_HDR_SIZE,
                                             (size_t)n, 4u /* IPPROTO_IPIP */,
                                             now_ns, &flen, &ev) == ESP_OK) {
                        (void)sendto(udp_fd, buf, flen, 0,
                                     (const struct sockaddr *)&peer_addr,
                                     (socklen_t)sizeof(peer_addr));
                        ++tx_pkts;
                        tx_bytes += (size_t)n;
                        if (ev == ESP_EVENT_SA_SOFT_EXPIRE &&
                            role == ESP_IKE_ROLE_INITIATOR &&
                            ike_ctx.state == ESP_IKE_STATE_ESTABLISHED &&
                            !ike_ctx.awaiting_reply) {
                            size_t rlen = 0u;
                            if (esp_ike_rekey_child_sa(&ike_ctx, reply, sizeof(reply), &rlen) == ESP_IKE_OK && rlen > 0u) {
                                send_ike_udp(udp_fd, &peer_addr, reply, rlen);
                            }
                        }
                    }
                }
            }
        }

        /* 3. Periodic timers (retransmit, DPD, SA overlap expiry) */
        {
            size_t plen = 0u;
            esp_ike_event_t iev = ESP_IKE_EVENT_NONE;
            uint64_t ike_dl = 0ULL, next_dl = 0ULL;
            esp_event_t eev = ESP_EVENT_NONE;
            if (esp_ike_poll(&ike_ctx, now_ns, &ike_dl, reply, sizeof(reply), &plen, &iev) == ESP_IKE_OK && plen > 0u) {
                send_ike_udp(udp_fd, &peer_addr, reply, plen);
            }
            (void)esp_context_poll(&esp_ctx, now_ns, &next_dl, &eev);
        }
    }

    if (ike_ctx.state == ESP_IKE_STATE_ESTABLISHED) {
        size_t clen = 0u;
        if (esp_ike_close(&ike_ctx, reply, sizeof(reply), &clen) == ESP_IKE_OK && clen > 0u) {
            send_ike_udp(udp_fd, &peer_addr, reply, clen);
        }
    }

    printf("[cesp_tunnel:%s] Summary: tx=%llu pkts (%llu B) | rx=%llu pkts (%llu B) | rekeys=%llu\n",
           role == ESP_IKE_ROLE_INITIATOR ? "init" : "resp",
           (unsigned long long)tx_pkts, (unsigned long long)tx_bytes,
           (unsigned long long)rx_pkts, (unsigned long long)rx_bytes,
           (unsigned long long)rekey_count);
    fflush(stdout);

    esp_ike_wipe(&ike_ctx);
    esp_context_wipe(&esp_ctx);
    close(udp_fd);
    close(tun_fd);
    close(rng_fd);
    return 0;
}
#endif
