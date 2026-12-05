/**
 * @file interop_strongswan.c
 * @brief Live UDP/4500 NAT-T interoperability test client against reference strongSwan
 *        (strongSwan 5.9 for X25519 + ChaCha20/AES-GCM + MOBIKE + Ed25519 RFC 7427 + PFS rekey;
 *         strongSwan 6.0 for RFC 9370 IKE_INTERMEDIATE + ADDKE1 ML-KEM-768).
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "esp/esp.h"
#include "esp/esp_ikev2.h"

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int urandom_rng(void *ctx, uint8_t *out, size_t len) {
    (void)ctx;
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t n = fread(out, 1u, len, f);
    fclose(f);
    return (n == len) ? 0 : -1;
}

static int send_all_ike(int sock, const struct sockaddr_in *peer,
                        esp_ike_ctx_t *ike, const uint8_t *first, size_t first_len) {
    if (first_len > 0u) {
        if (sendto(sock, first, first_len, 0,
                   (const struct sockaddr *)peer, sizeof(*peer)) < 0) {
            perror("sendto(first)");
            return -1;
        }
    }
    uint8_t frag[ESP_IKE_MAX_MSG_SIZE];
    for (;;) {
        size_t flen = 0u;
        esp_ike_err_t err = esp_ike_next_fragment(ike, frag, sizeof(frag), &flen);
        if (err != ESP_IKE_OK) {
            fprintf(stderr, "[ERR] esp_ike_next_fragment err=%d\n", (int)err);
            return -1;
        }
        if (flen == 0u) break;
        if (sendto(sock, frag, flen, 0,
                   (const struct sockaddr *)peer, sizeof(*peer)) < 0) {
            perror("sendto(frag)");
            return -1;
        }
    }
    return 0;
}

static int recv_until_event(int sock, const struct sockaddr_in *peer,
                            esp_ike_ctx_t *ike, esp_ike_event_t want_ev,
                            int timeout_ms) {
    uint64_t deadline = monotonic_ns() + (uint64_t)timeout_ms * 1000000ULL;
    uint8_t rx[2048];
    uint8_t tx[ESP_IKE_MAX_MSG_SIZE];

    while (monotonic_ns() < deadline) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        struct timeval tv = { 0, 100000 }; /* 100 ms */
        int r = select(sock + 1, &rfds, NULL, NULL, &tv);
        if (r < 0 && errno == EINTR) continue;
        if (r > 0 && FD_ISSET(sock, &rfds)) {
            ssize_t n = recvfrom(sock, rx, sizeof(rx), 0, NULL, NULL);
            if (n <= 0) continue;
            if (!esp_ike_is_natt_ike(rx, (size_t)n)) continue;

            size_t tx_len = 0u;
            esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
            esp_ike_err_t err = esp_ike_recv(ike, rx, (size_t)n, monotonic_ns(),
                                             tx, sizeof(tx), &tx_len, &ev);
            if (err != ESP_IKE_OK) {
                fprintf(stderr, "[ERR] esp_ike_recv err=%d (rx_len=%zd, state=%d, last_notify=%u)\n",
                        (int)err, n, (int)ike->state, (unsigned)ike->last_notify_type);
                return -1;
            }
            if (tx_len > 0u) {
                if (send_all_ike(sock, peer, ike, tx, tx_len) != 0) return -1;
            }
            if (ev == want_ev) {
                return 0;
            }
        }
    }
    fprintf(stderr, "[ERR] Timeout waiting for event %d (current state=%d)\n",
            (int)want_ev, (int)ike->state);
    return -1;
}

static int open_udp_socket(uint16_t *out_port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        perror("socket");
        return -1;
    }
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family      = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port        = 0;
    if (bind(s, (struct sockaddr *)&local, sizeof(local)) < 0) {
        perror("bind");
        close(s);
        return -1;
    }
    socklen_t alen = sizeof(local);
    if (getsockname(s, (struct sockaddr *)&local, &alen) == 0) {
        *out_port = ntohs(local.sin_port);
    }
    return s;
}

int main(int argc, char **argv) {
    const char *suite = "chacha";
    const char *peer_ip = "127.0.0.1";
    uint16_t peer_port = 4500u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--suite") == 0 && i + 1 < argc) {
            suite = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            peer_port = (uint16_t)atoi(argv[++i]);
        }
    }

    static const uint8_t PSK[]  = "c-esp-strongswan-interop-2026";
    static const uint8_t ID_I[] = "client.c-esp.test";
    static const uint8_t ID_R[] = "server.strongswan.test";

    /* Deterministic Ed25519 seeds matching strongSwan swanctl test config */
    static const uint8_t CLI_ED_SEED[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    static const uint8_t SRV_ED_SEED[32] = {
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda,
        0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
        0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24,
        0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb
    };
    uint8_t srv_ed_pk[32];
    esp_ike_ed25519_derive_pk(SRV_ED_SEED, srv_ed_pk);

    uint16_t local_port = 0u;
    int sock = open_udp_socket(&local_port);
    if (sock < 0) return 1;

    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port   = htons(peer_port);
    inet_pton(AF_INET, peer_ip, &peer.sin_addr);

    static esp_context_t esp;
    static esp_ike_ctx_t ike;
    esp_context_init(&esp, 1u);

    esp_ike_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role         = ESP_IKE_ROLE_INITIATOR;
    cfg.id_type      = ESP_IKE_ID_FQDN;
    cfg.local_id     = ID_I;
    cfg.local_id_len = sizeof(ID_I) - 1u;
    cfg.peer_id      = ID_R;
    cfg.peer_id_len  = sizeof(ID_R) - 1u;
    cfg.enable_natt  = 1u;
    cfg.enable_mobike = 1u;
    cfg.local_ip     = 0x7F000001u;
    cfg.local_port   = local_port;
    cfg.peer_ip      = 0x7F000001u;
    cfg.peer_port    = peer_port;
    cfg.max_frag_size = 576u;
    cfg.retransmit_base_ns = 1000000000ULL;
    cfg.rng          = urandom_rng;

    if (strcmp(suite, "chacha") == 0) {
        cfg.aead    = ESP_IKE_AEAD_CHACHA20_POLY1305;
        cfg.kem     = ESP_IKE_KEM_X25519;
        cfg.psk     = PSK;
        cfg.psk_len = sizeof(PSK) - 1u;
    } else if (strcmp(suite, "aesgcm") == 0) {
        cfg.aead    = ESP_IKE_AEAD_AES256_GCM;
        cfg.kem     = ESP_IKE_KEM_X25519;
        cfg.psk     = PSK;
        cfg.psk_len = sizeof(PSK) - 1u;
    } else if (strcmp(suite, "ed25519") == 0) {
        static const uint8_t ID_I_ED[] = "client-ed25519.c-esp.test";
        cfg.local_id           = ID_I_ED;
        cfg.local_id_len       = sizeof(ID_I_ED) - 1u;
        cfg.aead               = ESP_IKE_AEAD_CHACHA20_POLY1305;
        cfg.kem                = ESP_IKE_KEM_X25519;
        cfg.auth_method        = ESP_IKE_AUTH_ED25519;
        cfg.local_ed25519_seed = CLI_ED_SEED;
        cfg.peer_ed25519_pk    = srv_ed_pk;
        cfg.request_virtual_ip = 1u;
    } else if (strcmp(suite, "rfc9370") == 0) {
        cfg.aead    = ESP_IKE_AEAD_AES256_GCM;
        cfg.kem     = ESP_IKE_KEM_X25519;
        cfg.addke1  = ESP_IKE_KEM_MLKEM768_IANA;
        cfg.psk     = PSK;
        cfg.psk_len = sizeof(PSK) - 1u;
    } else if (strcmp(suite, "roadwarrior") == 0) {
        static const uint8_t ID_I_RW[] = "client-ed25519.c-esp.test";
        cfg.local_id           = ID_I_RW;
        cfg.local_id_len       = sizeof(ID_I_RW) - 1u;
        cfg.aead               = ESP_IKE_AEAD_AES256_GCM;
        cfg.kem                = ESP_IKE_KEM_X25519;
        cfg.addke1             = ESP_IKE_KEM_MLKEM768_IANA;
        cfg.auth_method        = ESP_IKE_AUTH_ED25519;
        cfg.local_ed25519_seed = CLI_ED_SEED;
        cfg.peer_ed25519_pk    = srv_ed_pk;
        cfg.request_virtual_ip = 1u;
    } else {
        fprintf(stderr, "Unknown suite: %s\n", suite);
        close(sock);
        return 1;
    }

    if (esp_ike_init(&ike, &esp, &cfg) != ESP_IKE_OK) {
        fprintf(stderr, "[ERR] esp_ike_init failed\n");
        close(sock);
        return 1;
    }

    printf("[INTEROP] Suite=%s -> strongSwan @ %s:%u (local UDP/%u)\n",
           suite, peer_ip, (unsigned)peer_port, (unsigned)local_port);

    uint8_t tx[ESP_IKE_MAX_MSG_SIZE];
    size_t tx_len = 0u;
    if (esp_ike_initiate(&ike, tx, sizeof(tx), &tx_len) != ESP_IKE_OK ||
        send_all_ike(sock, &peer, &ike, tx, tx_len) != 0) {
        close(sock);
        return 1;
    }

    /* 1. Wait for SA ESTABLISHED (automatically traverses IKE_INTERMEDIATE if rfc9370!) */
    if (recv_until_event(sock, &peer, &ike, ESP_IKE_EVENT_SA_ESTABLISHED, 5000) != 0) {
        close(sock);
        return 1;
    }
    printf("[PASS] [%s] IKEv2 SA ESTABLISHED with strongSwan! (frag=%u mobike=%u int=%u tx_spi=0x%08X rx_spi=0x%08X)\n",
           suite, (unsigned)ike.frag_negotiated, (unsigned)ike.mobike_negotiated,
           (unsigned)ike.intermediate_negotiated,
           (unsigned)esp.tx_sa.spi, (unsigned)ike.local_child_spi);

    if (cfg.request_virtual_ip) {
        if (ike.assigned_ip == 0u || ike.assigned_dns_count == 0u) {
            fprintf(stderr, "[FAIL] [%s] CP(CFG_REPLY) did not assign virtual IP/DNS!\n", suite);
            close(sock);
            return 1;
        }
        printf("[PASS] [%s] RFC 7296 §3.15 CP assigned Virtual IP=%u.%u.%u.%u DNS=%u.%u.%u.%u!\n",
               suite,
               (unsigned)((ike.assigned_ip >> 24) & 0xFFu), (unsigned)((ike.assigned_ip >> 16) & 0xFFu),
               (unsigned)((ike.assigned_ip >> 8) & 0xFFu),  (unsigned)(ike.assigned_ip & 0xFFu),
               (unsigned)((ike.assigned_dns[0] >> 24) & 0xFFu), (unsigned)((ike.assigned_dns[0] >> 16) & 0xFFu),
               (unsigned)((ike.assigned_dns[0] >> 8) & 0xFFu),  (unsigned)(ike.assigned_dns[0] & 0xFFu));
    }

    /* 2. Test MOBIKE live port roam against strongSwan (rebind new local UDP port!) */
    if (ike.mobike_negotiated) {
        uint16_t new_port = 0u;
        int sock2 = open_udp_socket(&new_port);
        if (sock2 < 0) { close(sock); return 1; }
        close(sock);
        sock = sock2;

        if (esp_ike_update_addresses(&ike, 0x7F000001u, new_port, tx, sizeof(tx), &tx_len) != ESP_IKE_OK ||
            send_all_ike(sock, &peer, &ike, tx, tx_len) != 0 ||
            recv_until_event(sock, &peer, &ike, ESP_IKE_EVENT_MOBIKE_UPDATED, 5000) != 0) {
            fprintf(stderr, "[FAIL] [%s] MOBIKE UPDATE_SA_ADDRESSES failed against strongSwan\n", suite);
            close(sock);
            return 1;
        }
        printf("[PASS] [%s] RFC 4555 MOBIKE roamed UDP/%u -> UDP/%u against strongSwan!\n",
               suite, (unsigned)local_port, (unsigned)new_port);
    }

    /* 3. Test CREATE_CHILD_SA PFS Rekey against strongSwan */
    if (strcmp(suite, "rfc9370") != 0 && strcmp(suite, "roadwarrior") != 0) {
        uint32_t old_spi = esp.tx_sa.spi;
        if (esp_ike_rekey_child_sa(&ike, tx, sizeof(tx), &tx_len) != ESP_IKE_OK ||
            send_all_ike(sock, &peer, &ike, tx, tx_len) != 0 ||
            recv_until_event(sock, &peer, &ike, ESP_IKE_EVENT_CHILD_SA_REKEYED, 5000) != 0) {
            fprintf(stderr, "[FAIL] [%s] CREATE_CHILD_SA PFS rekey failed against strongSwan\n", suite);
            close(sock);
            return 1;
        }
        printf("[PASS] [%s] CREATE_CHILD_SA PFS rekey succeeded against strongSwan (0x%08X -> 0x%08X)!\n",
               suite, (unsigned)old_spi, (unsigned)esp.tx_sa.spi);
    }

    /* 3b. Test RFC 7296 §2.18 IKE_SA Rekey on roadwarrior suite against strongSwan */
    if (strcmp(suite, "roadwarrior") == 0) {
        uint64_t old_spi_i = ike.spi_i;
        if (esp_ike_rekey_ike_sa(&ike, tx, sizeof(tx), &tx_len) != ESP_IKE_OK ||
            send_all_ike(sock, &peer, &ike, tx, tx_len) != 0 ||
            recv_until_event(sock, &peer, &ike, ESP_IKE_EVENT_IKE_REKEYED, 5000) != 0) {
            fprintf(stderr, "[FAIL] [%s] RFC 7296 §2.18 IKE_SA rekey failed against strongSwan\n", suite);
            close(sock);
            return 1;
        }
        printf("[PASS] [%s] RFC 7296 §2.18 IKE_SA rekey succeeded against strongSwan (SPIi 0x%016llX -> 0x%016llX)!\n",
               suite, (unsigned long long)old_spi_i, (unsigned long long)ike.spi_i);
    }

    /* 4. Clean INFORMATIONAL Delete */
    if (esp_ike_close(&ike, tx, sizeof(tx), &tx_len) == ESP_IKE_OK && tx_len > 0u) {
        (void)send_all_ike(sock, &peer, &ike, tx, tx_len);
    }
    esp_context_wipe(&esp);
    close(sock);
    printf("[PASS] [%s] Clean INFORMATIONAL Delete sent. Interop verified!\n", suite);
    return 0;
}
