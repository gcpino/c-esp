/**
 * @file ikev2_pq_demo.c
 * @brief End-to-end Sans-IO demonstration: X-Wing (ML-KEM-768 + X25519) IKEv2
 *        automatic SA establishment, encrypted ESP traffic, soft-lifetime PQ-PFS
 *        rekeying (CREATE_CHILD_SA), and authenticated teardown.
 */
#include "esp/esp_ikev2.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t s;
} demo_rng_t;

static int demo_rng(void *ctx, uint8_t *out, size_t len) {
    demo_rng_t *r = (demo_rng_t *)ctx;
    size_t i = 0u;
    while (i < len) {
        uint64_t x = r->s;
        size_t j;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        r->s = x;
        x *= 0x2545F4914F6CDD1DULL;
        for (j = 0u; j < 8u && i < len; ++j, ++i) {
            out[i] = (uint8_t)((x >> (j * 8u)) & 0xFFu);
        }
    }
    return 0;
}

int main(void) {
    static const uint8_t psk[]  = "demo-shared-key-for-pq-ikev2";
    static const uint8_t id_a[] = "initiator.c-esp";
    static const uint8_t id_b[] = "responder.c-esp";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    demo_rng_t rng_a = {0x123456789ABCDEF0ULL};
    demo_rng_t rng_b = {0x0FEDCBA987654321ULL};
    esp_ike_config_t cfg_a, cfg_b;

    uint8_t wire[ESP_IKE_MAX_MSG_SIZE];
    uint8_t reply[ESP_IKE_MAX_MSG_SIZE];
    size_t wire_len = 0u, reply_len = 0u;
    esp_ike_event_t ike_ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 1000000000ULL;

    esp_context_init(&esp_a, 1u);
    esp_context_init(&esp_b, 1u);

    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role                        = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead                        = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem                         = ESP_IKE_KEM_XWING;
    cfg_a.psk                         = psk;
    cfg_a.psk_len                     = sizeof(psk) - 1u;
    cfg_a.local_id                    = id_a;
    cfg_a.local_id_len                = sizeof(id_a) - 1u;
    cfg_a.peer_id                     = id_b;
    cfg_a.peer_id_len                 = sizeof(id_b) - 1u;
    cfg_a.child_lifetime.soft_packets = 3u;
    cfg_a.child_lifetime.hard_packets = 16u;
    cfg_a.rekey_overlap_ns            = 5000000000ULL;
    cfg_a.rng                         = demo_rng;
    cfg_a.rng_ctx                     = &rng_a;

    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.rng_ctx      = &rng_b;

    esp_ike_init(&ike_a, &esp_a, &cfg_a);
    esp_ike_init(&ike_b, &esp_b, &cfg_b);

    /* 1. IKE_SA_INIT (X-Wing ML-KEM-768 + X25519) */
    esp_ike_initiate(&ike_a, wire, sizeof(wire), &wire_len);
    printf("[IKEv2] -> IKE_SA_INIT req  (%zu bytes, X-Wing pk=1216 B)\n", wire_len);

    esp_ike_recv(&ike_b, wire, wire_len, now_ns, reply, sizeof(reply), &reply_len, &ike_ev);
    printf("[IKEv2] <- IKE_SA_INIT resp (%zu bytes, X-Wing ct=1120 B)\n", reply_len);

    /* 2. IKE_AUTH (encrypted SK + PSK auth -> automatic Child ESP SA install) */
    esp_ike_recv(&ike_a, reply, reply_len, now_ns, wire, sizeof(wire), &wire_len, &ike_ev);
    printf("[IKEv2] -> IKE_AUTH req     (%zu bytes, AEAD encrypted)\n", wire_len);

    esp_ike_recv(&ike_b, wire, wire_len, now_ns, reply, sizeof(reply), &reply_len, &ike_ev);
    printf("[IKEv2] <- IKE_AUTH resp    (%zu bytes, Responder SA installed: tx_spi=0x%08X)\n",
           reply_len, esp_b.tx_sa.spi);

    esp_ike_recv(&ike_a, reply, reply_len, now_ns, NULL, 0u, &wire_len, &ike_ev);
    printf("[IKEv2]    Initiator SA installed: tx_spi=0x%08X\n", esp_a.tx_sa.spi);

    /* 3. Send ESP packets until soft lifetime triggers automatic PQ-PFS rekey */
    for (int i = 1; i <= 4; ++i) {
        uint8_t frame[256];
        char payload[64];
        size_t plen, flen = 0u, doff = 0u, dlen = 0u;
        uint8_t nh = 0u;
        esp_event_t ev_tx = ESP_EVENT_NONE, ev_rx = ESP_EVENT_NONE;

        plen = (size_t)snprintf(payload, sizeof(payload), "telemetry-packet-%d", i);
        memcpy(frame + ESP_HDR_SIZE, payload, plen);
        esp_encrypt_in_place(&esp_a, frame, sizeof(frame), ESP_HDR_SIZE, plen,
                             59u, now_ns, &flen, &ev_tx);
        esp_decrypt_in_place(&esp_b, frame, flen, now_ns, &doff, &dlen, &nh, &ev_rx);
        printf("[ESP]   pkt #%d (spi=0x%08X): \"%.*s\"\n",
               i, esp_a.tx_sa.spi, (int)dlen, (const char *)(frame + doff));

        if (ev_tx == ESP_EVENT_SA_SOFT_EXPIRE) {
            printf("[IKEv2] Soft lifetime reached -> initiating CREATE_CHILD_SA (PQ-PFS rekey)\n");
            esp_ike_rekey_child_sa(&ike_a, wire, sizeof(wire), &wire_len);
            esp_ike_recv(&ike_b, wire, wire_len, now_ns, reply, sizeof(reply), &reply_len, &ike_ev);
            esp_ike_recv(&ike_a, reply, reply_len, now_ns, NULL, 0u, &wire_len, &ike_ev);
            printf("[IKEv2] Child SA rekeyed! new tx_spi=0x%08X\n", esp_a.tx_sa.spi);
        }
    }

    /* 4. Authenticated teardown */
    esp_ike_close(&ike_a, wire, sizeof(wire), &wire_len);
    esp_ike_recv(&ike_b, wire, wire_len, now_ns, NULL, 0u, &reply_len, &ike_ev);
    printf("[IKEv2] Session closed & keys wiped (sizeof(esp_ike_ctx_t) = %zu B)\n",
           sizeof(esp_ike_ctx_t));
    return 0;
}
