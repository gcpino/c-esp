/**
 * @file fuzz_ikev2_recv.c
 * @brief libFuzzer + ASan/UBSan harness for the Sans-IO RFC 7296 / RFC 3948 IKEv2 parser
 *        and state machine (IKE_SA_INIT, IKE_AUTH, CREATE_CHILD_SA, INFORMATIONAL, NAT-T).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp/esp.h"
#include "esp/esp_ikev2.h"

static int fuzz_rng(void *user_ctx, uint8_t *out, size_t len) {
    uint64_t *st = (uint64_t *)user_ctx;
    for (size_t i = 0u; i < len; i++) {
        uint64_t x = *st;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *st = x;
        out[i] = (uint8_t)(x & 0xFFu);
    }
    return 0;
}

static void make_cfg(esp_ike_config_t *cfg, esp_ike_role_t role,
                     esp_ike_kem_t kem, esp_ike_aead_t aead,
                     uint8_t enable_natt, esp_spd_t *spd, uint64_t *rng_state) {
    static const uint8_t PSK[] = "c-esp-fuzz-psk-2026";
    static const uint8_t ID_I[] = "init.fuzz.local";
    static const uint8_t ID_R[] = "resp.fuzz.local";

    memset(cfg, 0, sizeof(*cfg));
    cfg->role        = role;
    cfg->aead        = aead;
    cfg->kem         = kem;
    cfg->id_type     = ESP_IKE_ID_FQDN;
    cfg->psk         = PSK;
    cfg->psk_len     = sizeof(PSK) - 1u;
    cfg->local_id    = (role == ESP_IKE_ROLE_INITIATOR) ? ID_I : ID_R;
    cfg->local_id_len = (role == ESP_IKE_ROLE_INITIATOR) ? (sizeof(ID_I) - 1u) : (sizeof(ID_R) - 1u);
    cfg->peer_id     = (role == ESP_IKE_ROLE_INITIATOR) ? ID_R : ID_I;
    cfg->peer_id_len = (role == ESP_IKE_ROLE_INITIATOR) ? (sizeof(ID_R) - 1u) : (sizeof(ID_I) - 1u);
    cfg->spd         = spd;
    cfg->enable_natt = enable_natt;
    cfg->local_ip    = 0x0A000001u;
    cfg->local_port  = enable_natt ? 4500u : 500u;
    cfg->peer_ip     = 0x0A000002u;
    cfg->peer_port   = enable_natt ? 4500u : 500u;
    cfg->max_frag_size = 576u;
    cfg->retransmit_base_ns = 1000000000ULL;
    cfg->dpd_interval_ns    = 5000000000ULL;
    cfg->rng         = fuzz_rng;
    cfg->rng_ctx     = rng_state;
}

/* Pre-established X25519 responder snapshot so fuzzing hits SK AEAD & post-auth parsers fast. */
static int            g_est_ready = 0;
static esp_context_t  g_est_esp;
static esp_spd_t      g_est_spd;
static esp_ike_ctx_t  g_est_ike;

static void init_established_template(void) {
    uint64_t rng_i = 0x1122334455667788ULL;
    uint64_t rng_r = 0x8877665544332211ULL;
    esp_context_t esp_i;
    esp_ike_ctx_t ike_i;
    esp_ike_config_t cfg_i, cfg_r;
    uint8_t msg1[ESP_IKE_MAX_MSG_SIZE], msg2[ESP_IKE_MAX_MSG_SIZE];
    size_t len1 = 0u, len2 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;

    (void)esp_context_init(&esp_i, 1u);
    (void)esp_context_init(&g_est_esp, 1u);
    esp_spd_init(&g_est_spd, ESP_SPD_DISCARD);

    make_cfg(&cfg_i, ESP_IKE_ROLE_INITIATOR, ESP_IKE_KEM_X25519,
             ESP_IKE_AEAD_CHACHA20_POLY1305, 0u, NULL, &rng_i);
    make_cfg(&cfg_r, ESP_IKE_ROLE_RESPONDER, ESP_IKE_KEM_X25519,
             ESP_IKE_AEAD_CHACHA20_POLY1305, 0u, &g_est_spd, &rng_r);

    (void)esp_ike_init(&ike_i, &esp_i, &cfg_i);
    (void)esp_ike_init(&g_est_ike, &g_est_esp, &cfg_r);

    (void)esp_ike_initiate(&ike_i, msg1, sizeof(msg1), &len1);
    (void)esp_ike_recv(&g_est_ike, msg1, len1, 1000ULL, msg2, sizeof(msg2), &len2, &ev);
    (void)esp_ike_recv(&ike_i, msg2, len2, 2000ULL, msg1, sizeof(msg1), &len1, &ev);
    (void)esp_ike_recv(&g_est_ike, msg1, len1, 3000ULL, msg2, sizeof(msg2), &len2, &ev);

    esp_ike_wipe(&ike_i);
    esp_context_wipe(&esp_i);
    g_est_ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2u || size > ESP_IKE_MAX_MSG_SIZE + 16u) {
        return 0;
    }
    if (!g_est_ready) {
        init_established_template();
    }

    uint8_t mode = data[0];
    const uint8_t *pkt = data + 1u;
    size_t pkt_len = size - 1u;

    (void)esp_ike_is_natt_ike(pkt, pkt_len);

    uint8_t out[ESP_IKE_MAX_MSG_SIZE];
    size_t out_len = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t rng_state = 0xA5A55A5A12345678ULL ^ (uint64_t)mode;

    if ((mode & 0x03u) == 0u) {
        /* 1. Responder IDLE: fuzz IKE_SA_INIT + NAT-T marker/keepalive + SA/KE/Notify parser */
        esp_context_t esp;
        esp_spd_t spd;
        esp_ike_ctx_t ike;
        esp_ike_config_t cfg;
        esp_ike_kem_t kem = ((mode >> 2) & 1u) ? ESP_IKE_KEM_XWING : ESP_IKE_KEM_X25519;
        esp_ike_aead_t aead = ((mode >> 3) & 1u) ? ESP_IKE_AEAD_AES256_GCM : ESP_IKE_AEAD_CHACHA20_POLY1305;
        uint8_t natt = (mode >> 4) & 1u;

        (void)esp_context_init(&esp, 1u);
        esp_spd_init(&spd, ESP_SPD_DISCARD);
        make_cfg(&cfg, ESP_IKE_ROLE_RESPONDER, kem, aead, natt, &spd, &rng_state);
        (void)esp_ike_init(&ike, &esp, &cfg);
        (void)esp_ike_recv(&ike, pkt, pkt_len, 10000ULL, out, sizeof(out), &out_len, &ev);
        esp_ike_wipe(&ike);
        esp_context_wipe(&esp);
    } else if ((mode & 0x03u) == 1u) {
        /* 2. Initiator INIT_SENT: fuzz IKE_SA_INIT response & error Notify handling */
        esp_context_t esp;
        esp_ike_ctx_t ike;
        esp_ike_config_t cfg;
        uint8_t natt = (mode >> 4) & 1u;

        (void)esp_context_init(&esp, 1u);
        make_cfg(&cfg, ESP_IKE_ROLE_INITIATOR, ESP_IKE_KEM_X25519,
                 ESP_IKE_AEAD_CHACHA20_POLY1305, natt, NULL, &rng_state);
        (void)esp_ike_init(&ike, &esp, &cfg);
        (void)esp_ike_initiate(&ike, out, sizeof(out), &out_len);
        (void)esp_ike_recv(&ike, pkt, pkt_len, 10000ULL, out, sizeof(out), &out_len, &ev);
        esp_ike_wipe(&ike);
        esp_context_wipe(&esp);
    } else {
        /* 3. Responder ESTABLISHED: fuzz SK AEAD decryption, CREATE_CHILD_SA & INFORMATIONAL */
        esp_context_t esp = g_est_esp;
        esp_spd_t spd = g_est_spd;
        esp_ike_ctx_t ike = g_est_ike;
        ike.esp = &esp;
        ike.spd = &spd;
        ike.rng_ctx = &rng_state;

        (void)esp_ike_recv(&ike, pkt, pkt_len, 20000ULL, out, sizeof(out), &out_len, &ev);
        uint64_t next_dl = 0u;
        (void)esp_ike_poll(&ike, 10000000000ULL, &next_dl, out, sizeof(out), &out_len, &ev);
        esp_ike_wipe(&ike);
        esp_context_wipe(&esp);
    }

    return 0;
}
