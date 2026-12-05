/**
 * @file test_ikev2.c
 * @brief Verification suite for Sans-IO IKEv2 + X-Wing hybrid PQ key exchange
 *        and automatic c-esp Security Association establishment & rekeying.
 */
#include "esp/esp_ikev2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__);        \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

/* Deterministic xorshift64* PRNG for reproducible tests (NOT for production). */
typedef struct {
    uint64_t state;
} det_rng_t;

static int det_rng(void *ctx, uint8_t *out, size_t len) {
    det_rng_t *r = (det_rng_t *)ctx;
    size_t i = 0u;
    while (i < len) {
        uint64_t x = r->state;
        size_t j;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        r->state = x;
        x *= 0x2545F4914F6CDD1DULL;
        for (j = 0u; j < 8u && i < len; ++j, ++i) {
            out[i] = (uint8_t)((x >> (j * 8u)) & 0xFFu);
        }
    }
    return 0;
}

static void assert_esp_roundtrip(esp_context_t *tx, esp_context_t *rx,
                                 const char *msg, uint64_t now_ns,
                                 esp_event_t *tx_ev_out) {
    uint8_t frame[256];
    size_t msg_len = strlen(msg);
    size_t frame_len = 0u;
    size_t dec_off = 0u;
    size_t dec_len = 0u;
    uint8_t next_hdr = 0u;
    esp_event_t ev_tx = ESP_EVENT_NONE;
    esp_event_t ev_rx = ESP_EVENT_NONE;

    memcpy(frame + ESP_HDR_SIZE, msg, msg_len);
    CHECK(esp_encrypt_in_place(tx, frame, sizeof(frame), ESP_HDR_SIZE, msg_len,
                               59u, now_ns, &frame_len, &ev_tx) == ESP_OK,
          "esp_encrypt_in_place failed");
    CHECK(esp_decrypt_in_place(rx, frame, frame_len, now_ns,
                               &dec_off, &dec_len, &next_hdr, &ev_rx) == ESP_OK,
          "esp_decrypt_in_place failed");
    CHECK(dec_len == msg_len && next_hdr == 59u, "decrypted length/next_hdr mismatch");
    CHECK(memcmp(frame + dec_off, msg, msg_len) == 0, "decrypted plaintext mismatch");
    if (tx_ev_out != NULL) {
        *tx_ev_out = ev_tx;
    }
}

static void run_handshake_suite(esp_ike_aead_t aead, esp_ike_kem_t kem, const char *label) {
    static const uint8_t psk[] = "c-esp-post-quantum-ikev2-test-psk-32b";
    static const uint8_t id_a[] = "node-alpha.mesh";
    static const uint8_t id_b[] = "node-bravo.mesh";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    det_rng_t rng_a = {0xA1B2C3D4E5F60708ULL ^ (uint64_t)kem};
    det_rng_t rng_b = {0x9988776655443322ULL ^ (uint64_t)aead};
    esp_ike_config_t cfg_a, cfg_b;

    uint8_t msg1[ESP_IKE_MAX_MSG_SIZE];
    uint8_t msg2[ESP_IKE_MAX_MSG_SIZE];
    uint8_t msg3[ESP_IKE_MAX_MSG_SIZE];
    uint8_t msg4[ESP_IKE_MAX_MSG_SIZE];
    size_t len1 = 0u, len2 = 0u, len3 = 0u, len4 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 1000000000ULL;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a init");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b init");

    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role             = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead             = aead;
    cfg_a.kem              = kem;
    cfg_a.psk              = psk;
    cfg_a.psk_len          = sizeof(psk) - 1u;
    cfg_a.local_id         = id_a;
    cfg_a.local_id_len     = sizeof(id_a) - 1u;
    cfg_a.peer_id          = id_b;
    cfg_a.peer_id_len      = sizeof(id_b) - 1u;
    cfg_a.rekey_overlap_ns = 5000000000ULL;
    cfg_a.rng              = det_rng;
    cfg_a.rng_ctx          = &rng_a;

    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.rng_ctx      = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "ike_a init");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "ike_b init");

    /* 1. IKE_SA_INIT */
    CHECK(esp_ike_initiate(&ike_a, msg1, sizeof(msg1), &len1) == ESP_IKE_OK, "initiate");
    CHECK(esp_ike_recv(&ike_b, msg1, len1, now_ns, msg2, sizeof(msg2), &len2, &ev) == ESP_IKE_OK,
          "responder handle IKE_SA_INIT");
    CHECK(ev == ESP_IKE_EVENT_NONE && len2 > 0u, "responder INIT reply");

    /* 2. IKE_AUTH */
    CHECK(esp_ike_recv(&ike_a, msg2, len2, now_ns, msg3, sizeof(msg3), &len3, &ev) == ESP_IKE_OK,
          "initiator handle IKE_SA_INIT resp");
    CHECK(ev == ESP_IKE_EVENT_NONE && len3 > 0u, "initiator AUTH req");

    CHECK(esp_ike_recv(&ike_b, msg3, len3, now_ns, msg4, sizeof(msg4), &len4, &ev) == ESP_IKE_OK,
          "responder handle IKE_AUTH req");
    CHECK(ev == ESP_IKE_EVENT_SA_ESTABLISHED && len4 > 0u, "responder SA established");

    CHECK(esp_ike_recv(&ike_a, msg4, len4, now_ns, NULL, 0u, &len1, &ev) == ESP_IKE_OK,
          "initiator handle IKE_AUTH resp");
    CHECK(ev == ESP_IKE_EVENT_SA_ESTABLISHED && len1 == 0u, "initiator SA established");

    CHECK(ike_a.state == ESP_IKE_STATE_ESTABLISHED, "ike_a state established");
    CHECK(ike_b.state == ESP_IKE_STATE_ESTABLISHED, "ike_b state established");

    /* Bidirectional ESP data-plane traffic works immediately with auto-installed SAs */
    assert_esp_roundtrip(&esp_a, &esp_b, "Initiator -> Responder PQ ESP payload", now_ns, NULL);
    assert_esp_roundtrip(&esp_b, &esp_a, "Responder -> Initiator PQ ESP payload", now_ns, NULL);

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);

    printf("[PASS] handshake + auto ESP SA (%s)\n", label);
}

static void test_auto_rekey_and_overlap(void) {
    static const uint8_t psk[] = "rekey-pfs-shared-secret-key";
    static const uint8_t id_a[] = "gw-east";
    static const uint8_t id_b[] = "gw-west";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    det_rng_t rng_a = {0x1111222233334444ULL};
    det_rng_t rng_b = {0x5555666677778888ULL};
    esp_ike_config_t cfg_a, cfg_b;

    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    uint8_t m3[ESP_IKE_MAX_MSG_SIZE], m4[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    esp_event_t esp_ev = ESP_EVENT_NONE;
    uint64_t now_ns = 1000000000ULL;

    uint8_t inflight_frame[256];
    size_t inflight_len = 0u;
    uint32_t old_tx_spi;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a init");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b init");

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
    cfg_a.child_lifetime.soft_packets = 2u;
    cfg_a.child_lifetime.hard_packets = 10u;
    cfg_a.rekey_overlap_ns            = 5000000000ULL;
    cfg_a.rng                         = det_rng;
    cfg_a.rng_ctx                     = &rng_a;

    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.rng_ctx      = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "ike_a init");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "ike_b init");

    /* Establish initial SA */
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "init");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "init r");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "auth i");
    CHECK(esp_ike_recv(&ike_b, m3, l3, now_ns, m4, sizeof(m4), &l4, &ev) == ESP_IKE_OK, "auth r");
    CHECK(esp_ike_recv(&ike_a, m4, l4, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK, "auth done");
    old_tx_spi = esp_a.tx_sa.spi;

    /* Packet 1 & Packet 2 trigger ESP_EVENT_SA_SOFT_EXPIRE */
    assert_esp_roundtrip(&esp_a, &esp_b, "pkt-1", now_ns, &esp_ev);
    CHECK(esp_ev == ESP_EVENT_NONE, "pkt-1 no soft expire");

    /* Encrypt packet 2 and hold it "in-flight" across the rekey */
    memcpy(inflight_frame + ESP_HDR_SIZE, "in-flight-pkt", 13u);
    CHECK(esp_encrypt_in_place(&esp_a, inflight_frame, sizeof(inflight_frame),
                               ESP_HDR_SIZE, 13u, 59u, now_ns,
                               &inflight_len, &esp_ev) == ESP_OK, "encrypt in-flight");
    CHECK(esp_ev == ESP_EVENT_SA_SOFT_EXPIRE, "soft lifetime must trigger rekey");

    /* Trigger CREATE_CHILD_SA PQ-PFS rekey */
    now_ns += 100000000ULL;
    CHECK(esp_ike_rekey_child_sa(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "rekey req");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "rekey resp");
    CHECK(ev == ESP_IKE_EVENT_CHILD_SA_REKEYED, "responder child SA rekeyed");

    /* RFC 7296 §2.1: retransmission of last CREATE_CHILD_SA replays cached response without re-rekeying */
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK,
          "retransmitted CREATE_CHILD_SA replays cached response");
    CHECK(ev == ESP_IKE_EVENT_NONE && l3 == l2 && memcmp(m3, m2, l2) == 0 && ike_b.rekey_count == 1u,
          "cached CREATE_CHILD_SA response identical and idempotent");

    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l3, &ev) == ESP_IKE_OK, "rekey finish");
    CHECK(ev == ESP_IKE_EVENT_CHILD_SA_REKEYED, "initiator child SA rekeyed");
    CHECK(esp_a.tx_sa.spi != old_tx_spi, "outbound SPI rotated");
    CHECK(ike_a.rekey_count == 1u && ike_b.rekey_count == 1u, "rekey_count incremented");

    /* New-SA traffic works */
    assert_esp_roundtrip(&esp_a, &esp_b, "post-rekey-pkt", now_ns, NULL);
    assert_esp_roundtrip(&esp_b, &esp_a, "post-rekey-reply", now_ns, NULL);

    /* RFC 7296 §2.17: Responder-initiated CREATE_CHILD_SA rekey must also match TX/RX keys */
    {
        now_ns += 100000000ULL;
        CHECK(esp_ike_rekey_child_sa(&ike_b, m1, sizeof(m1), &l1) == ESP_IKE_OK, "resp rekey req");
        CHECK(esp_ike_recv(&ike_a, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_CHILD_SA_REKEYED, "init handles resp rekey");
        CHECK(esp_ike_recv(&ike_b, m2, l2, now_ns, NULL, 0u, &l3, &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_CHILD_SA_REKEYED, "resp finishes rekey");
        assert_esp_roundtrip(&esp_a, &esp_b, "post-resp-rekey-a2b", now_ns, NULL);
        assert_esp_roundtrip(&esp_b, &esp_a, "post-resp-rekey-b2a", now_ns, NULL);
    }

    /* Delayed in-flight packet encrypted under OLD SA still decrypts during overlap! */
    {
        size_t off = 0u, plen = 0u;
        uint8_t nh = 0u;
        CHECK(esp_decrypt_in_place(&esp_b, inflight_frame, inflight_len, now_ns,
                                   &off, &plen, &nh, &esp_ev) == ESP_OK,
              "in-flight packet decrypted via overlap ring");
        CHECK(plen == 13u && memcmp(inflight_frame + off, "in-flight-pkt", 13u) == 0,
              "in-flight payload matches");
    }

    /* Authenticated INFORMATIONAL close wipes both IKE and ESP contexts */
    CHECK(esp_ike_close(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "ike_a close");
    CHECK(ike_a.state == ESP_IKE_STATE_CLOSED, "ike_a closed");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, NULL, 0u, &l2, &ev) == ESP_IKE_OK, "ike_b recv close");
    CHECK(ev == ESP_IKE_EVENT_CLOSED && ike_b.state == ESP_IKE_STATE_CLOSED, "ike_b closed");

    /* Post-close ESP encrypt must fail (keys wiped) */
    {
        uint8_t buf[128];
        size_t fl = 0u;
        CHECK(esp_encrypt_in_place(&esp_b, buf, sizeof(buf), ESP_HDR_SIZE, 8u,
                                   59u, now_ns, &fl, &esp_ev) == ESP_ERR_NO_SA,
              "wiped ESP context rejects traffic");
    }

    printf("[PASS] soft-lifetime CREATE_CHILD_SA PQ-PFS rekey + overlap + INFORMATIONAL close\n");
}

static void test_auth_and_tamper_rejection(void) {
    static const uint8_t psk_a[] = "correct-horse-battery-staple";
    static const uint8_t psk_b[] = "wrong-psk-must-be-rejected!!";
    static const uint8_t id_a[]  = "peer-a";
    static const uint8_t id_b[]  = "peer-b";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    det_rng_t rng_a = {0xCAFEBABE00000001ULL};
    det_rng_t rng_b = {0xDEADBEEF00000002ULL};
    esp_ike_config_t cfg_a, cfg_b;
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE], m3[ESP_IKE_MAX_MSG_SIZE], m4[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;

    /* Case 1: Wrong PSK fails IKE_AUTH */
    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b");
    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role         = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead         = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem          = ESP_IKE_KEM_XWING;
    cfg_a.psk          = psk_a;
    cfg_a.psk_len      = sizeof(psk_a) - 1u;
    cfg_a.local_id     = id_a;
    cfg_a.local_id_len = sizeof(id_a) - 1u;
    cfg_a.peer_id      = id_b;
    cfg_a.peer_id_len  = sizeof(id_b) - 1u;
    cfg_a.rng          = det_rng;
    cfg_a.rng_ctx      = &rng_a;

    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.psk          = psk_b;
    cfg_b.psk_len      = sizeof(psk_b) - 1u;
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.rng_ctx      = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "init b");
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "m1");
    CHECK(esp_ike_recv(&ike_b, m1, l1, 0u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "m2");
    CHECK(esp_ike_recv(&ike_a, m2, l2, 0u, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "m3");
    CHECK(esp_ike_recv(&ike_b, m3, l3, 0u, m4, sizeof(m4), &l4, &ev) == ESP_IKE_ERR_AUTH_FAILED,
          "wrong PSK rejected");
    CHECK(esp_b.tx_sa.state == ESP_SA_UNINITIALIZED, "no SA installed on auth failure");

    /* Case 2: Tampered SK ciphertext fails AEAD check */
    cfg_b.psk     = psk_a;
    cfg_b.psk_len = sizeof(psk_a) - 1u;
    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "reinit a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "reinit b");
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "m1");
    CHECK(esp_ike_recv(&ike_b, m1, l1, 0u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "m2");
    CHECK(esp_ike_recv(&ike_a, m2, l2, 0u, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "m3");
    m3[l3 - 20u] ^= 0x01u;
    CHECK(esp_ike_recv(&ike_b, m3, l3, 0u, m4, sizeof(m4), &l4, &ev) == ESP_IKE_ERR_AUTH_FAILED,
          "tampered SK payload rejected");

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);

    printf("[PASS] PSK mismatch & SK tamper rejection\n");
}

static void test_dpd_and_retransmission(void) {
    static const uint8_t psk[]  = "dpd-retx-shared-secret-key";
    static const uint8_t id_a[] = "node-a.dpd";
    static const uint8_t id_b[] = "node-b.dpd";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    det_rng_t rng_a = {0x1020304050607080ULL};
    det_rng_t rng_b = {0x8070605040302010ULL};
    esp_ike_config_t cfg_a, cfg_b;
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    uint8_t m3[ESP_IKE_MAX_MSG_SIZE], m4[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 1000000000ULL;
    uint64_t deadline = 0u;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b");

    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role               = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead               = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem                = ESP_IKE_KEM_XWING;
    cfg_a.psk                = psk;
    cfg_a.psk_len            = sizeof(psk) - 1u;
    cfg_a.local_id           = id_a;
    cfg_a.local_id_len       = sizeof(id_a) - 1u;
    cfg_a.peer_id            = id_b;
    cfg_a.peer_id_len        = sizeof(id_b) - 1u;
    cfg_a.retransmit_base_ns = 1000000000ULL; /* 1s */
    cfg_a.max_retransmits    = 2u;
    cfg_a.dpd_interval_ns    = 10000000000ULL; /* 10s */
    cfg_a.rng                = det_rng;
    cfg_a.rng_ctx            = &rng_a;

    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.rng_ctx      = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "init b");

    /* 1. Initiate and simulate packet drop -> poll arms & triggers retransmit */
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "initiate");
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "poll arm");
    CHECK(ev == ESP_IKE_EVENT_NONE && deadline == now_ns + 1000000000ULL, "deadline armed");

    now_ns = deadline;
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "poll retx");
    CHECK(ev == ESP_IKE_EVENT_RETRANSMIT && l2 == l1 && memcmp(m1, m2, l1) == 0, "retransmit exact packet");
    CHECK(deadline == now_ns + 2000000000ULL, "exponential backoff 2x");

    /* Complete handshake with retransmitted m2 */
    CHECK(esp_ike_recv(&ike_b, m2, l2, now_ns, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "r init");
    CHECK(esp_ike_recv(&ike_a, m3, l3, now_ns, m4, sizeof(m4), &l4, &ev) == ESP_IKE_OK, "i auth");
    CHECK(esp_ike_recv(&ike_b, m4, l4, now_ns, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "r auth");
    CHECK(esp_ike_recv(&ike_a, m3, l3, now_ns, NULL, 0u, &l4, &ev) == ESP_IKE_OK, "i done");

    /* 2. Advance past idle DPD interval -> DPD probe -> Responder reply -> DPD_OK */
    now_ns += 10000000000ULL;
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "dpd send");
    CHECK(ev == ESP_IKE_EVENT_DPD_SENT && l1 > 0u, "DPD probe emitted");

    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "dpd reply");
    CHECK(l2 > 0u && ev == ESP_IKE_EVENT_NONE, "responder emitted empty INFORMATIONAL reply");

    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l3, &ev) == ESP_IKE_OK, "dpd ack");
    CHECK(ev == ESP_IKE_EVENT_DPD_OK, "initiator received DPD_OK");

    /* 3. Unanswered DPD probes exceed max_retransmits -> PEER_DEAD + wipe */
    now_ns += 10000000000ULL;
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "dpd 2");
    CHECK(ev == ESP_IKE_EVENT_DPD_SENT, "DPD 2 sent");

    now_ns = deadline;
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "retx 1");
    CHECK(ev == ESP_IKE_EVENT_RETRANSMIT, "DPD retx 1");

    now_ns = deadline;
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "retx 2");
    CHECK(ev == ESP_IKE_EVENT_RETRANSMIT, "DPD retx 2");

    now_ns = deadline;
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "peer dead");
    CHECK(ev == ESP_IKE_EVENT_PEER_DEAD && ike_a.state == ESP_IKE_STATE_CLOSED, "PEER_DEAD closes session");
    CHECK(esp_a.tx_sa.state == ESP_SA_UNINITIALIZED, "ESP context wiped on PEER_DEAD");

    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_b);
    printf("[PASS] esp_ike_poll() retransmission backoff, DPD liveness, and PEER_DEAD teardown\n");
}

static void test_notify_critical_and_rekey_sa(void) {
    static const uint8_t psk[]  = "notify-critical-test-psk";
    static const uint8_t id_a[] = "peer-i";
    static const uint8_t id_b[] = "peer-r";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    det_rng_t rng_a = {0xAAAA111122223333ULL};
    det_rng_t rng_b = {0xBBBB444455556666ULL};
    esp_ike_config_t cfg_a, cfg_b;
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    uint8_t m3[ESP_IKE_MAX_MSG_SIZE], m4[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b");

    /* Case 1: Proposal mismatch -> Responder emits N(NO_PROPOSAL_CHOSEN) */
    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role         = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead         = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem          = ESP_IKE_KEM_XWING;
    cfg_a.psk          = psk;
    cfg_a.psk_len      = sizeof(psk) - 1u;
    cfg_a.local_id     = id_a;
    cfg_a.local_id_len = sizeof(id_a) - 1u;
    cfg_a.peer_id      = id_b;
    cfg_a.peer_id_len  = sizeof(id_b) - 1u;
    cfg_a.rng          = det_rng;
    cfg_a.rng_ctx      = &rng_a;

    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.kem          = ESP_IKE_KEM_X25519; /* mismatch */
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.rng_ctx      = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "init b");
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "init");
    CHECK(esp_ike_recv(&ike_b, m1, l1, 0u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_ERR_UNSUPPORTED,
          "responder rejects mismatched KEM");
    CHECK(l2 == ESP_IKE_HDR_SIZE + 8u, "NO_PROPOSAL_CHOSEN notify emitted");
    CHECK(esp_ike_recv(&ike_a, m2, l2, 0u, m3, sizeof(m3), &l3, &ev) == ESP_IKE_ERR_UNSUPPORTED,
          "initiator handles notify");
    CHECK(ike_a.last_notify_type == ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN, "recorded NO_PROPOSAL_CHOSEN");

    /* Case 2: Unknown critical payload (0x80) rejected with UNSUPPORTED_CRITICAL_PAYLOAD */
    cfg_b.kem = ESP_IKE_KEM_XWING;
    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "reinit a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "reinit b");
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "init");
    /* Append a 4-byte unknown payload (type 99) with critical bit 0x80 after Ni */
    m1[l1 - 36u] = 99u; /* Ni's next_payload = 99 */
    m1[l1 + 0u]  = 0u;  /* next = NONE */
    m1[l1 + 1u]  = 0x80u; /* CRITICAL bit set */
    m1[l1 + 2u]  = 0u;
    m1[l1 + 3u]  = 4u;
    l1 += 4u;
    m1[24] = (uint8_t)(l1 >> 24); m1[25] = (uint8_t)(l1 >> 16);
    m1[26] = (uint8_t)(l1 >> 8);  m1[27] = (uint8_t)(l1 & 0xFFu);
    CHECK(esp_ike_recv(&ike_b, m1, l1, 0u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_ERR_CRITICAL_PAYLOAD,
          "critical unknown payload rejected");
    CHECK(l2 == ESP_IKE_HDR_SIZE + 9u, "UNSUPPORTED_CRITICAL_PAYLOAD notify emitted");

    /* Case 3: Verify N(REKEY_SA) carries retiring SPI during CREATE_CHILD_SA */
    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "reinit a2");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "reinit b2");
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "init");
    CHECK(esp_ike_recv(&ike_b, m1, l1, 0u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "m2");
    CHECK(esp_ike_recv(&ike_a, m2, l2, 0u, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "m3");
    CHECK(esp_ike_recv(&ike_b, m3, l3, 0u, m4, sizeof(m4), &l4, &ev) == ESP_IKE_OK, "m4");
    CHECK(esp_ike_recv(&ike_a, m4, l4, 0u, NULL, 0u, &l1, &ev) == ESP_IKE_OK, "est");

    {
        uint32_t old_local_spi = ike_a.local_child_spi;
        CHECK(esp_ike_rekey_child_sa(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "rekey");
        CHECK(esp_ike_recv(&ike_b, m1, l1, 1000u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "rekey r");
        CHECK(ike_b.rekeyed_peer_spi == old_local_spi, "N(REKEY_SA) carried exact old SPI");
    }

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] N(NO_PROPOSAL_CHOSEN), critical-bit check, and N(REKEY_SA) SPI delivery\n");
}

static void test_ts_narrowing_and_spd_binding(void) {
    static const uint8_t psk[]  = "ts-narrow-spd-shared-key";
    static const uint8_t id_a[] = "branch-office";
    static const uint8_t id_b[] = "hq-gateway";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    esp_spd_t spd_a, spd_b;
    det_rng_t rng_a = {0x1122334455667788ULL};
    det_rng_t rng_b = {0x8877665544332211ULL};
    esp_ike_config_t cfg_a, cfg_b;
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    uint8_t m3[ESP_IKE_MAX_MSG_SIZE], m4[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b");
    esp_spd_init(&spd_a, ESP_SPD_DISCARD);
    esp_spd_init(&spd_b, ESP_SPD_DISCARD);

    /* Initiator proposes broad 10.0.0.0/16 <-> 10.1.0.0/16 ANY proto */
    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role                 = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead                 = ESP_IKE_AEAD_AES256_GCM;
    cfg_a.kem                  = ESP_IKE_KEM_XWING;
    cfg_a.psk                  = psk;
    cfg_a.psk_len              = sizeof(psk) - 1u;
    cfg_a.local_id             = id_a;
    cfg_a.local_id_len         = sizeof(id_a) - 1u;
    cfg_a.peer_id              = id_b;
    cfg_a.peer_id_len          = sizeof(id_b) - 1u;
    cfg_a.local_ts.start_addr  = 0x0A000000u; /* 10.0.0.0 */
    cfg_a.local_ts.end_addr    = 0x0A00FFFFu; /* 10.0.255.255 */
    cfg_a.remote_ts.start_addr = 0x0A010000u; /* 10.1.0.0 */
    cfg_a.remote_ts.end_addr   = 0x0A01FFFFu; /* 10.1.255.255 */
    cfg_a.spd                  = &spd_a;
    cfg_a.rng                  = det_rng;
    cfg_a.rng_ctx              = &rng_a;

    /* Responder narrows to 10.0.1.0/24 <-> 10.1.2.0/24 TCP port 443 */
    cfg_b                      = cfg_a;
    cfg_b.role                 = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id             = id_b;
    cfg_b.local_id_len         = sizeof(id_b) - 1u;
    cfg_b.peer_id              = id_a;
    cfg_b.peer_id_len          = sizeof(id_a) - 1u;
    cfg_b.local_ts.ip_proto    = 6u; /* TCP */
    cfg_b.local_ts.start_port  = 443u;
    cfg_b.local_ts.end_port    = 443u;
    cfg_b.local_ts.start_addr  = 0x0A010200u; /* 10.1.2.0 */
    cfg_b.local_ts.end_addr    = 0x0A0102FFu; /* 10.1.2.255 */
    cfg_b.remote_ts.ip_proto   = 6u;
    cfg_b.remote_ts.start_addr = 0x0A000100u; /* 10.0.1.0 */
    cfg_b.remote_ts.end_addr   = 0x0A0001FFu; /* 10.0.1.255 */
    cfg_b.spd                  = &spd_b;
    cfg_b.rng_ctx              = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "init b");
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "m1");
    CHECK(esp_ike_recv(&ike_b, m1, l1, 0u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "m2");
    CHECK(esp_ike_recv(&ike_a, m2, l2, 0u, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "m3");
    CHECK(esp_ike_recv(&ike_b, m3, l3, 0u, m4, sizeof(m4), &l4, &ev) == ESP_IKE_OK, "m4");
    CHECK(esp_ike_recv(&ike_a, m4, l4, 0u, NULL, 0u, &l1, &ev) == ESP_IKE_OK, "est");

    /* Verify narrowed TS on Initiator */
    CHECK(ike_a.negotiated_tsi.start_addr == 0x0A000100u && ike_a.negotiated_tsi.end_addr == 0x0A0001FFu,
          "TSi narrowed to 10.0.1.0/24");
    CHECK(ike_a.negotiated_tsr.start_addr == 0x0A010200u && ike_a.negotiated_tsr.end_port == 443u,
          "TSr narrowed to 10.1.2.0/24:443");

    /* Verify auto-populated SPD rule on Initiator */
    {
        esp_spd_tuple4_t allowed = {0x0A000105u, 0x0A01020Au, 50000u, 443u, 6u};
        esp_spd_tuple4_t denied  = {0x0A000205u, 0x0A01020Au, 50000u, 443u, 6u};
        uint32_t spi = 0u;
        CHECK(esp_spd_lookup(&spd_a, &allowed, &spi) == ESP_SPD_PROTECT && spi == esp_a.tx_sa.spi,
              "SPD auto-bound narrowed rule to outbound SPI");
        CHECK(esp_spd_lookup(&spd_a, &denied, NULL) == ESP_SPD_DISCARD,
              "SPD rejects traffic outside narrowed range");

        /* Rekey updates SPD rule SPI in place (count stays 1) */
        CHECK(esp_ike_rekey_child_sa(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "rekey");
        CHECK(esp_ike_recv(&ike_b, m1, l1, 1000u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "rekey r");
        CHECK(esp_ike_recv(&ike_a, m2, l2, 1000u, NULL, 0u, &l3, &ev) == ESP_IKE_OK, "rekey i");
        CHECK(spd_a.count == 1u, "SPD rule updated in place on rekey");
        CHECK(esp_spd_lookup(&spd_a, &allowed, &spi) == ESP_SPD_PROTECT && spi == esp_a.tx_sa.spi,
              "SPD SPI rotated to new outbound SA");
    }

    /* Disjoint TS -> Responder returns TS_UNACCEPTABLE + encrypted Notify */
    cfg_b.remote_ts.start_addr = 0xAC100000u; /* 172.16.0.0/24 - disjoint from 10.0.0.0/16 */
    cfg_b.remote_ts.end_addr   = 0xAC1000FFu;
    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "reinit a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "reinit b");
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "m1");
    CHECK(esp_ike_recv(&ike_b, m1, l1, 0u, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "m2");
    CHECK(esp_ike_recv(&ike_a, m2, l2, 0u, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "m3");
    CHECK(esp_ike_recv(&ike_b, m3, l3, 0u, m4, sizeof(m4), &l4, &ev) == ESP_IKE_ERR_TS_UNACCEPTABLE,
          "disjoint TS rejected");
    CHECK(l4 > 0u, "encrypted TS_UNACCEPTABLE notify emitted");
    CHECK(esp_ike_recv(&ike_a, m4, l4, 0u, NULL, 0u, &l1, &ev) == ESP_IKE_ERR_TS_UNACCEPTABLE,
          "initiator receives TS_UNACCEPTABLE");

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] RFC 7296 §2.9 Traffic Selector narrowing + auto SPD rule binding & rekey update\n");
}

static void test_natt_udp4500_keepalive_and_detection(void) {
    static const uint8_t psk[]  = "natt-udp4500-shared-secret";
    static const uint8_t id_a[] = "pico2.behind-nat";
    static const uint8_t id_b[] = "vps.gateway";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    det_rng_t rng_a = {0x4500112233445566ULL};
    det_rng_t rng_b = {0x6655443322114500ULL};
    esp_ike_config_t cfg_a, cfg_b;
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    uint8_t m3[ESP_IKE_MAX_MSG_SIZE], m4[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 1000000000ULL;
    uint64_t deadline = 0u;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b");

    /* Initiator behind home NAT (192.168.1.50:4500 -> sees VPS 203.0.113.10:4500) */
    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role         = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead         = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem          = ESP_IKE_KEM_XWING;
    cfg_a.psk          = psk;
    cfg_a.psk_len      = sizeof(psk) - 1u;
    cfg_a.local_id     = id_a;
    cfg_a.local_id_len = sizeof(id_a) - 1u;
    cfg_a.peer_id      = id_b;
    cfg_a.peer_id_len  = sizeof(id_b) - 1u;
    cfg_a.enable_natt  = 1u;
    cfg_a.local_ip     = 0xC0A80132u; /* 192.168.1.50 (private LAN IP) */
    cfg_a.local_port   = 4500u;
    cfg_a.peer_ip      = 0xCB00710Au; /* 203.0.113.10 (VPS public IP) */
    cfg_a.peer_port    = 4500u;
    cfg_a.rng          = det_rng;
    cfg_a.rng_ctx      = &rng_a;

    /* Responder on VPS sees Initiator's NATted public IP 198.51.100.77:51234 */
    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.local_ip     = 0xCB00710Au; /* 203.0.113.10 */
    cfg_b.local_port   = 4500u;
    cfg_b.peer_ip      = 0xC633644Du; /* 198.51.100.77 (NATted source) */
    cfg_b.peer_port    = 51234u;
    cfg_b.rng_ctx      = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "init b");

    /* 1. IKE_SA_INIT with 4-byte 0x00000000 Non-ESP Marker + NAT_DETECTION notifies */
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "initiate");
    CHECK(esp_ike_is_natt_ike(m1, l1) == 1, "m1 has 4-byte 0x00000000 Non-ESP marker");

    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "r init");
    CHECK(esp_ike_is_natt_ike(m2, l2) == 1, "m2 has Non-ESP marker");
    CHECK(ike_b.nat_detected_peer == 1u && ike_b.nat_detected_local == 0u,
          "responder detected peer behind NAT");

    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, m3, sizeof(m3), &l3, &ev) == ESP_IKE_OK, "i auth");
    CHECK(esp_ike_is_natt_ike(m3, l3) == 1, "m3 has Non-ESP marker");
    CHECK(ike_a.nat_detected_local == 1u && ike_a.nat_detected_peer == 0u,
          "initiator detected local NAT");

    CHECK(esp_ike_recv(&ike_b, m3, l3, now_ns, m4, sizeof(m4), &l4, &ev) == ESP_IKE_OK, "r auth");
    CHECK(ev == ESP_IKE_EVENT_SA_ESTABLISHED && esp_ike_is_natt_ike(m4, l4) == 1, "r est + marker");

    CHECK(esp_ike_recv(&ike_a, m4, l4, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK, "i est");
    CHECK(ev == ESP_IKE_EVENT_SA_ESTABLISHED, "i est");

    /* 2. ESP packet on shared UDP/4500 demuxes as ESP (not IKE) */
    {
        uint8_t esp_pkt[128];
        size_t flen = 0u;
        esp_event_t esp_ev = ESP_EVENT_NONE;
        memcpy(esp_pkt + ESP_HDR_SIZE, "udp4500-esp", 11u);
        CHECK(esp_encrypt_in_place(&esp_a, esp_pkt, sizeof(esp_pkt), ESP_HDR_SIZE, 11u,
                                   59u, now_ns, &flen, &esp_ev) == ESP_OK, "esp tx");
        CHECK(esp_ike_is_natt_ike(esp_pkt, flen) == 0, "ESP packet demuxes as non-IKE");
    }

    /* 3. Advance 20s -> esp_ike_poll() emits 1-byte 0xFF NAT keepalive */
    now_ns += ESP_IKE_DEFAULT_NAT_KA_NS;
    CHECK(esp_ike_poll(&ike_a, now_ns, &deadline, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "nat ka poll");
    CHECK(ev == ESP_IKE_EVENT_NAT_KEEPALIVE && l1 == 1u && m1[0] == 0xFFu, "1-byte 0xFF keepalive");
    CHECK(esp_ike_is_natt_ike(m1, l1) == 1, "0xFF keepalive demuxes to IKE handler");
    CHECK(deadline == now_ns + ESP_IKE_DEFAULT_NAT_KA_NS, "next keepalive deadline = +20s");

    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "r recv ka");
    CHECK(ev == ESP_IKE_EVENT_NAT_KEEPALIVE && l2 == 0u, "responder consumed 0xFF keepalive");

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] RFC 3948 NAT-T (UDP/4500 Non-ESP marker, NAT_DETECTION SHA-1, 0xFF keepalive)\n");
}

static void test_rfc7383_fragmentation(void) {
    static const uint8_t psk[]  = "rfc7383-pq-fragmentation-psk";
    static const uint8_t id_a[] = "init.frag.example";
    static const uint8_t id_b[] = "resp.frag.example";

    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    det_rng_t rng_a = {0x7383111122223333ULL};
    det_rng_t rng_b = {0x7383444455556666ULL};
    esp_ike_config_t cfg_a, cfg_b;
    uint8_t frags[ESP_IKE_MAX_FRAGS][ESP_IKE_MAX_MSG_SIZE];
    size_t  flens[ESP_IKE_MAX_FRAGS];
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u, nfrags = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 1000000000ULL;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b");

    /* Combine RFC 7383 fragmentation (576 B IPv4 safe MTU) + RFC 3948 NAT-T + X-Wing PQ KEM */
    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role          = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead          = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem           = ESP_IKE_KEM_XWING;
    cfg_a.psk           = psk;
    cfg_a.psk_len       = sizeof(psk) - 1u;
    cfg_a.local_id      = id_a;
    cfg_a.local_id_len  = sizeof(id_a) - 1u;
    cfg_a.peer_id       = id_b;
    cfg_a.peer_id_len   = sizeof(id_b) - 1u;
    cfg_a.enable_natt   = 1u;
    cfg_a.local_ip      = 0x0A000001u;
    cfg_a.local_port    = 4500u;
    cfg_a.peer_ip       = 0x0A000002u;
    cfg_a.peer_port     = 4500u;
    cfg_a.max_frag_size = 576u;
    cfg_a.retransmit_base_ns = 1000000000ULL;
    cfg_a.rng           = det_rng;
    cfg_a.rng_ctx       = &rng_a;

    cfg_b              = cfg_a;
    cfg_b.role         = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id     = id_b;
    cfg_b.local_id_len = sizeof(id_b) - 1u;
    cfg_b.peer_id      = id_a;
    cfg_b.peer_id_len  = sizeof(id_a) - 1u;
    cfg_b.local_ip     = 0x0A000002u;
    cfg_b.peer_ip      = 0x0A000001u;
    cfg_b.rng_ctx      = &rng_b;

    /* Invalid max_frag_size (< 128) rejected */
    cfg_a.max_frag_size = 64u;
    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_ERR_INVALID_ARG, "reject tiny frag size");
    cfg_a.max_frag_size = 576u;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "init b");

    /* 1. Negotiate N(IKEV2_FRAGMENTATION_SUPPORTED) in IKE_SA_INIT */
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "initiate");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "r init");
    CHECK(ike_b.frag_negotiated == 1u, "responder negotiated RFC 7383 fragmentation");

    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "i auth");
    CHECK(ike_a.frag_negotiated == 1u, "initiator negotiated RFC 7383 fragmentation");

    /* Finish IKE_AUTH — simulate lost responder IKE_AUTH reply + initiator retransmit (RFC 7296 §2.1) */
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "r auth");
    CHECK(ev == ESP_IKE_EVENT_SA_ESTABLISHED, "r established");
    {
        uint8_t m2_retx[ESP_IKE_MAX_MSG_SIZE];
        size_t l2_retx = 0u;
        esp_ike_event_t ev_retx = ESP_IKE_EVENT_NONE;
        CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns + 500000000ULL,
                           m2_retx, sizeof(m2_retx), &l2_retx, &ev_retx) == ESP_IKE_OK,
              "responder replays cached IKE_AUTH response on retransmit");
        CHECK(l2_retx == l2 && memcmp(m2_retx, m2, l2) == 0, "replayed IKE_AUTH response identical");
        CHECK(ev_retx == ESP_IKE_EVENT_NONE, "no duplicate SA_ESTABLISHED event");
        CHECK(esp_ike_recv(&ike_a, m2_retx, l2_retx, now_ns + 500000000ULL, NULL, 0u, &l1, &ev) == ESP_IKE_OK,
              "i est from replayed response");
        CHECK(ev == ESP_IKE_EVENT_SA_ESTABLISHED, "i established");
    }

    /* 2. CREATE_CHILD_SA with X-Wing (1216 B KE payload) -> MUST fragment into >= 3 SKF packets <= 576 B */
    CHECK(esp_ike_rekey_child_sa(&ike_a, frags[0], sizeof(frags[0]), &flens[0]) == ESP_IKE_OK, "rekey frag 1");
    CHECK(flens[0] <= 576u && esp_ike_is_natt_ike(frags[0], flens[0]) == 1, "frag 1 <= 576B + NAT-T");
    CHECK(frags[0][ESP_IKE_NATT_MARKER_SIZE + 16u] == (uint8_t)ESP_IKE_PAYLOAD_SKF, "frag 1 is SKF (53)");

    nfrags = 1u;
    for (;;) {
        size_t fl = 0u;
        CHECK(esp_ike_next_fragment(&ike_a, frags[nfrags], sizeof(frags[nfrags]), &fl) == ESP_IKE_OK, "next frag");
        if (fl == 0u) break;
        CHECK(fl <= 576u && esp_ike_is_natt_ike(frags[nfrags], fl) == 1, "frag k <= 576B + NAT-T");
        CHECK(frags[nfrags][ESP_IKE_NATT_MARKER_SIZE + 16u] == (uint8_t)ESP_IKE_PAYLOAD_SKF, "frag k is SKF");
        flens[nfrags] = fl;
        nfrags++;
        CHECK(nfrags <= ESP_IKE_MAX_FRAGS, "frag count within bound");
    }
    CHECK(nfrags == 3u, "X-Wing CREATE_CHILD_SA splits into 3 fragments at 576 B MTU");

    /* 2b. Simulate Wi-Fi loss of initial fragments -> esp_ike_poll() must re-emit ALL 3 fragments */
    {
        uint64_t next_dl = 0u;
        CHECK(esp_ike_poll(&ike_a, now_ns, &next_dl, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_NONE, "arm retransmit timer");
        now_ns += 1000000000ULL;
        CHECK(esp_ike_poll(&ike_a, now_ns, &next_dl, frags[0], sizeof(frags[0]), &flens[0], &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_RETRANSMIT && flens[0] <= 576u, "poll retransmits frag 1");
        nfrags = 1u;
        for (;;) {
            size_t fl = 0u;
            CHECK(esp_ike_next_fragment(&ike_a, frags[nfrags], sizeof(frags[nfrags]), &fl) == ESP_IKE_OK, "retx next");
            if (fl == 0u) break;
            CHECK(fl <= 576u, "retx frag <= 576B");
            flens[nfrags] = fl;
            nfrags++;
        }
        CHECK(nfrags == 3u, "poll retransmit re-emits all 3 SKF fragments");
    }

    /* 3. Deliver out-of-order (frag 3, dup frag 3, tampered frag 2 [rejected!], frag 1, valid frag 2) */
    CHECK(esp_ike_recv(&ike_b, frags[2], flens[2], now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "rx frag 3");
    CHECK(ev == ESP_IKE_EVENT_FRAGMENT_RECV && l2 == 0u, "frag 3 buffered");

    CHECK(esp_ike_recv(&ike_b, frags[2], flens[2], now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "rx dup frag 3");
    CHECK(ev == ESP_IKE_EVENT_FRAGMENT_RECV && l2 == 0u, "dup frag 3 ignored");

    /* Tampered fragment 2 must fail AEAD and NOT corrupt reassembly state */
    frags[1][flens[1] - 1u] ^= 0x5Au;
    CHECK(esp_ike_recv(&ike_b, frags[1], flens[1], now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_ERR_AUTH_FAILED,
          "tampered frag 2 rejected by AEAD");
    frags[1][flens[1] - 1u] ^= 0x5Au;

    CHECK(esp_ike_recv(&ike_b, frags[0], flens[0], now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "rx frag 1");
    CHECK(ev == ESP_IKE_EVENT_FRAGMENT_RECV && l2 == 0u, "frag 1 buffered");

    /* Final missing fragment 2 triggers reassembly and emits fragmented CREATE_CHILD_SA response! */
    CHECK(esp_ike_recv(&ike_b, frags[1], flens[1], now_ns, frags[0], sizeof(frags[0]), &flens[0], &ev) == ESP_IKE_OK,
          "rx frag 2 completes reassembly");
    CHECK(ev == ESP_IKE_EVENT_CHILD_SA_REKEYED && flens[0] <= 576u, "responder rekeyed + resp frag 1 <= 576B");

    nfrags = 1u;
    for (;;) {
        size_t fl = 0u;
        CHECK(esp_ike_next_fragment(&ike_b, frags[nfrags], sizeof(frags[nfrags]), &fl) == ESP_IKE_OK, "resp next frag");
        if (fl == 0u) break;
        CHECK(fl <= 576u, "resp frag k <= 576B");
        flens[nfrags] = fl;
        nfrags++;
    }
    CHECK(nfrags == 3u, "X-Wing CREATE_CHILD_SA response splits into 3 fragments at 576 B MTU");

    /* Deliver response fragments in reverse order (3, 2, 1) to Initiator —
     * first simulate ALL 3 response fragments lost in transit and verify Responder replays all 3! */
    {
        uint8_t req_retx[ESP_IKE_MAX_FRAGS][ESP_IKE_MAX_MSG_SIZE];
        size_t req_retx_lens[ESP_IKE_MAX_FRAGS];
        uint64_t next_dl = 0u;
        size_t rn = 1u;
        now_ns += 4000000000ULL;
        CHECK(esp_ike_poll(&ike_a, now_ns, &next_dl, req_retx[0], sizeof(req_retx[0]), &req_retx_lens[0], &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_RETRANSMIT, "i retx frag 1 after lost resp");
        for (;;) {
            size_t fl = 0u;
            CHECK(esp_ike_next_fragment(&ike_a, req_retx[rn], sizeof(req_retx[rn]), &fl) == ESP_IKE_OK, "i retx next");
            if (fl == 0u) break;
            req_retx_lens[rn++] = fl;
        }
        CHECK(rn == 3u, "i retx emitted 3 frags");

        CHECK(esp_ike_recv(&ike_b, req_retx[0], req_retx_lens[0], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_FRAGMENT_RECV, "r retx rx frag 1");
        CHECK(esp_ike_recv(&ike_b, req_retx[1], req_retx_lens[1], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_FRAGMENT_RECV, "r retx rx frag 2");
        CHECK(esp_ike_recv(&ike_b, req_retx[2], req_retx_lens[2], now_ns, frags[0], sizeof(frags[0]), &flens[0], &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_NONE && flens[0] <= 576u && flens[0] > 0u,
              "r replays cached fragmented CREATE_CHILD_SA frag 1");
        CHECK(ike_b.rekey_count == 1u, "responder did not double-rekey on retransmit");

        nfrags = 1u;
        for (;;) {
            size_t fl = 0u;
            CHECK(esp_ike_next_fragment(&ike_b, frags[nfrags], sizeof(frags[nfrags]), &fl) == ESP_IKE_OK, "r replay next frag");
            if (fl == 0u) break;
            CHECK(fl <= 576u, "r replay frag k <= 576B");
            flens[nfrags++] = fl;
        }
        CHECK(nfrags == 3u, "r replayed all 3 fragmented CREATE_CHILD_SA response fragments");
    }

    CHECK(esp_ike_recv(&ike_a, frags[2], flens[2], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_FRAGMENT_RECV, "i rx resp frag 3");
    CHECK(esp_ike_recv(&ike_a, frags[1], flens[1], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_FRAGMENT_RECV, "i rx resp frag 2");
    CHECK(esp_ike_recv(&ike_a, frags[0], flens[0], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_CHILD_SA_REKEYED, "i rx resp frag 1 completes rekey");

    /* 4. Verify ESP data traffic works under newly negotiated PQ-PFS keys */
    {
        uint8_t esp_pkt[128];
        size_t flen = 0u, off = 0u, plen = 0u;
        uint8_t nh = 0u;
        esp_event_t esp_ev = ESP_EVENT_NONE;
        memcpy(esp_pkt + ESP_HDR_SIZE, "rfc7383-pq-ok", 13u);
        CHECK(esp_encrypt_in_place(&esp_a, esp_pkt, sizeof(esp_pkt), ESP_HDR_SIZE, 13u,
                                   59u, now_ns, &flen, &esp_ev) == ESP_OK, "esp tx post-frag-rekey");
        CHECK(esp_decrypt_in_place(&esp_b, esp_pkt, flen, now_ns, &off, &plen, &nh, &esp_ev) == ESP_OK,
              "esp rx post-frag-rekey");
        CHECK(plen == 13u && memcmp(esp_pkt + off, "rfc7383-pq-ok", 13u) == 0, "esp payload exact");
    }

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] RFC 7383 IKEv2 Fragmentation (X-Wing 576B MTU + NAT-T + out-of-order + tamper reject)\n");
}

static void test_mobike_address_roaming(void) {
    static const uint8_t psk[]  = "rfc4555-mobike-roaming-psk";
    static const uint8_t id_a[] = "init.mobike.example";
    static const uint8_t id_b[] = "resp.mobike.example";
    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    esp_ike_config_t cfg_a, cfg_b;
    det_rng_t rng_a = {0x5555111122223333ULL};
    det_rng_t rng_b = {0x6666444455556666ULL};
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 9000000000ULL;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a init");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b init");

    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role               = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead               = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem                = ESP_IKE_KEM_X25519;
    cfg_a.psk                = psk;
    cfg_a.psk_len            = sizeof(psk) - 1u;
    cfg_a.local_id           = id_a;
    cfg_a.local_id_len       = sizeof(id_a) - 1u;
    cfg_a.peer_id            = id_b;
    cfg_a.peer_id_len        = sizeof(id_b) - 1u;
    cfg_a.enable_natt        = 1u;
    cfg_a.enable_mobike      = 1u;
    cfg_a.retransmit_base_ns = 1000000000ULL;
    cfg_a.local_ip           = 0x0A000001u;
    cfg_a.local_port         = 4500u;
    cfg_a.peer_ip            = 0x0A000002u;
    cfg_a.peer_port          = 4500u;
    cfg_a.rng                = det_rng;
    cfg_a.rng_ctx            = &rng_a;

    cfg_b                    = cfg_a;
    cfg_b.role               = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id           = id_b;
    cfg_b.local_id_len       = sizeof(id_b) - 1u;
    cfg_b.peer_id            = id_a;
    cfg_b.peer_id_len        = sizeof(id_a) - 1u;
    cfg_b.local_ip           = 0x0A000002u;
    cfg_b.peer_ip            = 0x0A000001u;
    cfg_b.rng_ctx            = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "mobike init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "mobike init b");

    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "mobike sa_init");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "mobike r sa_init");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "mobike i auth");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED && ike_b.mobike_negotiated == 1u, "mobike r negotiated");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED && ike_a.mobike_negotiated == 1u, "mobike i negotiated");

    /* Client roams to new IP/port and emits UPDATE_SA_ADDRESSES */
    CHECK(esp_ike_update_addresses(&ike_a, 0xC0A80163u, 54321u, m1, sizeof(m1), &l1) == ESP_IKE_OK,
          "mobike update_addresses");
    CHECK(esp_ike_is_natt_ike(m1, l1) == 1 && ike_a.local_ip == 0xC0A80163u && ike_a.local_port == 54321u,
          "mobike updated local ip/port + NAT-T marker");

    /* Simulate dropped UPDATE_SA_ADDRESSES -> esp_ike_poll() retransmits */
    {
        uint64_t next_dl = 0u;
        CHECK(esp_ike_poll(&ike_a, now_ns, &next_dl, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "arm retx");
        now_ns += 1000000000ULL;
        CHECK(esp_ike_poll(&ike_a, now_ns, &next_dl, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK &&
              ev == ESP_IKE_EVENT_RETRANSMIT, "mobike retx");
    }

    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_MOBIKE_UPDATED && l2 > 0u, "mobike r updated");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_MOBIKE_UPDATED, "mobike i confirmed");

    /* ESP data traffic continues seamlessly without rekeying */
    assert_esp_roundtrip(&esp_a, &esp_b, "post-mobike-a2b", now_ns, NULL);
    assert_esp_roundtrip(&esp_b, &esp_a, "post-mobike-b2a", now_ns, NULL);

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] RFC 4555 MOBIKE (MOBIKE_SUPPORTED + UPDATE_SA_ADDRESSES roaming + retransmit)\n");
}

static void test_rfc9370_ike_intermediate_mlkem768(void) {
    static const uint8_t psk[]  = "rfc9370-addke1-mlkem768-psk";
    static const uint8_t id_a[] = "init.rfc9370.example";
    static const uint8_t id_b[] = "resp.rfc9370.example";
    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    esp_ike_config_t cfg_a, cfg_b;
    det_rng_t rng_a = {0x9370111122223333ULL};
    det_rng_t rng_b = {0x9370444455556666ULL};
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    uint8_t frags[ESP_IKE_MAX_FRAGS][ESP_IKE_MAX_MSG_SIZE];
    size_t flens[ESP_IKE_MAX_FRAGS];
    size_t l1 = 0u, l2 = 0u, nfrags = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 12000000000ULL;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "esp_a init");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "esp_b init");

    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role          = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead          = ESP_IKE_AEAD_AES256_GCM;
    cfg_a.kem           = ESP_IKE_KEM_X25519;
    cfg_a.addke1        = ESP_IKE_KEM_MLKEM768_IANA;
    cfg_a.psk           = psk;
    cfg_a.psk_len       = sizeof(psk) - 1u;
    cfg_a.local_id      = id_a;
    cfg_a.local_id_len  = sizeof(id_a) - 1u;
    cfg_a.peer_id       = id_b;
    cfg_a.peer_id_len   = sizeof(id_b) - 1u;
    cfg_a.enable_natt   = 1u;
    cfg_a.max_frag_size = 576u;
    cfg_a.local_ip      = 0x0A000001u;
    cfg_a.local_port    = 4500u;
    cfg_a.peer_ip       = 0x0A000002u;
    cfg_a.peer_port     = 4500u;
    cfg_a.rng           = det_rng;
    cfg_a.rng_ctx       = &rng_a;

    cfg_b               = cfg_a;
    cfg_b.role          = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id      = id_b;
    cfg_b.local_id_len  = sizeof(id_b) - 1u;
    cfg_b.peer_id       = id_a;
    cfg_b.peer_id_len   = sizeof(id_a) - 1u;
    cfg_b.local_ip      = 0x0A000002u;
    cfg_b.peer_ip       = 0x0A000001u;
    cfg_b.rng_ctx       = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "rfc9370 init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "rfc9370 init b");

    /* 1. IKE_SA_INIT with X25519 + ADDKE1(ML-KEM-768=36) + N(INTERMEDIATE_EXCHANGE_SUPPORTED) */
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "rfc9370 sa_init");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ike_b.intermediate_negotiated == 1u, "rfc9370 r negotiated intermediate");

    /* 2. Initiator processes IKE_SA_INIT resp -> emits fragmented IKE_INTERMEDIATE (ML-KEM-768 pk=1184B) */
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, frags[0], sizeof(frags[0]), &flens[0], &ev) == ESP_IKE_OK &&
          ike_a.state == ESP_IKE_STATE_INTERMEDIATE_SENT && flens[0] <= 576u,
          "rfc9370 i sent fragmented IKE_INTERMEDIATE");
    nfrags = 1u;
    for (;;) {
        size_t fl = 0u;
        CHECK(esp_ike_next_fragment(&ike_a, frags[nfrags], sizeof(frags[nfrags]), &fl) == ESP_IKE_OK, "int next");
        if (fl == 0u) break;
        CHECK(fl <= 576u, "int frag <= 576B");
        flens[nfrags++] = fl;
    }
    CHECK(nfrags == 3u, "ML-KEM-768 IKE_INTERMEDIATE splits into 3 SKF fragments at 576B");

    /* 3. Responder reassembles IKE_INTERMEDIATE -> emits fragmented KEr(ML-KEM-768 ct=1088B) + updates keys */
    CHECK(esp_ike_recv(&ike_b, frags[2], flens[2], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_FRAGMENT_RECV, "r rx int frag 3");
    CHECK(esp_ike_recv(&ike_b, frags[0], flens[0], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_FRAGMENT_RECV, "r rx int frag 1");
    CHECK(esp_ike_recv(&ike_b, frags[1], flens[1], now_ns, frags[0], sizeof(frags[0]), &flens[0], &ev) == ESP_IKE_OK &&
          ike_b.state == ESP_IKE_STATE_INTERMEDIATE_DONE && flens[0] <= 576u,
          "r completed IKE_INTERMEDIATE + updated keys");
    nfrags = 1u;
    for (;;) {
        size_t fl = 0u;
        CHECK(esp_ike_next_fragment(&ike_b, frags[nfrags], sizeof(frags[nfrags]), &fl) == ESP_IKE_OK, "r int next");
        if (fl == 0u) break;
        flens[nfrags++] = fl;
    }
    CHECK(nfrags == 3u, "ML-KEM-768 IKE_INTERMEDIATE resp splits into 3 SKF fragments");

    /* 4. Initiator reassembles IKE_INTERMEDIATE resp -> updates keys -> emits IKE_AUTH (msg_id=2) with IntAuth */
    CHECK(esp_ike_recv(&ike_a, frags[1], flens[1], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_FRAGMENT_RECV, "i rx int resp frag 2");
    CHECK(esp_ike_recv(&ike_a, frags[2], flens[2], now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_FRAGMENT_RECV, "i rx int resp frag 3");
    CHECK(esp_ike_recv(&ike_a, frags[0], flens[0], now_ns, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK &&
          ike_a.state == ESP_IKE_STATE_AUTH_SENT && l1 > 0u,
          "i completed IKE_INTERMEDIATE and emitted IKE_AUTH (msg_id=2)");

    /* 5. Complete IKE_AUTH (msg_id=2) under hybrid X25519 + ML-KEM-768 keys + IntAuth verification */
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED, "r established after RFC 9370 IntAuth");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED, "i established after RFC 9370 IntAuth");

    /* 6. Verify bidirectional ESP traffic (AES-256-GCM HW + X25519/ML-KEM-768 hybrid keys) */
    assert_esp_roundtrip(&esp_a, &esp_b, "rfc9370-hybrid-pq-a2b", now_ns, NULL);
    assert_esp_roundtrip(&esp_b, &esp_a, "rfc9370-hybrid-pq-b2a", now_ns, NULL);

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] RFC 9370 IKE_INTERMEDIATE + ADDKE1 (X25519 + ML-KEM-768 IANA=36 + IntAuth + RFC 7383)\n");
}

static void test_ed25519_rfc7427_auth(void) {
    /* 1. Official RFC 8032 §7.1 Test Vector 1 (empty message) */
    static const uint8_t tv1_seed[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    static const uint8_t tv1_expected_pk[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
    uint8_t derived_pk[32];
    esp_ike_ed25519_derive_pk(tv1_seed, derived_pk);
    CHECK(memcmp(derived_pk, tv1_expected_pk, 32u) == 0, "RFC 8032 §7.1 TV1 public key exact");

    /* 2. Full IKEv2 handshake using RFC 7427 Ed25519 (AUTH_METHOD=14) + RFC 9370 X25519+ML-KEM-768 */
    static const uint8_t seed_a[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    static const uint8_t seed_b[32] = {
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda,
        0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
        0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24,
        0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb
    };
    uint8_t pk_a[32], pk_b[32];
    esp_ike_ed25519_derive_pk(seed_a, pk_a);
    esp_ike_ed25519_derive_pk(seed_b, pk_b);

    static const uint8_t id_a[] = "init.ed25519.example";
    static const uint8_t id_b[] = "resp.ed25519.example";
    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    esp_ike_config_t cfg_a, cfg_b;
    det_rng_t rng_a = {0x7427111122223333ULL};
    det_rng_t rng_b = {0x7427444455556666ULL};
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 15000000000ULL;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "ed esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "ed esp_b");

    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role               = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead               = ESP_IKE_AEAD_CHACHA20_POLY1305;
    cfg_a.kem                = ESP_IKE_KEM_XWING;
    cfg_a.auth_method        = ESP_IKE_AUTH_ED25519;
    cfg_a.local_ed25519_seed = seed_a;
    cfg_a.peer_ed25519_pk    = pk_b;
    cfg_a.local_id           = id_a;
    cfg_a.local_id_len       = sizeof(id_a) - 1u;
    cfg_a.peer_id            = id_b;
    cfg_a.peer_id_len        = sizeof(id_b) - 1u;
    cfg_a.rng                = det_rng;
    cfg_a.rng_ctx            = &rng_a;

    cfg_b                    = cfg_a;
    cfg_b.role               = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_ed25519_seed = seed_b;
    cfg_b.peer_ed25519_pk    = pk_a;
    cfg_b.local_id           = id_b;
    cfg_b.local_id_len       = sizeof(id_b) - 1u;
    cfg_b.peer_id            = id_a;
    cfg_b.peer_id_len        = sizeof(id_a) - 1u;
    cfg_b.rng_ctx            = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "ed init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "ed init b");

    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "ed sa_init");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "ed r sa_init");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "ed i auth");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED, "ed r verified Ed25519 AUTH_METHOD=14");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED, "ed i verified Ed25519 AUTH_METHOD=14");

    assert_esp_roundtrip(&esp_a, &esp_b, "ed25519-xwing-a2b", now_ns, NULL);
    assert_esp_roundtrip(&esp_b, &esp_a, "ed25519-xwing-b2a", now_ns, NULL);

    /* 3. Negative test: wrong pinned peer public key must fail with ESP_IKE_ERR_AUTH_FAILED */
    {
        uint8_t wrong_pk[32];
        memcpy(wrong_pk, pk_a, 32u);
        wrong_pk[0] ^= 0x01u;
        cfg_b.peer_ed25519_pk = wrong_pk;
        CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "ed bad init a");
        CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "ed bad init b");
        CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "ed bad sa_init");
        CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "ed bad r sa_init");
        CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "ed bad i auth");
        CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_ERR_AUTH_FAILED,
              "wrong pinned Ed25519 pubkey rejected");
    }

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] RFC 7427 + RFC 8032 Ed25519 Digital Signature Auth (TV1 + X-Wing + pinned-key reject)\n");
}

static void test_roadwarrior_ike_rekey_cookie_and_cookie2(void) {
    static const uint8_t psk[]  = "roadwarrior-ike-rekey-cookie-psk";
    static const uint8_t id_a[] = "client.roadwarrior.test";
    static const uint8_t id_b[] = "gw.roadwarrior.test";
    esp_context_t esp_a, esp_b;
    esp_ike_ctx_t ike_a, ike_b;
    esp_ike_config_t cfg_a, cfg_b;
    det_rng_t rng_a = {0x9988776655443322ULL};
    det_rng_t rng_b = {0x1122334455667788ULL};
    uint8_t m1[ESP_IKE_MAX_MSG_SIZE], m2[ESP_IKE_MAX_MSG_SIZE];
    size_t l1 = 0u, l2 = 0u;
    esp_ike_event_t ev = ESP_IKE_EVENT_NONE;
    uint64_t now_ns = 20000000000ULL;
    uint64_t old_spi_i, old_spi_r;

    CHECK(esp_context_init(&esp_a, 1u) == ESP_OK, "rw esp_a");
    CHECK(esp_context_init(&esp_b, 1u) == ESP_OK, "rw esp_b");

    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.role               = ESP_IKE_ROLE_INITIATOR;
    cfg_a.aead               = ESP_IKE_AEAD_AES256_GCM;
    cfg_a.kem                = ESP_IKE_KEM_X25519;
    cfg_a.psk                = psk;
    cfg_a.psk_len            = sizeof(psk) - 1u;
    cfg_a.local_id           = id_a;
    cfg_a.local_id_len       = sizeof(id_a) - 1u;
    cfg_a.peer_id            = id_b;
    cfg_a.peer_id_len        = sizeof(id_b) - 1u;
    cfg_a.enable_mobike      = 1u;
    cfg_a.request_virtual_ip = 1u;
    cfg_a.rng                = det_rng;
    cfg_a.rng_ctx            = &rng_a;

    cfg_b = cfg_a;
    cfg_b.role               = ESP_IKE_ROLE_RESPONDER;
    cfg_b.local_id           = id_b;
    cfg_b.local_id_len       = sizeof(id_b) - 1u;
    cfg_b.peer_id            = id_a;
    cfg_b.peer_id_len        = sizeof(id_a) - 1u;
    cfg_b.request_virtual_ip = 0u;
    cfg_b.rng_ctx            = &rng_b;

    CHECK(esp_ike_init(&ike_a, &esp_a, &cfg_a) == ESP_IKE_OK, "rw init a");
    CHECK(esp_ike_init(&ike_b, &esp_b, &cfg_b) == ESP_IKE_OK, "rw init b");

    /* 1. Simulate responder N(COOKIE) challenge on initial IKE_SA_INIT -> initiator auto-retries */
    CHECK(esp_ike_initiate(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "rw sa_init 1");
    {
        uint8_t cookie_resp[64];
        size_t clen = 28u + 4u + 4u + 8u; /* IKE hdr + Notify hdr + 8B cookie */
        memset(cookie_resp, 0, sizeof(cookie_resp));
        memcpy(cookie_resp, m1, 8u); /* echo SPI_I */
        cookie_resp[16] = (uint8_t)ESP_IKE_PAYLOAD_NOTIFY;
        cookie_resp[17] = ESP_IKE_VERSION;
        cookie_resp[18] = (uint8_t)ESP_IKE_EXCH_SA_INIT;
        cookie_resp[19] = 0x20u; /* RESPONSE */
        cookie_resp[27] = (uint8_t)clen;
        cookie_resp[28] = 0u;
        cookie_resp[31] = 16u; /* notify pl_len = 4 + 4 + 8 */
        cookie_resp[34] = (uint8_t)(ESP_IKE_NOTIFY_COOKIE >> 8);
        cookie_resp[35] = (uint8_t)(ESP_IKE_NOTIFY_COOKIE & 0xFFu);
        memcpy(cookie_resp + 36u, "TESTCOOK", 8u);

        CHECK(esp_ike_recv(&ike_a, cookie_resp, clen, now_ns, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK,
              "rw cookie retry ok");
        CHECK(ike_a.init_retry_count == 1u && ike_a.init_cookie_len == 8u && l1 > 0u,
              "rw cookie stored and IKE_SA_INIT re-emitted");
        CHECK(m1[16] == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY, "rw cookie is first payload per RFC 7296 §2.6");
    }

    /* 2. Complete handshake with cookie-bearing IKE_SA_INIT */
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK, "rw r sa_init");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, m1, sizeof(m1), &l1, &ev) == ESP_IKE_OK, "rw i auth");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED, "rw r established");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_SA_ESTABLISHED, "rw i established");

    /* 3. RFC 7296 §2.18 IKE_SA Rekey (rotates IKE SPIs & SK_* keys) */
    old_spi_i = ike_a.spi_i;
    old_spi_r = ike_a.spi_r;
    CHECK(esp_ike_rekey_ike_sa(&ike_a, m1, sizeof(m1), &l1) == ESP_IKE_OK, "rw i ike rekey req");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_IKE_REKEYED, "rw r ike rekeyed");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_IKE_REKEYED, "rw i ike rekeyed");
    CHECK(ike_a.spi_i != old_spi_i && ike_a.spi_r != old_spi_r, "rw IKE SPIs rotated");
    CHECK(ike_a.spi_i == ike_b.spi_i && ike_a.spi_r == ike_b.spi_r, "rw peers agree on new IKE SPIs");

    /* 4. RFC 4555 §3.10 MOBIKE with COOKIE2 over the NEW rekeyed IKE SA */
    CHECK(esp_ike_update_addresses(&ike_a, 0x0A000002u, 4500u, m1, sizeof(m1), &l1) == ESP_IKE_OK,
          "rw mobike cookie2 req");
    CHECK(esp_ike_recv(&ike_b, m1, l1, now_ns, m2, sizeof(m2), &l2, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_MOBIKE_UPDATED, "rw r mobike cookie2 echo");
    CHECK(esp_ike_recv(&ike_a, m2, l2, now_ns, NULL, 0u, &l1, &ev) == ESP_IKE_OK &&
          ev == ESP_IKE_EVENT_MOBIKE_UPDATED, "rw i mobike cookie2 verified");

    esp_ike_wipe(&ike_a);
    esp_ike_wipe(&ike_b);
    esp_context_wipe(&esp_a);
    esp_context_wipe(&esp_b);
    printf("[PASS] Road-Warrior IKEv2 (COOKIE retry + RFC 7296 §2.18 IKE_SA rekey + MOBIKE COOKIE2)\n");
}

int main(void) {
    run_handshake_suite(ESP_IKE_AEAD_CHACHA20_POLY1305, ESP_IKE_KEM_XWING,
                        "X-Wing + ChaCha20-Poly1305");
    run_handshake_suite(ESP_IKE_AEAD_AES256_GCM, ESP_IKE_KEM_XWING,
                        "X-Wing + AES-256-GCM");
    run_handshake_suite(ESP_IKE_AEAD_CHACHA20_POLY1305, ESP_IKE_KEM_MLKEM768,
                        "ML-KEM-768 + ChaCha20-Poly1305");
    run_handshake_suite(ESP_IKE_AEAD_AES256_GCM, ESP_IKE_KEM_X25519,
                        "X25519 + AES-256-GCM");
    test_auto_rekey_and_overlap();
    test_auth_and_tamper_rejection();
    test_dpd_and_retransmission();
    test_notify_critical_and_rekey_sa();
    test_ts_narrowing_and_spd_binding();
    test_natt_udp4500_keepalive_and_detection();
    test_rfc7383_fragmentation();
    test_mobike_address_roaming();
    test_rfc9370_ike_intermediate_mlkem768();
    test_ed25519_rfc7427_auth();
    test_roadwarrior_ike_rekey_cookie_and_cookie2();
    printf("ALL IKEV2 + X-WING TESTS PASSED\n");
    return 0;
}
