#ifndef ESP_IKEV2_INTERNAL_H
#define ESP_IKEV2_INTERNAL_H

#include "esp/esp_ikev2.h"
#include "xwing/ct.h"
#include "xwing/x25519.h"

#include <string.h>

/* --------------------------------------------------------------------------
 * RFC 7296 / IANA Wire Constants
 * -------------------------------------------------------------------------- */

#define IKE_FLAG_INITIATOR    0x08u
#define IKE_FLAG_RESPONSE     0x20u
#define IKE_PL_FLAG_CRITICAL  0x80u

#define IKE_PL_HDR_SIZE       4u
#define IKE_SK_IV_SIZE        8u
#define IKE_SK_ICV_SIZE       16u
#define IKE_AUTH_METHOD_PSK         2u
#define IKE_AUTH_METHOD_DIGITAL_SIG 14u

#define IKE_PROTO_NONE        0u
#define IKE_PROTO_IKE         1u
#define IKE_PROTO_ESP         3u

#define IKE_TRANS_ENCR        1u
#define IKE_TRANS_PRF         2u
#define IKE_TRANS_KE          4u
#define IKE_TRANS_ESN         5u
#define IKE_TRANS_ADDKE1      6u

#define IKE_PRF_HMAC_SHA2_256 5u
#define IKE_ATTR_KEY_LENGTH   0x800Eu

#define IKE_TS_IPV4_RANGE     7u
#define IKE_TS_IPV4_SIZE      16u

#define IKE_KEY_PAD           "Key Pad for IKEv2"
#define IKE_KEY_PAD_LEN       17u

#define IKE_KEYMAT_SIZE       168u
#define IKE_CHILD_KEYMAT_SIZE 72u

/* --------------------------------------------------------------------------
 * Big-Endian Serialization Helpers
 * -------------------------------------------------------------------------- */

static inline uint16_t ikev2_load_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t ikev2_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline uint64_t ikev2_load_be64(const uint8_t *p) {
    return ((uint64_t)ikev2_load_be32(p) << 32) | (uint64_t)ikev2_load_be32(p + 4);
}

static inline void ikev2_store_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline void ikev2_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void ikev2_store_be64(uint8_t *p, uint64_t v) {
    ikev2_store_be32(p,     (uint32_t)(v >> 32));
    ikev2_store_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

/* --------------------------------------------------------------------------
 * ikev2_crypto.c — SHA-256, HMAC, PRF+, SHA-1 NAT Hash, KEM & Key Schedule
 * -------------------------------------------------------------------------- */

void ikev2_hmac_sha256_init(esp_ike_hmac_ctx_t *ctx, const uint8_t *key, size_t key_len);
void ikev2_hmac_sha256_update(esp_ike_hmac_ctx_t *ctx, const uint8_t *data, size_t len);
void ikev2_hmac_sha256_final(esp_ike_hmac_ctx_t *ctx, uint8_t out[32]);
void ikev2_prf_hmac_sha256(const uint8_t *key, size_t key_len,
                           const uint8_t *data, size_t data_len, uint8_t out[32]);
void ikev2_compute_nat_detection_hash(uint64_t spi_i, uint64_t spi_r,
                                      uint32_t ip_host, uint16_t port_host,
                                      uint8_t out[20]);

const esp_crypto_vtable_t *ikev2_aead_vtable(esp_ike_aead_t aead);
int    ikev2_kem_is_supported(esp_ike_kem_t kem);
size_t ikev2_kem_pk_len(esp_ike_kem_t kem);
size_t ikev2_kem_ct_len(esp_ike_kem_t kem);
size_t ikev2_kem_sk_len(esp_ike_kem_t kem);
size_t ikev2_kem_keygen_seed_len(esp_ike_kem_t kem);
size_t ikev2_kem_encaps_seed_len(esp_ike_kem_t kem);
void   ikev2_kem_keygen(esp_ike_kem_t kem, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
int    ikev2_kem_encaps(esp_ike_kem_t kem, uint8_t *ct, uint8_t ss[32],
                        const uint8_t *pk, const uint8_t *eseed);
int    ikev2_kem_decaps(esp_ike_kem_t kem, uint8_t ss[32],
                        const uint8_t *ct, const uint8_t *sk);

void ikev2_derive_ike_keys(esp_ike_ctx_t *ike, const uint8_t shared_secret[32]);
void ikev2_update_ike_keys_intermediate(esp_ike_ctx_t *ike, const uint8_t shared_secret[32]);
void ikev2_rekey_ike_keys(esp_ike_ctx_t *ike, const uint8_t shared_secret[32],
                          const uint8_t ni[ESP_IKE_NONCE_SIZE],
                          const uint8_t nr[ESP_IKE_NONCE_SIZE],
                          uint64_t new_spi_i, uint64_t new_spi_r);
void ikev2_compute_int_auth(const uint8_t sk_p[32],
                            uint64_t spi_i, uint64_t spi_r, uint8_t flags,
                            uint8_t inner_first_pl,
                            const uint8_t *inner_plain, size_t inner_len,
                            uint8_t out_int_auth[32]);
esp_ike_err_t ikev2_install_child_sas(esp_ike_ctx_t *ike,
                                      const uint8_t *pfs_ss, size_t pfs_ss_len,
                                      const uint8_t ni[ESP_IKE_NONCE_SIZE],
                                      const uint8_t nr[ESP_IKE_NONCE_SIZE],
                                      int child_is_initiator,
                                      int is_rekey, uint64_t now_ns);
esp_ike_err_t ikev2_generate_valid_child_spi(esp_ike_ctx_t *ike, uint32_t *out_spi);
void ikev2_compute_psk_auth(const esp_ike_hmac_ctx_t *init_hmac,
                            const uint8_t peer_nonce[ESP_IKE_NONCE_SIZE],
                            const uint8_t sk_p[32],
                            const uint8_t *id_body, size_t id_body_len,
                            const uint8_t *int_auth, size_t int_auth_len,
                            uint8_t auth_out[32]);

/* --------------------------------------------------------------------------
 * ikev2_wire.c — NAT-T, SA/TS/Notify Codecs, SPD Binding, SK Framing & Cache
 * -------------------------------------------------------------------------- */

esp_ike_err_t ikev2_natt_prepend_marker(const esp_ike_ctx_t *ike,
                                        uint8_t *buf, size_t cap, size_t *len);
size_t ikev2_build_sa_ike_body(uint8_t *buf, uint8_t proposal_num,
                               esp_ike_aead_t aead, esp_ike_kem_t kem, esp_ike_kem_t addke1);
size_t ikev2_build_sa_ike_rekey_body(uint8_t *buf, uint8_t proposal_num, uint64_t new_spi,
                                     esp_ike_aead_t aead, esp_ike_kem_t kem);
size_t ikev2_build_sa_esp_body(uint8_t *buf, uint8_t proposal_num, uint32_t spi,
                               esp_ike_aead_t aead, uint8_t enable_esn,
                               int include_ke, esp_ike_kem_t kem);
esp_ike_err_t ikev2_parse_sa_body(const uint8_t *body, size_t body_len,
                                  uint8_t expected_proto,
                                  esp_ike_aead_t expected_aead,
                                  int expect_prf,
                                  int expect_ke, esp_ike_kem_t expected_kem,
                                  esp_ike_kem_t expected_addke1,
                                  uint8_t expected_esn,
                                  uint8_t *out_proposal_num,
                                  uint32_t *out_spi);
esp_ike_err_t ikev2_parse_sa_ike_rekey_body(const uint8_t *body, size_t body_len,
                                            esp_ike_aead_t expected_aead,
                                            esp_ike_kem_t expected_kem,
                                            uint8_t *out_proposal_num,
                                            uint64_t *out_ike_spi);
size_t        ikev2_build_cp_request_body(uint8_t *buf);
void          ikev2_parse_cp_reply_body(esp_ike_ctx_t *ike, const uint8_t *body, size_t body_len);

esp_ike_ts_t  ikev2_normalize_ts(const esp_ike_ts_t *ts);
size_t        ikev2_build_ts_body(uint8_t *buf, const esp_ike_ts_t *ts);
esp_ike_err_t ikev2_parse_ts_body(const uint8_t *body, size_t body_len, esp_ike_ts_t *out);
void          ikev2_bind_spd_from_negotiated_ts(esp_ike_ctx_t *ike);

void   ikev2_write_ike_hdr(uint8_t *buf, uint64_t spi_i, uint64_t spi_r,
                           uint8_t next_pl, uint8_t exch, uint8_t flags,
                           uint32_t msg_id, uint32_t total_len);
size_t ikev2_write_pl_hdr(uint8_t *buf, uint8_t next_pl, uint16_t pl_len);
size_t ikev2_write_notify_payload(uint8_t *buf, uint8_t next_pl,
                                  uint8_t proto, const uint8_t *spi, uint8_t spi_len,
                                  uint16_t ntype, const uint8_t *ndata, size_t ndata_len);
void   ikev2_emit_unencrypted_notify(const esp_ike_ctx_t *ike,
                                     uint64_t spi_i, uint64_t spi_r,
                                     uint8_t exch, uint32_t msg_id,
                                     uint16_t ntype, const uint8_t *ndata, size_t ndata_len,
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len);
void   ikev2_cache_tx_request(esp_ike_ctx_t *ike, const uint8_t *buf, size_t len, uint64_t now_ns);
void   ikev2_clear_tx_pending(esp_ike_ctx_t *ike, uint64_t now_ns);
esp_ike_err_t ikev2_build_sk_message(esp_ike_ctx_t *ike, uint8_t exch, uint8_t flags,
                                     uint32_t msg_id, uint8_t first_inner_pl,
                                     const uint8_t *inner_plain, size_t inner_len,
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len);
void   ikev2_emit_encrypted_notify(esp_ike_ctx_t *ike, uint8_t exch, uint32_t msg_id,
                                   uint16_t notify_type,
                                   const uint8_t *data, size_t data_len,
                                   uint8_t *out_buf, size_t out_cap, size_t *out_len);
esp_ike_err_t ikev2_open_sk_message(esp_ike_ctx_t *ike,
                                    const uint8_t *in_buf, size_t in_len,
                                    uint8_t *out_first_pl,
                                    uint8_t *plain_out, size_t plain_cap, size_t *plain_len);
void          ikev2_reset_rx_frag(esp_ike_ctx_t *ike);
esp_ike_err_t ikev2_retransmit_frag1(esp_ike_ctx_t *ike,
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len);
esp_ike_err_t ikev2_open_skf_fragment(esp_ike_ctx_t *ike,
                                      const uint8_t *in_buf, size_t in_len,
                                      uint8_t exch, uint32_t msg_id,
                                      int *out_complete);
void   ikev2_parse_notify_body(esp_ike_ctx_t *ike, const uint8_t *body, size_t body_len);

void ikev2_ed25519_sign_parts(uint8_t sig[64], const uint8_t seed[32], const uint8_t pk[32],
                              const uint8_t *const *parts, const size_t *lens, size_t nparts);
int  ikev2_ed25519_verify_parts(const uint8_t sig[64], const uint8_t pk[32],
                                const uint8_t *const *parts, const size_t *lens, size_t nparts);

#endif /* ESP_IKEV2_INTERNAL_H */
