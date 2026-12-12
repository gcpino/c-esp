/**
 * @file esp_ikev2.c
 * @brief Zero-allocation Sans-IO RFC 7296 IKEv2 state machine and public control-plane API.
 */
#include "ikev2_internal.h"

/* --------------------------------------------------------------------------
 * Public Lifecycle & Initiation API
 * -------------------------------------------------------------------------- */

esp_ike_err_t esp_ike_init(esp_ike_ctx_t *ike, esp_context_t *esp, const esp_ike_config_t *cfg) {
    uint8_t auth_key[32];

    if (ike == NULL || esp == NULL || cfg == NULL || cfg->rng == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (cfg->auth_method == ESP_IKE_AUTH_PSK) {
        if (cfg->psk == NULL || cfg->psk_len == 0u || cfg->psk_len > ESP_IKE_MAX_PSK_SIZE) {
            return ESP_IKE_ERR_INVALID_ARG;
        }
    } else if (cfg->auth_method == ESP_IKE_AUTH_ED25519) {
        if (cfg->local_ed25519_seed == NULL || cfg->peer_ed25519_pk == NULL) {
            return ESP_IKE_ERR_INVALID_ARG;
        }
    } else {
        return ESP_IKE_ERR_UNSUPPORTED;
    }
    if (cfg->local_id == NULL || cfg->local_id_len == 0u || cfg->local_id_len > ESP_IKE_MAX_ID_SIZE) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (cfg->peer_id == NULL || cfg->peer_id_len == 0u || cfg->peer_id_len > ESP_IKE_MAX_ID_SIZE) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (!ikev2_kem_is_supported(cfg->kem) || ikev2_aead_vtable(cfg->aead) == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }
    if (cfg->addke1 != ESP_IKE_KEM_NONE && !ikev2_kem_is_supported(cfg->addke1)) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }
    if (cfg->max_frag_size != 0u && cfg->max_frag_size < ESP_IKE_MIN_FRAG_SIZE) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    esp_secure_zero(ike, sizeof(*ike));
    ike->esp                   = esp;
    ike->spd                   = cfg->spd;
    ike->state                 = ESP_IKE_STATE_IDLE;
    ike->role                  = cfg->role;
    ike->aead                  = cfg->aead;
    ike->kem                   = cfg->kem;
    ike->addke1                = cfg->addke1;
    ike->id_type               = (cfg->id_type == 0) ? ESP_IKE_ID_FQDN : cfg->id_type;
    ike->auth_method           = cfg->auth_method;
    ike->selected_proposal_num = 1u;
    ike->psk_len               = (cfg->auth_method == ESP_IKE_AUTH_PSK) ? cfg->psk_len : 0u;
    ike->local_id_len          = cfg->local_id_len;
    ike->peer_id_len           = cfg->peer_id_len;
    ike->local_ts              = ikev2_normalize_ts(&cfg->local_ts);
    ike->remote_ts             = ikev2_normalize_ts(&cfg->remote_ts);
    ike->child_lifetime        = cfg->child_lifetime;

    ike->rekey_overlap_ns      = cfg->rekey_overlap_ns;
    ike->retransmit_base_ns        = cfg->retransmit_base_ns;
    ike->max_retransmits           = (cfg->max_retransmits == 0u) ? ESP_IKE_DEFAULT_MAX_RETX : cfg->max_retransmits;
    ike->dpd_interval_ns           = cfg->dpd_interval_ns;
    ike->enable_natt               = cfg->enable_natt ? 1u : 0u;
    ike->enable_mobike             = cfg->enable_mobike ? 1u : 0u;
    ike->request_virtual_ip        = cfg->request_virtual_ip ? 1u : 0u;
    ike->max_frag_size             = cfg->max_frag_size;
    ike->local_ip                  = cfg->local_ip;
    ike->local_port                = (cfg->local_port == 0u && ike->enable_natt) ? 4500u : cfg->local_port;
    ike->peer_ip                   = cfg->peer_ip;
    ike->peer_port                 = (cfg->peer_port == 0u && ike->enable_natt) ? 4500u : cfg->peer_port;
    ike->nat_keepalive_interval_ns = (cfg->nat_keepalive_interval_ns == 0u && ike->enable_natt)
                                         ? ESP_IKE_DEFAULT_NAT_KA_NS
                                         : cfg->nat_keepalive_interval_ns;
    ike->rng                       = cfg->rng;
    ike->rng_ctx               = cfg->rng_ctx;

    memcpy(ike->local_id, cfg->local_id, cfg->local_id_len);
    memcpy(ike->peer_id,  cfg->peer_id,  cfg->peer_id_len);

    if (ike->auth_method == ESP_IKE_AUTH_PSK) {
        memcpy(ike->psk, cfg->psk, cfg->psk_len);
        ikev2_prf_hmac_sha256(ike->psk, ike->psk_len,
                        (const uint8_t *)IKE_KEY_PAD, IKE_KEY_PAD_LEN, auth_key);
        ikev2_hmac_sha256_init(&ike->auth_i_hmac, auth_key, sizeof(auth_key));
        ikev2_hmac_sha256_init(&ike->auth_r_hmac, auth_key, sizeof(auth_key));
        esp_secure_zero(auth_key, sizeof(auth_key));
    } else {
        memcpy(ike->local_ed25519_seed, cfg->local_ed25519_seed, 32u);
        memcpy(ike->peer_ed25519_pk,    cfg->peer_ed25519_pk,    32u);
        esp_ike_ed25519_derive_pk(ike->local_ed25519_seed, ike->local_ed25519_pk);
    }

    return ESP_IKE_OK;
}

void esp_ike_wipe(esp_ike_ctx_t *ike) {
    if (ike == NULL) {
        return;
    }
    esp_secure_zero(ike, sizeof(*ike));
    ike->state = ESP_IKE_STATE_CLOSED;
}

esp_ike_err_t esp_ike_initiate(esp_ike_ctx_t *ike, uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t spi_bytes[8];
    uint8_t seed[XW_KEM_MAX_SEED_BYTES];
    uint8_t pk[XW_KEM_MAX_PK_BYTES];
    uint8_t sa_body[64];
    uint8_t nat_src[20], nat_dst[20];
    size_t sa_body_len, sa_pl_len, ke_pl_len, ni_pl_len, nat_pl_len, frag_pl_len, int_pl_len, sig_pl_len, cookie_pl_len, pk_len, total, off;
    int emit_frag, emit_int, emit_sig, emit_cookie;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ike->role != ESP_IKE_ROLE_INITIATOR || ike->state != ESP_IKE_STATE_IDLE) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    emit_frag     = (ike->max_frag_size >= ESP_IKE_MIN_FRAG_SIZE);
    emit_int      = (ike->addke1 != ESP_IKE_KEM_NONE);
    emit_sig      = (ike->auth_method == ESP_IKE_AUTH_ED25519);
    emit_cookie   = (ike->init_cookie_len > 0u);
    pk_len        = ikev2_kem_pk_len(ike->kem);
    sa_body_len   = ikev2_build_sa_ike_body(sa_body, 1u, ike->aead, ike->kem, ike->addke1);
    cookie_pl_len = emit_cookie ? (IKE_PL_HDR_SIZE + 4u + ike->init_cookie_len) : 0u;
    sa_pl_len     = IKE_PL_HDR_SIZE + sa_body_len;
    ke_pl_len     = IKE_PL_HDR_SIZE + 4u + pk_len;
    ni_pl_len     = IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE;
    nat_pl_len    = ike->enable_natt ? (2u * (IKE_PL_HDR_SIZE + 4u + 20u)) : 0u;
    frag_pl_len   = emit_frag ? (IKE_PL_HDR_SIZE + 4u) : 0u;
    int_pl_len    = emit_int  ? (IKE_PL_HDR_SIZE + 4u) : 0u;
    sig_pl_len    = emit_sig  ? (IKE_PL_HDR_SIZE + 4u + 2u) : 0u;
    total         = ESP_IKE_HDR_SIZE + cookie_pl_len + sa_pl_len + ke_pl_len + ni_pl_len + nat_pl_len + frag_pl_len + int_pl_len + sig_pl_len;

    if (out_cap < total + (ike->enable_natt ? ESP_IKE_NATT_MARKER_SIZE : 0u)) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    if (ike->rng(ike->rng_ctx, spi_bytes, sizeof(spi_bytes)) != 0 ||
        ike->rng(ike->rng_ctx, ike->nonce_i, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, seed, ikev2_kem_keygen_seed_len(ike->kem)) != 0) {
        esp_secure_zero(seed, sizeof(seed));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    ike->spi_i = ikev2_load_be64(spi_bytes);
    if (ike->spi_i == 0u) {
        ike->spi_i = 1u;
    }
    ike->spi_r = 0u;

    ikev2_kem_keygen(ike->kem, pk, ike->kem_sk, seed);
    ike->kem_sk_len = ikev2_kem_sk_len(ike->kem);
    esp_secure_zero(seed, sizeof(seed));

    ikev2_write_ike_hdr(out_buf, ike->spi_i, 0u,
                  emit_cookie ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_SA,
                  (uint8_t)ESP_IKE_EXCH_SA_INIT, IKE_FLAG_INITIATOR,
                  0u, (uint32_t)total);

    off = ESP_IKE_HDR_SIZE;
    if (emit_cookie) {
        off += ikev2_write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_SA,
                                          IKE_PROTO_NONE, NULL, 0u,
                                          (uint16_t)ESP_IKE_NOTIFY_COOKIE,
                                          ike->init_cookie, ike->init_cookie_len);
    }
    off += ikev2_write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_KE, (uint16_t)sa_pl_len);
    memcpy(out_buf + off, sa_body, sa_body_len);
    off += sa_body_len;

    off += ikev2_write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONCE, (uint16_t)ke_pl_len);
    ikev2_store_be16(out_buf + off,      (uint16_t)ike->kem);
    ikev2_store_be16(out_buf + off + 2u, 0u);
    memcpy(out_buf + off + 4u, pk, pk_len);
    off += 4u + pk_len;

    off += ikev2_write_pl_hdr(out_buf + off,
                        (ike->enable_natt || emit_frag || emit_int || emit_sig)
                            ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                        (uint16_t)ni_pl_len);
    memcpy(out_buf + off, ike->nonce_i, ESP_IKE_NONCE_SIZE);
    off += ESP_IKE_NONCE_SIZE;

    if (ike->enable_natt) {
        ikev2_compute_nat_detection_hash(ike->spi_i, 0u, ike->local_ip, ike->local_port, nat_src);
        ikev2_compute_nat_detection_hash(ike->spi_i, 0u, ike->peer_ip,  ike->peer_port,  nat_dst);
        off += ikev2_write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                    IKE_PROTO_NONE, NULL, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP, nat_src, 20u);
        off += ikev2_write_notify_payload(out_buf + off,
                                    (emit_frag || emit_int || emit_sig)
                                        ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                    IKE_PROTO_NONE, NULL, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP, nat_dst, 20u);
    }
    if (emit_frag) {
        off += ikev2_write_notify_payload(out_buf + off,
                                   (emit_int || emit_sig)
                                       ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   IKE_PROTO_NONE, NULL, 0u,
                                   (uint16_t)ESP_IKE_NOTIFY_FRAGMENTATION_SUPPORTED, NULL, 0u);
    }
    if (emit_int) {
        off += ikev2_write_notify_payload(out_buf + off,
                                   emit_sig ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   IKE_PROTO_NONE, NULL, 0u,
                                   (uint16_t)ESP_IKE_NOTIFY_INTERMEDIATE_EXCH_SUPPORTED, NULL, 0u);
    }
    if (emit_sig) {
        /* RFC 7427 §4 + RFC 8420 §2: Hash Algorithm Identity (5) for Ed25519 */
        static const uint8_t SIG_HASH_IDENTITY[2] = { 0x00u, 0x05u };
        (void)ikev2_write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   IKE_PROTO_NONE, NULL, 0u,
                                   (uint16_t)ESP_IKE_NOTIFY_SIGNATURE_HASH_ALGORITHMS,
                                   SIG_HASH_IDENTITY, sizeof(SIG_HASH_IDENTITY));
    }

    /* Transcript AUTH hash covers raw IKEv2 message WITHOUT the 4-byte Non-ESP marker */
    if (ike->auth_method == ESP_IKE_AUTH_PSK) {
        ikev2_hmac_sha256_update(&ike->auth_i_hmac, out_buf, total);
    } else if (total <= sizeof(ike->init_msg_i)) {
        memcpy(ike->init_msg_i, out_buf, total);
        ike->init_msg_i_len = total;
    }

    *out_len = total;
    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_cache_tx_request(ike, out_buf, *out_len, 0u);
    ike->next_tx_msg_id = 1u;
    ike->next_rx_msg_id = 0u;
    ike->state          = ESP_IKE_STATE_INIT_SENT;
    return ESP_IKE_OK;
}

/* --------------------------------------------------------------------------
 * Exchange Handlers
 * -------------------------------------------------------------------------- */

static esp_ike_err_t handle_sa_init_req(esp_ike_ctx_t *ike,
                                        const uint8_t *in_buf, size_t in_len,
                                        uint64_t now_ns,
                                        uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t off = ESP_IKE_HDR_SIZE;
    uint8_t pl_type = in_buf[16];
    const uint8_t *peer_pk = NULL;
    size_t peer_pk_len = 0u;
    int got_sa = 0, got_ni = 0;

    uint8_t spi_bytes[8];
    uint8_t eseed[XW_KEM_MAX_ESEED_BYTES];
    uint8_t ct[XW_KEM_MAX_CT_BYTES];
    uint8_t ss[32];
    uint8_t sa_body[64];
    size_t sa_body_len, sa_pl_len, ke_pl_len, nr_pl_len, ct_len, total;
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    ike->spi_i = ikev2_load_be64(in_buf);
    if (ike->spi_i == 0u || ikev2_load_be64(in_buf + 8u) != 0u) {
        return ESP_IKE_ERR_BAD_SPI;
    }

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > in_len) {
            ikev2_emit_unencrypted_notify(ike, ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_INVALID_SYNTAX, NULL, 0u,
                                    out_buf, out_cap, out_len);
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = in_buf[off];
        pl_flags = in_buf[off + 1u];
        pl_len   = ikev2_load_be16(in_buf + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > in_len) {
            ikev2_emit_unencrypted_notify(ike, ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_INVALID_SYNTAX, NULL, 0u,
                                    out_buf, out_cap, out_len);
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = ikev2_parse_sa_body(in_buf + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_IKE, ike->aead, 1, 1, ike->kem, ike->addke1, 0u,
                                &ike->selected_proposal_num, NULL);
            if (err != ESP_IKE_OK) {
                ikev2_emit_unencrypted_notify(ike, ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                        (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN, NULL, 0u,
                                        out_buf, out_cap, out_len);
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u) {
                return ESP_IKE_ERR_MALFORMED;
            }
            if (ikev2_load_be16(in_buf + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
                uint8_t pref[2];
                ikev2_store_be16(pref, (uint16_t)ike->kem);
                ikev2_emit_unencrypted_notify(ike, ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                        (uint16_t)ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD, pref, 2u,
                                        out_buf, out_cap, out_len);
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_pk     = in_buf + off + IKE_PL_HDR_SIZE + 4u;
            peer_pk_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONCE) {
            if (pl_len != IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE) {
                return ESP_IKE_ERR_MALFORMED;
            }
            memcpy(ike->nonce_i, in_buf + off + IKE_PL_HDR_SIZE, ESP_IKE_NONCE_SIZE);
            got_ni = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            ikev2_parse_notify_body(ike, in_buf + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            ikev2_emit_unencrypted_notify(ike, ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD,
                                    &pl_type, 1u, out_buf, out_cap, out_len);
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_ni || peer_pk == NULL || peer_pk_len != ikev2_kem_pk_len(ike->kem)) {
        ikev2_emit_unencrypted_notify(ike, ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                (uint16_t)ESP_IKE_NOTIFY_INVALID_SYNTAX, NULL, 0u,
                                out_buf, out_cap, out_len);
        return ESP_IKE_ERR_MALFORMED;
    }

    ct_len      = ikev2_kem_ct_len(ike->kem);
    sa_body_len = ikev2_build_sa_ike_body(sa_body, ike->selected_proposal_num, ike->aead, ike->kem, ike->addke1);
    sa_pl_len   = IKE_PL_HDR_SIZE + sa_body_len;
    ke_pl_len   = IKE_PL_HDR_SIZE + 4u + ct_len;
    nr_pl_len   = IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE;
    total       = ESP_IKE_HDR_SIZE + sa_pl_len + ke_pl_len + nr_pl_len +
                  (ike->enable_natt ? (2u * (IKE_PL_HDR_SIZE + 4u + 20u)) : 0u) +
                  (ike->frag_negotiated ? (IKE_PL_HDR_SIZE + 4u) : 0u) +
                  (ike->intermediate_negotiated ? (IKE_PL_HDR_SIZE + 4u) : 0u);
    if (out_cap < total + (ike->enable_natt ? ESP_IKE_NATT_MARKER_SIZE : 0u)) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    if (ike->rng(ike->rng_ctx, spi_bytes, sizeof(spi_bytes)) != 0 ||
        ike->rng(ike->rng_ctx, ike->nonce_r, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, eseed, ikev2_kem_encaps_seed_len(ike->kem)) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    ike->spi_r = ikev2_load_be64(spi_bytes);
    if (ike->spi_r == 0u) {
        ike->spi_r = 1u;
    }

    if (ikev2_kem_encaps(ike->kem, ct, ss, peer_pk, eseed) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(ss, sizeof(ss));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(eseed, sizeof(eseed));

    if (ike->auth_method == ESP_IKE_AUTH_PSK) {
        ikev2_hmac_sha256_update(&ike->auth_i_hmac, in_buf, in_len);
    } else if (in_len <= sizeof(ike->init_msg_i)) {
        memcpy(ike->init_msg_i, in_buf, in_len);
        ike->init_msg_i_len = in_len;
    }

    ikev2_derive_ike_keys(ike, ss);
    esp_secure_zero(ss, sizeof(ss));

    ikev2_write_ike_hdr(out_buf, ike->spi_i, ike->spi_r, (uint8_t)ESP_IKE_PAYLOAD_SA,
                  (uint8_t)ESP_IKE_EXCH_SA_INIT, IKE_FLAG_RESPONSE,
                  0u, (uint32_t)total);

    off = ESP_IKE_HDR_SIZE;
    off += ikev2_write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_KE, (uint16_t)sa_pl_len);
    memcpy(out_buf + off, sa_body, sa_body_len);
    off += sa_body_len;

    off += ikev2_write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONCE, (uint16_t)ke_pl_len);
    ikev2_store_be16(out_buf + off,      (uint16_t)ike->kem);
    ikev2_store_be16(out_buf + off + 2u, 0u);
    memcpy(out_buf + off + 4u, ct, ct_len);
    off += 4u + ct_len;

    off += ikev2_write_pl_hdr(out_buf + off,
                        (ike->enable_natt || ike->frag_negotiated || ike->intermediate_negotiated)
                            ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                        (uint16_t)nr_pl_len);
    memcpy(out_buf + off, ike->nonce_r, ESP_IKE_NONCE_SIZE);
    off += ESP_IKE_NONCE_SIZE;

    if (ike->enable_natt) {
        uint8_t nat_src[20], nat_dst[20];
        ikev2_compute_nat_detection_hash(ike->spi_i, ike->spi_r, ike->local_ip, ike->local_port, nat_src);
        ikev2_compute_nat_detection_hash(ike->spi_i, ike->spi_r, ike->peer_ip,  ike->peer_port,  nat_dst);
        off += ikev2_write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                    IKE_PROTO_NONE, NULL, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP, nat_src, 20u);
        off += ikev2_write_notify_payload(out_buf + off,
                                    (ike->frag_negotiated || ike->intermediate_negotiated)
                                        ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                    IKE_PROTO_NONE, NULL, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP, nat_dst, 20u);
    }
    if (ike->frag_negotiated) {
        off += ikev2_write_notify_payload(out_buf + off,
                                   ike->intermediate_negotiated ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   IKE_PROTO_NONE, NULL, 0u,
                                   (uint16_t)ESP_IKE_NOTIFY_FRAGMENTATION_SUPPORTED, NULL, 0u);
    }
    if (ike->intermediate_negotiated) {
        (void)ikev2_write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   IKE_PROTO_NONE, NULL, 0u,
                                   (uint16_t)ESP_IKE_NOTIFY_INTERMEDIATE_EXCH_SUPPORTED, NULL, 0u);
    }

    if (ike->auth_method == ESP_IKE_AUTH_PSK) {
        ikev2_hmac_sha256_update(&ike->auth_r_hmac, out_buf, total);
    } else if (total <= sizeof(ike->init_msg_r)) {
        memcpy(ike->init_msg_r, out_buf, total);
        ike->init_msg_r_len = total;
    }

    ike->last_rx_ns     = now_ns;
    ike->next_rx_msg_id = 1u;
    ike->next_tx_msg_id = 1u;
    ike->state          = ESP_IKE_STATE_INIT_DONE;
    *out_len            = total;
    return ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
}

/* RFC 7427 + RFC 8410 ASN.1 AlgorithmIdentifier prefix for Ed25519 (OID 1.3.101.112) */
static const uint8_t RFC7427_ED25519_PREFIX[8] = {
    0x07u, 0x30u, 0x05u, 0x06u, 0x03u, 0x2Bu, 0x65u, 0x70u
};

static size_t ikev2_build_local_auth_data(const esp_ike_ctx_t *ike, int as_initiator,
                                          const uint8_t *id_body, size_t id_body_len,
                                          uint8_t *out_method, uint8_t out_data[72]) {
    uint8_t int_auth_blob[68];
    const uint8_t *int_auth = NULL;
    size_t int_auth_len = 0u;
    size_t ret;

    /* RFC 9242 §3.3.2: IntAuth = IntAuth_i1 (32B) | IntAuth_r1 (32B) | IKE_AUTH_MID (4B BE) */
    if (ike->intermediate_negotiated) {
        memcpy(int_auth_blob,       ike->int_auth_i, 32u);
        memcpy(int_auth_blob + 32u, ike->int_auth_r, 32u);
        ikev2_store_be32(int_auth_blob + 64u, 2u);
        int_auth     = int_auth_blob;
        int_auth_len = sizeof(int_auth_blob);
    }

    if (ike->auth_method == ESP_IKE_AUTH_PSK) {
        *out_method = IKE_AUTH_METHOD_PSK;
        ikev2_compute_psk_auth(as_initiator ? &ike->auth_i_hmac : &ike->auth_r_hmac,
                               as_initiator ? ike->nonce_r : ike->nonce_i,
                               as_initiator ? ike->sk_pi : ike->sk_pr,
                               id_body, id_body_len, int_auth, int_auth_len, out_data);
        ret = 32u;
    } else {
        uint8_t mac_id[32];
        const uint8_t *parts[4];
        size_t lens[4];
        ikev2_prf_hmac_sha256(as_initiator ? ike->sk_pi : ike->sk_pr, 32u,
                              id_body, id_body_len, mac_id);
        parts[0] = as_initiator ? ike->init_msg_i     : ike->init_msg_r;
        lens[0]  = as_initiator ? ike->init_msg_i_len : ike->init_msg_r_len;
        parts[1] = as_initiator ? ike->nonce_r        : ike->nonce_i;
        lens[1]  = ESP_IKE_NONCE_SIZE;
        parts[2] = mac_id;
        lens[2]  = 32u;
        parts[3] = int_auth;
        lens[3]  = int_auth_len;

        *out_method = IKE_AUTH_METHOD_DIGITAL_SIG;
        memcpy(out_data, RFC7427_ED25519_PREFIX, sizeof(RFC7427_ED25519_PREFIX));
        ikev2_ed25519_sign_parts(out_data + sizeof(RFC7427_ED25519_PREFIX),
                                 ike->local_ed25519_seed, ike->local_ed25519_pk,
                                 parts, lens, 4u);
        esp_secure_zero(mac_id, sizeof(mac_id));
        ret = sizeof(RFC7427_ED25519_PREFIX) + 64u;
    }
    esp_secure_zero(int_auth_blob, sizeof(int_auth_blob));
    return ret;
}

static int ikev2_verify_peer_auth_data(const esp_ike_ctx_t *ike, int peer_is_initiator,
                                       const uint8_t *id_body, size_t id_body_len,
                                       uint8_t peer_method,
                                       const uint8_t *peer_auth_data, size_t peer_auth_len) {
    uint8_t int_auth_blob[68];
    const uint8_t *int_auth = NULL;
    size_t int_auth_len = 0u;
    int ok = 0;

    if (ike->intermediate_negotiated) {
        memcpy(int_auth_blob,       ike->int_auth_i, 32u);
        memcpy(int_auth_blob + 32u, ike->int_auth_r, 32u);
        ikev2_store_be32(int_auth_blob + 64u, 2u);
        int_auth     = int_auth_blob;
        int_auth_len = sizeof(int_auth_blob);
    }

    if (ike->auth_method == ESP_IKE_AUTH_PSK) {
        uint8_t expected[32];
        if (peer_method == IKE_AUTH_METHOD_PSK && peer_auth_len == 32u) {
            ikev2_compute_psk_auth(peer_is_initiator ? &ike->auth_i_hmac : &ike->auth_r_hmac,
                                   peer_is_initiator ? ike->nonce_r : ike->nonce_i,
                                   peer_is_initiator ? ike->sk_pi : ike->sk_pr,
                                   id_body, id_body_len, int_auth, int_auth_len, expected);
            ok = esp_ct_memeq(peer_auth_data, expected, 32u);
            esp_secure_zero(expected, sizeof(expected));
        }
    } else {
        uint8_t mac_id[32];
        const uint8_t *parts[4];
        size_t lens[4];
        if (peer_method == IKE_AUTH_METHOD_DIGITAL_SIG &&
            peer_auth_len == sizeof(RFC7427_ED25519_PREFIX) + 64u &&
            esp_ct_memeq(peer_auth_data, RFC7427_ED25519_PREFIX, sizeof(RFC7427_ED25519_PREFIX))) {
            ikev2_prf_hmac_sha256(peer_is_initiator ? ike->sk_pi : ike->sk_pr, 32u,
                                  id_body, id_body_len, mac_id);
            parts[0] = peer_is_initiator ? ike->init_msg_i     : ike->init_msg_r;
            lens[0]  = peer_is_initiator ? ike->init_msg_i_len : ike->init_msg_r_len;
            parts[1] = peer_is_initiator ? ike->nonce_r        : ike->nonce_i;
            lens[1]  = ESP_IKE_NONCE_SIZE;
            parts[2] = mac_id;
            lens[2]  = 32u;
            parts[3] = int_auth;
            lens[3]  = int_auth_len;

            ok = ikev2_ed25519_verify_parts(peer_auth_data + sizeof(RFC7427_ED25519_PREFIX),
                                            ike->peer_ed25519_pk, parts, lens, 4u);
            esp_secure_zero(mac_id, sizeof(mac_id));
        }
    }
    esp_secure_zero(int_auth_blob, sizeof(int_auth_blob));
    return ok;
}

static esp_ike_err_t build_and_send_auth_req(esp_ike_ctx_t *ike, uint32_t auth_msg_id,
                                             uint64_t now_ns,
                                             uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t inner[512];
    uint8_t id_body[4u + ESP_IKE_MAX_ID_SIZE];
    uint8_t auth_data[72];
    uint8_t auth_method_wire = IKE_AUTH_METHOD_PSK;
    size_t auth_data_len;
    uint8_t sa_body[64];
    uint8_t tsi_body[24], tsr_body[24];
    size_t id_body_len, sa_body_len, tsi_len, tsr_len;
    size_t inner_off = 0u;
    esp_ike_err_t err;

    err = ikev2_generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        return err;
    }

    id_body[0] = (uint8_t)ike->id_type;
    id_body[1] = 0u;
    id_body[2] = 0u;
    id_body[3] = 0u;
    memcpy(id_body + 4u, ike->local_id, ike->local_id_len);
    id_body_len = 4u + ike->local_id_len;

    auth_data_len = ikev2_build_local_auth_data(ike, 1, id_body, id_body_len,
                                                &auth_method_wire, auth_data);

    sa_body_len = ikev2_build_sa_esp_body(sa_body, 1u, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 0, ike->kem);
    tsi_len     = ikev2_build_ts_body(tsi_body, &ike->local_ts);
    tsr_len     = ikev2_build_ts_body(tsr_body, &ike->remote_ts);

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_AUTH,
                              (uint16_t)(IKE_PL_HDR_SIZE + id_body_len));
    memcpy(inner + inner_off, id_body, id_body_len);
    inner_off += id_body_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off,
                              ike->request_virtual_ip ? (uint8_t)ESP_IKE_PAYLOAD_CP : (uint8_t)ESP_IKE_PAYLOAD_SA,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + auth_data_len));
    inner[inner_off + 0u] = auth_method_wire;
    inner[inner_off + 1u] = 0u;
    inner[inner_off + 2u] = 0u;
    inner[inner_off + 3u] = 0u;
    memcpy(inner + inner_off + 4u, auth_data, auth_data_len);
    inner_off += 4u + auth_data_len;

    if (ike->request_virtual_ip) {
        uint8_t cp_body[16];
        size_t cp_len = ikev2_build_cp_request_body(cp_body);
        inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_SA,
                                        (uint16_t)(IKE_PL_HDR_SIZE + cp_len));
        memcpy(inner + inner_off, cp_body, cp_len);
        inner_off += cp_len;
    }

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off,
                              ike->enable_mobike ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    if (ike->enable_mobike) {
        inner_off += ikev2_write_notify_payload(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                                IKE_PROTO_NONE, NULL, 0u,
                                                (uint16_t)ESP_IKE_NOTIFY_MOBIKE_SUPPORTED, NULL, 0u);
    }

    ikev2_clear_tx_pending(ike, now_ns);
    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_AUTH, IKE_FLAG_INITIATOR,
                           auth_msg_id, (uint8_t)ESP_IKE_PAYLOAD_IDI,
                           inner, inner_off, out_buf, out_cap, out_len);

    esp_secure_zero(inner, sizeof(inner));
    esp_secure_zero(auth_data, sizeof(auth_data));

    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_cache_tx_request(ike, out_buf, *out_len, now_ns);
    ike->next_tx_msg_id = auth_msg_id + 1u;
    ike->next_rx_msg_id = auth_msg_id;
    ike->state          = ESP_IKE_STATE_AUTH_SENT;
    return ESP_IKE_OK;
}

static esp_ike_err_t send_intermediate_req(esp_ike_ctx_t *ike, uint64_t now_ns,
                                           uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t seed[XW_KEM_MAX_SEED_BYTES];
    uint8_t pk[XW_KEM_MAX_PK_BYTES];
    uint8_t *inner = ike->scratch;
    size_t pk_len, inner_off = 0u;
    esp_ike_err_t err;

    if (ike->rng(ike->rng_ctx, seed, ikev2_kem_keygen_seed_len(ike->addke1)) != 0) {
        esp_secure_zero(seed, sizeof(seed));
        return ESP_IKE_ERR_RNG_FAILED;
    }
    pk_len = ikev2_kem_pk_len(ike->addke1);
    ikev2_kem_keygen(ike->addke1, pk, ike->kem_sk, seed);
    ike->kem_sk_len = ikev2_kem_sk_len(ike->addke1);
    esp_secure_zero(seed, sizeof(seed));

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                    (uint16_t)(IKE_PL_HDR_SIZE + 4u + pk_len));
    ikev2_store_be16(inner + inner_off,      (uint16_t)ike->addke1);
    ikev2_store_be16(inner + inner_off + 2u, 0u);
    memcpy(inner + inner_off + 4u, pk, pk_len);
    inner_off += 4u + pk_len;

    ikev2_compute_int_auth(ike->sk_pi, ike->spi_i, ike->spi_r, IKE_FLAG_INITIATOR,
                           (uint8_t)ESP_IKE_PAYLOAD_KE,
                           inner, inner_off, ike->int_auth_i);

    ikev2_clear_tx_pending(ike, now_ns);
    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INTERMEDIATE, IKE_FLAG_INITIATOR,
                                 1u, (uint8_t)ESP_IKE_PAYLOAD_KE,
                                 inner, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(ike->scratch));
    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_cache_tx_request(ike, out_buf, *out_len, now_ns);
    ike->next_tx_msg_id = 2u;
    ike->next_rx_msg_id = 1u;
    ike->state          = ESP_IKE_STATE_INTERMEDIATE_SENT;
    return ESP_IKE_OK;
}

static esp_ike_err_t handle_intermediate_req(esp_ike_ctx_t *ike,
                                             const uint8_t *in_buf, size_t in_len,
                                             uint64_t now_ns,
                                             uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t *plain = ike->scratch;
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;
    const uint8_t *peer_pk = NULL;
    size_t peer_pk_len = 0u;
    uint8_t eseed[XW_KEM_MAX_ESEED_BYTES];
    uint8_t ct[XW_KEM_MAX_CT_BYTES];
    uint8_t ss[32];
    size_t ct_len, inner_off = 0u;
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    err = ikev2_open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(ike->scratch), &plain_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    /* RFC 9242 §3.3.2: record IntAuth_i under SK_pi(0) over plaintext KE payload */
    ikev2_compute_int_auth(ike->sk_pi, ike->spi_i, ike->spi_r, IKE_FLAG_INITIATOR,
                           pl_type, plain, plain_len, ike->int_auth_i);

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = plain[off];
        pl_flags = plain[off + 1u];
        pl_len   = ikev2_load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }
        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                ikev2_load_be16(plain + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->addke1) {
                esp_secure_zero(plain, sizeof(ike->scratch));
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_pk     = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_pk_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }
        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (peer_pk == NULL || peer_pk_len != ikev2_kem_pk_len(ike->addke1)) {
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_MALFORMED;
    }
    if (ike->rng(ike->rng_ctx, eseed, ikev2_kem_encaps_seed_len(ike->addke1)) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_RNG_FAILED;
    }
    if (ikev2_kem_encaps(ike->addke1, ct, ss, peer_pk, eseed) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(ss, sizeof(ss));
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(eseed, sizeof(eseed));
    esp_secure_zero(plain, sizeof(ike->scratch));

    /* Build KEr(addke1) response protected under SK_er(0) BEFORE updating keys */
    ct_len = ikev2_kem_ct_len(ike->addke1);
    inner_off += ikev2_write_pl_hdr(plain + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                    (uint16_t)(IKE_PL_HDR_SIZE + 4u + ct_len));
    ikev2_store_be16(plain + inner_off,      (uint16_t)ike->addke1);
    ikev2_store_be16(plain + inner_off + 2u, 0u);
    memcpy(plain + inner_off + 4u, ct, ct_len);
    inner_off += 4u + ct_len;

    ikev2_compute_int_auth(ike->sk_pr, ike->spi_i, ike->spi_r, IKE_FLAG_RESPONSE,
                           (uint8_t)ESP_IKE_PAYLOAD_KE,
                           plain, inner_off, ike->int_auth_r);

    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INTERMEDIATE, IKE_FLAG_RESPONSE,
                                 1u, (uint8_t)ESP_IKE_PAYLOAD_KE,
                                 plain, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(plain, sizeof(ike->scratch));
    if (err != ESP_IKE_OK) {
        esp_secure_zero(ss, sizeof(ss));
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        esp_secure_zero(ss, sizeof(ss));
        return err;
    }

    /* Update IKE SA keys with ML-KEM-768 shared secret (RFC 9370 §2.2.2).
     * If response is fragmented (RFC 7383), defer key switch until the final SKF fragment
     * is encrypted under SK_er(0) in esp_ike_next_fragment(). */
    if (ike->tx_frag_next != 0u) {
        memcpy(ike->pending_int_ss, ss, 32u);
        ike->pending_int_key_update = 1u;
    } else {
        ikev2_update_ike_keys_intermediate(ike, ss);
    }
    esp_secure_zero(ss, sizeof(ss));

    ike->last_rx_ns     = now_ns;
    ike->next_rx_msg_id = 2u;
    ike->next_tx_msg_id = 2u;
    ike->state          = ESP_IKE_STATE_INTERMEDIATE_DONE;
    return ESP_IKE_OK;
}

static esp_ike_err_t handle_intermediate_resp(esp_ike_ctx_t *ike,
                                              const uint8_t *in_buf, size_t in_len,
                                              uint64_t now_ns,
                                              uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t *plain = ike->scratch;
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;
    const uint8_t *peer_ct = NULL;
    size_t peer_ct_len = 0u;
    uint8_t ss[32];
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    err = ikev2_open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(ike->scratch), &plain_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_compute_int_auth(ike->sk_pr, ike->spi_i, ike->spi_r, IKE_FLAG_RESPONSE,
                           pl_type, plain, plain_len, ike->int_auth_r);

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = plain[off];
        pl_flags = plain[off + 1u];
        pl_len   = ikev2_load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }
        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                ikev2_load_be16(plain + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->addke1) {
                esp_secure_zero(plain, sizeof(ike->scratch));
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_ct     = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_ct_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }
        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (peer_ct == NULL || peer_ct_len != ikev2_kem_ct_len(ike->addke1)) {
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_MALFORMED;
    }
    if (ikev2_kem_decaps(ike->addke1, ss, peer_ct, ike->kem_sk) != 0) {
        esp_secure_zero(ss, sizeof(ss));
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(ike->kem_sk, sizeof(ike->kem_sk));
    ike->kem_sk_len = 0u;
    esp_secure_zero(plain, sizeof(ike->scratch));

    ikev2_update_ike_keys_intermediate(ike, ss);
    esp_secure_zero(ss, sizeof(ss));

    return build_and_send_auth_req(ike, 2u, now_ns, out_buf, out_cap, out_len);
}

static esp_ike_err_t handle_sa_init_resp(esp_ike_ctx_t *ike,
                                         const uint8_t *in_buf, size_t in_len,
                                         uint64_t now_ns,
                                         uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t off = ESP_IKE_HDR_SIZE;
    uint8_t pl_type = in_buf[16];
    const uint8_t *peer_ct = NULL;
    size_t peer_ct_len = 0u;
    int got_sa = 0, got_nr = 0;
    uint8_t ss[32];
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ikev2_load_be64(in_buf) != ike->spi_i) {
        return ESP_IKE_ERR_BAD_SPI;
    }
    ike->spi_r = ikev2_load_be64(in_buf + 8u);

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > in_len) {
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = in_buf[off];
        pl_flags = in_buf[off + 1u];
        pl_len   = ikev2_load_be16(in_buf + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > in_len) {
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = ikev2_parse_sa_body(in_buf + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_IKE, ike->aead, 1, 1, ike->kem, ike->addke1, 0u,
                                &ike->selected_proposal_num, NULL);
            if (err != ESP_IKE_OK) {
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                ikev2_load_be16(in_buf + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_ct     = in_buf + off + IKE_PL_HDR_SIZE + 4u;
            peer_ct_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONCE) {
            if (pl_len != IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE) {
                return ESP_IKE_ERR_MALFORMED;
            }
            memcpy(ike->nonce_r, in_buf + off + IKE_PL_HDR_SIZE, ESP_IKE_NONCE_SIZE);
            got_nr = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            ikev2_parse_notify_body(ike, in_buf + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_nr || peer_ct == NULL || peer_ct_len != ikev2_kem_ct_len(ike->kem)) {
        /* RFC 7296 §2.6 COOKIE / §2.7 INVALID_KE_PAYLOAD auto-retry (up to 3 retries) */
        if (ike->init_retry_count < 3u &&
            ((ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_COOKIE && ike->init_cookie_len > 0u) ||
             (ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD &&
              ikev2_kem_is_supported((esp_ike_kem_t)ike->peer_preferred_kem)))) {
            if (ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD) {
                ike->kem = (esp_ike_kem_t)ike->peer_preferred_kem;
            }
            if (ike->auth_method == ESP_IKE_AUTH_PSK) {
                uint8_t auth_key[32];
                ikev2_prf_hmac_sha256(ike->psk, ike->psk_len,
                                      (const uint8_t *)IKE_KEY_PAD, IKE_KEY_PAD_LEN, auth_key);
                ikev2_hmac_sha256_init(&ike->auth_i_hmac, auth_key, sizeof(auth_key));
                ikev2_hmac_sha256_init(&ike->auth_r_hmac, auth_key, sizeof(auth_key));
                esp_secure_zero(auth_key, sizeof(auth_key));
            }
            ike->init_retry_count += 1u;
            ike->state = ESP_IKE_STATE_IDLE;
            ikev2_clear_tx_pending(ike, now_ns);
            return esp_ike_initiate(ike, out_buf, out_cap, out_len);
        }
        if (ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN ||
            ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD) {
            return ESP_IKE_ERR_UNSUPPORTED;
        }
        return ESP_IKE_ERR_MALFORMED;
    }

    ike->spi_r = ikev2_load_be64(in_buf + 8u);
    if (ike->spi_r == 0u) {
        return ESP_IKE_ERR_BAD_SPI;
    }

    if (ikev2_kem_decaps(ike->kem, ss, peer_ct, ike->kem_sk) != 0) {
        esp_secure_zero(ss, sizeof(ss));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(ike->kem_sk, sizeof(ike->kem_sk));
    ike->kem_sk_len = 0u;

    ikev2_derive_ike_keys(ike, ss);
    esp_secure_zero(ss, sizeof(ss));

    if (ike->auth_method == ESP_IKE_AUTH_PSK) {
        ikev2_hmac_sha256_update(&ike->auth_r_hmac, in_buf, in_len);
    } else if (in_len <= sizeof(ike->init_msg_r)) {
        memcpy(ike->init_msg_r, in_buf, in_len);
        ike->init_msg_r_len = in_len;
    }

    if (ike->addke1 != ESP_IKE_KEM_NONE && ike->intermediate_negotiated) {
        return send_intermediate_req(ike, now_ns, out_buf, out_cap, out_len);
    }
    return build_and_send_auth_req(ike, 1u, now_ns, out_buf, out_cap, out_len);
}

static esp_ike_err_t handle_auth_req(esp_ike_ctx_t *ike,
                                     const uint8_t *in_buf, size_t in_len,
                                     uint64_t now_ns,
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                     esp_ike_event_t *out_event) {
    uint8_t plain[512];
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;

    const uint8_t *idi_body = NULL;
    size_t idi_body_len = 0u;
    const uint8_t *peer_auth = NULL;
    size_t peer_auth_len = 0u;
    uint8_t peer_auth_method = 0u;
    uint32_t peer_spi = 0u;
    uint8_t child_prop_num = 1u;
    esp_ike_ts_t peer_tsi, peer_tsr, narrowed_tsi, narrowed_tsr;
    int got_sa = 0, got_tsi = 0, got_tsr = 0;

    uint8_t idr_body[4u + ESP_IKE_MAX_ID_SIZE];
    uint8_t auth_r[72];
    uint8_t auth_r_method = IKE_AUTH_METHOD_PSK;
    size_t auth_r_len;
    uint8_t sa_body[64], tsi_body[24], tsr_body[24];
    size_t idr_body_len, sa_body_len, tsi_len, tsr_len;
    uint8_t inner[512];
    size_t inner_off = 0u;
    uint32_t auth_msg_id = ike->intermediate_negotiated ? 2u : 1u;
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    err = ikev2_open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > plain_len) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = plain[off];
        pl_flags = plain[off + 1u];
        pl_len   = ikev2_load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_IDI) {
            if (pl_len < IKE_PL_HDR_SIZE + 5u) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            idi_body     = plain + off + IKE_PL_HDR_SIZE;
            idi_body_len = (size_t)pl_len - IKE_PL_HDR_SIZE;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_AUTH) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u + 32u) {
                esp_secure_zero(plain, sizeof(plain));
                ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                                      (uint16_t)ESP_IKE_NOTIFY_AUTHENTICATION_FAILED,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return ESP_IKE_ERR_AUTH_FAILED;
            }
            peer_auth_method = plain[off + IKE_PL_HDR_SIZE];
            peer_auth        = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_auth_len    = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = ikev2_parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_ESP, ike->aead, 0, 0, ike->kem, ESP_IKE_KEM_NONE,
                                ike->esp->enable_esn,
                                &child_prop_num, &peer_spi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                                      (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_CP) {
            ikev2_parse_cp_reply_body(ike, plain + off + IKE_PL_HDR_SIZE,
                                      (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSI) {
            err = ikev2_parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE, &peer_tsi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                                      (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return err;
            }
            got_tsi = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSR) {
            err = ikev2_parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE, &peer_tsr);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                                      (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return err;
            }
            got_tsr = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            ikev2_parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(plain));
            ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                                  (uint16_t)ESP_IKE_NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD,
                                  &pl_type, 1u, out_buf, out_cap, out_len);
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (idi_body == NULL || peer_auth == NULL || !got_sa || !got_tsi || !got_tsr ||
        peer_spi < ESP_MIN_VALID_SPI) {
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_MALFORMED;
    }

    if (idi_body_len != 4u + ike->peer_id_len ||
        !esp_ct_memeq(idi_body + 4u, ike->peer_id, ike->peer_id_len)) {
        esp_secure_zero(plain, sizeof(plain));
        ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                              (uint16_t)ESP_IKE_NOTIFY_AUTHENTICATION_FAILED,
                              NULL, 0u, out_buf, out_cap, out_len);
        return ESP_IKE_ERR_AUTH_FAILED;
    }

    if (!ikev2_verify_peer_auth_data(ike, 1, idi_body, idi_body_len,
                                     peer_auth_method, peer_auth, peer_auth_len)) {
        esp_secure_zero(plain, sizeof(plain));
        ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                              (uint16_t)ESP_IKE_NOTIFY_AUTHENTICATION_FAILED,
                              NULL, 0u, out_buf, out_cap, out_len);
        return ESP_IKE_ERR_AUTH_FAILED;
    }
    esp_secure_zero(plain, sizeof(plain));

    /* RFC 7296 §2.9 Traffic Selector Narrowing */
    if (esp_ike_ts_narrow(&peer_tsi, &ike->remote_ts, &narrowed_tsi) != ESP_IKE_OK ||
        esp_ike_ts_narrow(&peer_tsr, &ike->local_ts,  &narrowed_tsr) != ESP_IKE_OK) {
        ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id,
                              (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                              NULL, 0u, out_buf, out_cap, out_len);
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }
    ike->negotiated_tsi = narrowed_tsi;
    ike->negotiated_tsr = narrowed_tsr;

    ike->peer_child_spi = peer_spi;
    err = ikev2_generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_install_child_sas(ike, NULL, 0u, ike->nonce_i, ike->nonce_r, 0, 0, now_ns);
    if (err != ESP_IKE_OK) {
        return err;
    }

    idr_body[0] = (uint8_t)ike->id_type;
    idr_body[1] = 0u;
    idr_body[2] = 0u;
    idr_body[3] = 0u;
    memcpy(idr_body + 4u, ike->local_id, ike->local_id_len);
    idr_body_len = 4u + ike->local_id_len;

    auth_r_len = ikev2_build_local_auth_data(ike, 0, idr_body, idr_body_len,
                                             &auth_r_method, auth_r);

    sa_body_len = ikev2_build_sa_esp_body(sa_body, child_prop_num, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 0, ike->kem);
    tsi_len     = ikev2_build_ts_body(tsi_body, &ike->negotiated_tsi);
    tsr_len     = ikev2_build_ts_body(tsr_body, &ike->negotiated_tsr);

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_AUTH,
                              (uint16_t)(IKE_PL_HDR_SIZE + idr_body_len));
    memcpy(inner + inner_off, idr_body, idr_body_len);
    inner_off += idr_body_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_SA,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + auth_r_len));
    inner[inner_off + 0u] = auth_r_method;
    inner[inner_off + 1u] = 0u;
    inner[inner_off + 2u] = 0u;
    inner[inner_off + 3u] = 0u;
    memcpy(inner + inner_off + 4u, auth_r, auth_r_len);
    inner_off += 4u + auth_r_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off,
                              ike->mobike_negotiated ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    if (ike->mobike_negotiated) {
        inner_off += ikev2_write_notify_payload(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                                IKE_PROTO_NONE, NULL, 0u,
                                                (uint16_t)ESP_IKE_NOTIFY_MOBIKE_SUPPORTED, NULL, 0u);
    }

    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_AUTH, IKE_FLAG_RESPONSE,
                           auth_msg_id, (uint8_t)ESP_IKE_PAYLOAD_IDR,
                           inner, inner_off, out_buf, out_cap, out_len);

    esp_secure_zero(inner, sizeof(inner));
    esp_secure_zero(auth_r, sizeof(auth_r));
    esp_secure_zero(&ike->auth_i_hmac, sizeof(ike->auth_i_hmac));
    esp_secure_zero(&ike->auth_r_hmac, sizeof(ike->auth_r_hmac));
    esp_secure_zero(ike->init_msg_i, sizeof(ike->init_msg_i));
    esp_secure_zero(ike->init_msg_r, sizeof(ike->init_msg_r));
    ike->init_msg_i_len = 0u;
    ike->init_msg_r_len = 0u;

    if (err != ESP_IKE_OK) {
        return err;
    }

    ike->last_rx_ns     = now_ns;
    ike->last_nat_ka_ns = now_ns;
    ike->next_rx_msg_id = ike->intermediate_negotiated ? 3u : 2u;
    ike->next_tx_msg_id = ike->intermediate_negotiated ? 3u : 2u;
    ike->state          = ESP_IKE_STATE_ESTABLISHED;
    *out_event          = ESP_IKE_EVENT_SA_ESTABLISHED;
    return ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
}

static esp_ike_err_t handle_auth_resp(esp_ike_ctx_t *ike,
                                      const uint8_t *in_buf, size_t in_len,
                                      uint64_t now_ns,
                                      esp_ike_event_t *out_event) {
    uint8_t plain[512];
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;

    const uint8_t *idr_body = NULL;
    size_t idr_body_len = 0u;
    const uint8_t *peer_auth = NULL;
    size_t peer_auth_len = 0u;
    uint8_t peer_auth_method = 0u;
    uint32_t peer_spi = 0u;
    esp_ike_ts_t resp_tsi, resp_tsr, chk_tsi, chk_tsr;
    int got_sa = 0, got_tsi = 0, got_tsr = 0;

    esp_ike_err_t err;

    err = ikev2_open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > plain_len) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = plain[off];
        pl_flags = plain[off + 1u];
        pl_len   = ikev2_load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_IDR) {
            if (pl_len < IKE_PL_HDR_SIZE + 5u) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            idr_body     = plain + off + IKE_PL_HDR_SIZE;
            idr_body_len = (size_t)pl_len - IKE_PL_HDR_SIZE;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_AUTH) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u + 32u) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_AUTH_FAILED;
            }
            peer_auth_method = plain[off + IKE_PL_HDR_SIZE];
            peer_auth        = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_auth_len    = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = ikev2_parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_ESP, ike->aead, 0, 0, ike->kem, ESP_IKE_KEM_NONE,
                                ike->esp->enable_esn,
                                NULL, &peer_spi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_CP) {
            ikev2_parse_cp_reply_body(ike, plain + off + IKE_PL_HDR_SIZE,
                                      (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSI) {
            if (ikev2_parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &resp_tsi) != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_TS_UNACCEPTABLE;
            }
            got_tsi = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSR) {
            if (ikev2_parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &resp_tsr) != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_TS_UNACCEPTABLE;
            }
            got_tsr = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            ikev2_parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (idr_body == NULL || peer_auth == NULL || !got_sa || !got_tsi || !got_tsr ||
        peer_spi < ESP_MIN_VALID_SPI) {
        esp_secure_zero(plain, sizeof(plain));
        if (ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_AUTHENTICATION_FAILED) {
            return ESP_IKE_ERR_AUTH_FAILED;
        }
        if (ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE) {
            return ESP_IKE_ERR_TS_UNACCEPTABLE;
        }
        return ESP_IKE_ERR_MALFORMED;
    }

    if (idr_body_len != 4u + ike->peer_id_len ||
        !esp_ct_memeq(idr_body + 4u, ike->peer_id, ike->peer_id_len)) {
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_AUTH_FAILED;
    }

    if (!ikev2_verify_peer_auth_data(ike, 0, idr_body, idr_body_len,
                                     peer_auth_method, peer_auth, peer_auth_len)) {
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_AUTH_FAILED;
    }

    esp_secure_zero(plain, sizeof(plain));
    esp_secure_zero(&ike->auth_i_hmac, sizeof(ike->auth_i_hmac));
    esp_secure_zero(&ike->auth_r_hmac, sizeof(ike->auth_r_hmac));
    esp_secure_zero(ike->init_msg_i, sizeof(ike->init_msg_i));
    esp_secure_zero(ike->init_msg_r, sizeof(ike->init_msg_r));
    ike->init_msg_i_len = 0u;
    ike->init_msg_r_len = 0u;

    /* Verify Responder's narrowed TS is within our proposed policy */
    if (esp_ike_ts_narrow(&resp_tsi, &ike->local_ts,  &chk_tsi) != ESP_IKE_OK ||
        esp_ike_ts_narrow(&resp_tsr, &ike->remote_ts, &chk_tsr) != ESP_IKE_OK) {
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }
    ike->negotiated_tsi = chk_tsi;
    ike->negotiated_tsr = chk_tsr;

    ike->peer_child_spi = peer_spi;
    err = ikev2_install_child_sas(ike, NULL, 0u, ike->nonce_i, ike->nonce_r, 1, 0, now_ns);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_clear_tx_pending(ike, now_ns);
    ike->last_nat_ka_ns = now_ns;
    ike->next_rx_msg_id = ike->intermediate_negotiated ? 3u : 2u;
    ike->state          = ESP_IKE_STATE_ESTABLISHED;
    *out_event          = ESP_IKE_EVENT_SA_ESTABLISHED;
    return ESP_IKE_OK;
}

/* --------------------------------------------------------------------------
 * CREATE_CHILD_SA (RFC 7296 §1.3.3 PFS Rekeying + N(REKEY_SA))
 * -------------------------------------------------------------------------- */

esp_ike_err_t esp_ike_rekey_child_sa(esp_ike_ctx_t *ike,
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t seed[XW_KEM_MAX_SEED_BYTES];
    uint8_t pk[XW_KEM_MAX_PK_BYTES];
    uint8_t sa_body[64], tsi_body[24], tsr_body[24];
    uint8_t old_spi_be[4];
    uint8_t *inner = ike->scratch;
    size_t sa_body_len, tsi_len, tsr_len, pk_len;
    size_t inner_off = 0u;
    uint32_t old_local_spi;
    uint8_t flags;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ike->state != ESP_IKE_STATE_ESTABLISHED || ike->awaiting_reply) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    old_local_spi = ike->local_child_spi;
    ikev2_store_be32(old_spi_be, old_local_spi);

    err = ikev2_generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        return err;
    }

    if (ike->rng(ike->rng_ctx, ike->nonce_i, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, seed, ikev2_kem_keygen_seed_len(ike->kem)) != 0) {
        esp_secure_zero(seed, sizeof(seed));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    pk_len = ikev2_kem_pk_len(ike->kem);
    ikev2_kem_keygen(ike->kem, pk, ike->kem_sk, seed);
    ike->kem_sk_len = ikev2_kem_sk_len(ike->kem);
    esp_secure_zero(seed, sizeof(seed));

    sa_body_len = ikev2_build_sa_esp_body(sa_body, 1u, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 1, ike->kem);
    tsi_len     = ikev2_build_ts_body(tsi_body, &ike->negotiated_tsi);
    tsr_len     = ikev2_build_ts_body(tsr_body, &ike->negotiated_tsr);

    /* RFC 7296 §1.3.3: N(REKEY_SA) | SA | Ni | KEi | TSi | TSr */
    inner_off += ikev2_write_notify_payload(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_SA,
                                      IKE_PROTO_ESP, old_spi_be, 4u,
                                      (uint16_t)ESP_IKE_NOTIFY_REKEY_SA, NULL, 0u);

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONCE,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_KE,
                              (uint16_t)(IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE));
    memcpy(inner + inner_off, ike->nonce_i, ESP_IKE_NONCE_SIZE);
    inner_off += ESP_IKE_NONCE_SIZE;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + pk_len));
    ikev2_store_be16(inner + inner_off,      (uint16_t)ike->kem);
    ikev2_store_be16(inner + inner_off + 2u, 0u);
    memcpy(inner + inner_off + 4u, pk, pk_len);
    inner_off += 4u + pk_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    flags = (ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u;
    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, flags,
                           ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                           inner, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(ike->scratch));

    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_cache_tx_request(ike, out_buf, *out_len, 0u);
    ike->ike_rekey_pending = 0u;
    ike->state = ESP_IKE_STATE_REKEY_SENT;
    return ESP_IKE_OK;
}

/* RFC 7296 §2.18: CREATE_CHILD_SA IKE_SA rekey (rotates IKE SPIs & SK_* keys) */
esp_ike_err_t esp_ike_rekey_ike_sa(esp_ike_ctx_t *ike,
                                   uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t spi_bytes[8];
    uint8_t seed[XW_KEM_MAX_SEED_BYTES];
    uint8_t pk[XW_KEM_MAX_PK_BYTES];
    uint8_t sa_body[64];
    uint8_t *inner;
    size_t sa_body_len, pk_len;
    size_t inner_off = 0u;
    uint8_t flags;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ike->state != ESP_IKE_STATE_ESTABLISHED || ike->awaiting_reply) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (ike->rng(ike->rng_ctx, spi_bytes, sizeof(spi_bytes)) != 0 ||
        ike->rng(ike->rng_ctx, ike->nonce_i, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, seed, ikev2_kem_keygen_seed_len(ike->kem)) != 0) {
        esp_secure_zero(seed, sizeof(seed));
        return ESP_IKE_ERR_RNG_FAILED;
    }
    ike->new_ike_spi_i = ikev2_load_be64(spi_bytes);
    if (ike->new_ike_spi_i == 0u) {
        ike->new_ike_spi_i = 1u;
    }

    ikev2_kem_keygen(ike->kem, pk, ike->kem_sk, seed);
    ike->kem_sk_len = ikev2_kem_sk_len(ike->kem);
    esp_secure_zero(seed, sizeof(seed));

    pk_len      = ikev2_kem_pk_len(ike->kem);
    sa_body_len = ikev2_build_sa_ike_rekey_body(sa_body, 1u, ike->new_ike_spi_i,
                                                ike->aead, ike->kem);

    inner = ike->scratch;
    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONCE,
                                    (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_KE,
                                    (uint16_t)(IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE));
    memcpy(inner + inner_off, ike->nonce_i, ESP_IKE_NONCE_SIZE);
    inner_off += ESP_IKE_NONCE_SIZE;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                    (uint16_t)(IKE_PL_HDR_SIZE + 4u + pk_len));
    ikev2_store_be16(inner + inner_off,      (uint16_t)ike->kem);
    ikev2_store_be16(inner + inner_off + 2u, 0u);
    memcpy(inner + inner_off + 4u, pk, pk_len);
    inner_off += 4u + pk_len;

    flags = (ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u;
    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, flags,
                                 ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_SA,
                                 inner, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(ike->scratch));
    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_cache_tx_request(ike, out_buf, *out_len, 0u);
    ike->ike_rekey_pending = 1u;
    ike->state = ESP_IKE_STATE_REKEY_SENT;
    return ESP_IKE_OK;
}

static esp_ike_err_t handle_create_child_req(esp_ike_ctx_t *ike,
                                             const uint8_t *in_buf, size_t in_len,
                                             uint32_t msg_id, uint64_t now_ns,
                                             uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                             esp_ike_event_t *out_event) {
    uint8_t *plain = ike->scratch;
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;

    uint32_t peer_spi = 0u;
    uint64_t peer_ike_spi = 0u;
    int is_ike_rekey = 0;
    uint8_t prop_num = 1u;
    const uint8_t *peer_pk = NULL;
    size_t peer_pk_len = 0u;
    uint8_t peer_nonce[ESP_IKE_NONCE_SIZE];
    uint8_t local_nonce[ESP_IKE_NONCE_SIZE];
    esp_ike_ts_t req_tsi, req_tsr;
    int got_sa = 0, got_nonce = 0, got_tsi = 0, got_tsr = 0;

    uint8_t eseed[XW_KEM_MAX_ESEED_BYTES];
    uint8_t ct[XW_KEM_MAX_CT_BYTES];
    uint8_t ss[32];
    uint8_t sa_body[64], tsi_body[24], tsr_body[24];
    uint8_t *inner = ike->scratch;
    size_t sa_body_len, tsi_len, tsr_len, ct_len;
    size_t inner_off = 0u;
    uint8_t flags;
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    err = ikev2_open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(ike->scratch), &plain_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = plain[off];
        pl_flags = plain[off + 1u];
        pl_len   = ikev2_load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            if (ikev2_parse_sa_ike_rekey_body(plain + off + IKE_PL_HDR_SIZE,
                                              (size_t)pl_len - IKE_PL_HDR_SIZE,
                                              ike->aead, ike->kem,
                                              &prop_num, &peer_ike_spi) == ESP_IKE_OK) {
                is_ike_rekey = 1;
                got_sa = 1;
            } else {
                err = ikev2_parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                    (size_t)pl_len - IKE_PL_HDR_SIZE,
                                    IKE_PROTO_ESP, ike->aead, 0, 1, ike->kem, ESP_IKE_KEM_NONE,
                                    ike->esp->enable_esn,
                                    &prop_num, &peer_spi);
                if (err != ESP_IKE_OK) {
                    esp_secure_zero(plain, sizeof(ike->scratch));
                    ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                          (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN,
                                          NULL, 0u, out_buf, out_cap, out_len);
                    return err;
                }
                got_sa = 1;
            }
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONCE) {
            if (pl_len != IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE) {
                esp_secure_zero(plain, sizeof(ike->scratch));
                return ESP_IKE_ERR_MALFORMED;
            }
            memcpy(peer_nonce, plain + off + IKE_PL_HDR_SIZE, ESP_IKE_NONCE_SIZE);
            got_nonce = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                ikev2_load_be16(plain + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
                esp_secure_zero(plain, sizeof(ike->scratch));
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_pk     = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_pk_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_CP) {
            ikev2_parse_cp_reply_body(ike, plain + off + IKE_PL_HDR_SIZE,
                                      (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSI) {
            if (ikev2_parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &req_tsi) == ESP_IKE_OK) {
                got_tsi = 1;
            }
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSR) {
            if (ikev2_parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &req_tsr) == ESP_IKE_OK) {
                got_tsr = 1;
            }
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            ikev2_parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                  (uint16_t)ESP_IKE_NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD,
                                  &pl_type, 1u, out_buf, out_cap, out_len);
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_nonce ||
        (!is_ike_rekey && peer_spi < ESP_MIN_VALID_SPI) ||
        (is_ike_rekey && peer_ike_spi == 0u) ||
        peer_pk == NULL || peer_pk_len != ikev2_kem_pk_len(ike->kem)) {
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_MALFORMED;
    }

    if (is_ike_rekey) {
        uint8_t r_spi_bytes[8];
        uint64_t new_spi_r;
        if (ike->rng(ike->rng_ctx, r_spi_bytes, sizeof(r_spi_bytes)) != 0 ||
            ike->rng(ike->rng_ctx, local_nonce, ESP_IKE_NONCE_SIZE) != 0 ||
            ike->rng(ike->rng_ctx, eseed, ikev2_kem_encaps_seed_len(ike->kem)) != 0) {
            esp_secure_zero(eseed, sizeof(eseed));
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_RNG_FAILED;
        }
        new_spi_r = ikev2_load_be64(r_spi_bytes);
        if (new_spi_r == 0u) {
            new_spi_r = 2u;
        }
        if (ikev2_kem_encaps(ike->kem, ct, ss, peer_pk, eseed) != 0) {
            esp_secure_zero(eseed, sizeof(eseed));
            esp_secure_zero(ss, sizeof(ss));
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_CRYPTO;
        }
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(plain, sizeof(ike->scratch));

        ct_len      = ikev2_kem_ct_len(ike->kem);
        sa_body_len = ikev2_build_sa_ike_rekey_body(sa_body, prop_num, new_spi_r,
                                                    ike->aead, ike->kem);
        inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONCE,
                                        (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
        memcpy(inner + inner_off, sa_body, sa_body_len);
        inner_off += sa_body_len;

        inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_KE,
                                        (uint16_t)(IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE));
        memcpy(inner + inner_off, local_nonce, ESP_IKE_NONCE_SIZE);
        inner_off += ESP_IKE_NONCE_SIZE;

        inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                        (uint16_t)(IKE_PL_HDR_SIZE + 4u + ct_len));
        ikev2_store_be16(inner + inner_off,      (uint16_t)ike->kem);
        ikev2_store_be16(inner + inner_off + 2u, 0u);
        memcpy(inner + inner_off + 4u, ct, ct_len);
        inner_off += 4u + ct_len;

        flags = (uint8_t)(IKE_FLAG_RESPONSE |
                          ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
        err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, flags,
                                     msg_id, (uint8_t)ESP_IKE_PAYLOAD_SA,
                                     inner, inner_off, out_buf, out_cap, out_len);
        esp_secure_zero(inner, sizeof(ike->scratch));
        if (err != ESP_IKE_OK) {
            esp_secure_zero(ss, sizeof(ss));
            return err;
        }
        err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
        if (err != ESP_IKE_OK) {
            esp_secure_zero(ss, sizeof(ss));
            return err;
        }
        /* RFC 7296 §2.18: switch to new IKE SA keys & SPIs AFTER encrypting reply under old keys.
         * If response is fragmented (RFC 7383), defer switch until final SKF fragment is emitted
         * in esp_ike_next_fragment(). */
        if (ike->tx_frag_next != 0u) {
            memcpy(ike->pending_rekey_ss, ss, 32u);
            memcpy(ike->pending_rekey_ni, peer_nonce, ESP_IKE_NONCE_SIZE);
            memcpy(ike->pending_rekey_nr, local_nonce, ESP_IKE_NONCE_SIZE);
            ike->pending_rekey_spi_i      = peer_ike_spi;
            ike->pending_rekey_spi_r      = new_spi_r;
            ike->pending_ike_rekey_update = 1u;
        } else {
            ikev2_rekey_ike_keys(ike, ss, peer_nonce, local_nonce, peer_ike_spi, new_spi_r);
            ike->role = ESP_IKE_ROLE_RESPONDER;
        }
        esp_secure_zero(ss, sizeof(ss));
        ike->last_rx_ns      = now_ns;
        ike->ike_rekey_count += 1u;
        *out_event           = ESP_IKE_EVENT_IKE_REKEYED;
        return ESP_IKE_OK;
    }

    if (got_tsi && got_tsr) {
        esp_ike_ts_t n_tsi, n_tsr;
        if (esp_ike_ts_narrow(&req_tsi, &ike->remote_ts, &n_tsi) != ESP_IKE_OK ||
            esp_ike_ts_narrow(&req_tsr, &ike->local_ts,  &n_tsr) != ESP_IKE_OK) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                  (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                                  NULL, 0u, out_buf, out_cap, out_len);
            return ESP_IKE_ERR_TS_UNACCEPTABLE;
        }
        ike->negotiated_tsi = n_tsi;
        ike->negotiated_tsr = n_tsr;
    }

    if (ike->rng(ike->rng_ctx, local_nonce, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, eseed, ikev2_kem_encaps_seed_len(ike->kem)) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    if (ikev2_kem_encaps(ike->kem, ct, ss, peer_pk, eseed) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(ss, sizeof(ss));
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(eseed, sizeof(eseed));
    esp_secure_zero(plain, sizeof(ike->scratch));

    ike->peer_child_spi = peer_spi;
    err = ikev2_generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        esp_secure_zero(ss, sizeof(ss));
        return err;
    }

    err = ikev2_install_child_sas(ike, ss, sizeof(ss), peer_nonce, local_nonce, 0, 1, now_ns);
    esp_secure_zero(ss, sizeof(ss));
    if (err != ESP_IKE_OK) {
        return err;
    }

    ct_len      = ikev2_kem_ct_len(ike->kem);
    sa_body_len = ikev2_build_sa_esp_body(sa_body, prop_num, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 1, ike->kem);
    tsi_len     = ikev2_build_ts_body(tsi_body, &ike->negotiated_tsi);
    tsr_len     = ikev2_build_ts_body(tsr_body, &ike->negotiated_tsr);

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONCE,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_KE,
                              (uint16_t)(IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE));
    memcpy(inner + inner_off, local_nonce, ESP_IKE_NONCE_SIZE);
    inner_off += ESP_IKE_NONCE_SIZE;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + ct_len));
    ikev2_store_be16(inner + inner_off,      (uint16_t)ike->kem);
    ikev2_store_be16(inner + inner_off + 2u, 0u);
    memcpy(inner + inner_off + 4u, ct, ct_len);
    inner_off += 4u + ct_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += ikev2_write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    flags = (uint8_t)(IKE_FLAG_RESPONSE |
                      ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, flags,
                           msg_id, (uint8_t)ESP_IKE_PAYLOAD_SA,
                           inner, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(ike->scratch));

    if (err != ESP_IKE_OK) {
        return err;
    }

    ike->last_rx_ns     = now_ns;
    ike->next_rx_msg_id = msg_id + 1u;
    ike->rekey_count   += 1u;
    *out_event          = ESP_IKE_EVENT_CHILD_SA_REKEYED;
    return ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
}

static esp_ike_err_t handle_create_child_resp(esp_ike_ctx_t *ike,
                                              const uint8_t *in_buf, size_t in_len,
                                              uint64_t now_ns,
                                              esp_ike_event_t *out_event) {
    uint8_t *plain = ike->scratch;
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;

    uint32_t peer_spi = 0u;
    uint64_t peer_ike_spi = 0u;
    const uint8_t *peer_ct = NULL;
    size_t peer_ct_len = 0u;
    uint8_t peer_nonce[ESP_IKE_NONCE_SIZE];
    int got_sa = 0, got_nonce = 0;
    uint8_t ss[32];
    esp_ike_err_t err;

    err = ikev2_open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(ike->scratch), &plain_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = plain[off];
        pl_flags = plain[off + 1u];
        pl_len   = ikev2_load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            if (ike->ike_rekey_pending) {
                err = ikev2_parse_sa_ike_rekey_body(plain + off + IKE_PL_HDR_SIZE,
                                                    (size_t)pl_len - IKE_PL_HDR_SIZE,
                                                    ike->aead, ike->kem,
                                                    NULL, &peer_ike_spi);
            } else {
                err = ikev2_parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                    (size_t)pl_len - IKE_PL_HDR_SIZE,
                                    IKE_PROTO_ESP, ike->aead, 0, 1, ike->kem, ESP_IKE_KEM_NONE,
                                    ike->esp->enable_esn,
                                    NULL, &peer_spi);
            }
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(ike->scratch));
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONCE) {
            if (pl_len != IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE) {
                esp_secure_zero(plain, sizeof(ike->scratch));
                return ESP_IKE_ERR_MALFORMED;
            }
            memcpy(peer_nonce, plain + off + IKE_PL_HDR_SIZE, ESP_IKE_NONCE_SIZE);
            got_nonce = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                ikev2_load_be16(plain + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
                esp_secure_zero(plain, sizeof(ike->scratch));
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_ct     = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_ct_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            ikev2_parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if (pl_type != (uint8_t)ESP_IKE_PAYLOAD_TSI &&
                   pl_type != (uint8_t)ESP_IKE_PAYLOAD_TSR &&
                   (pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(ike->scratch));
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_nonce ||
        (!ike->ike_rekey_pending && peer_spi < ESP_MIN_VALID_SPI) ||
        (ike->ike_rekey_pending && peer_ike_spi == 0u) ||
        peer_ct == NULL || peer_ct_len != ikev2_kem_ct_len(ike->kem)) {
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_MALFORMED;
    }

    if (ikev2_kem_decaps(ike->kem, ss, peer_ct, ike->kem_sk) != 0) {
        esp_secure_zero(ss, sizeof(ss));
        esp_secure_zero(plain, sizeof(ike->scratch));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(ike->kem_sk, sizeof(ike->kem_sk));
    ike->kem_sk_len = 0u;
    esp_secure_zero(plain, sizeof(ike->scratch));

    if (ike->ike_rekey_pending) {
        ikev2_rekey_ike_keys(ike, ss, ike->nonce_i, peer_nonce, ike->new_ike_spi_i, peer_ike_spi);
        esp_secure_zero(ss, sizeof(ss));
        ikev2_clear_tx_pending(ike, now_ns);
        ike->role              = ESP_IKE_ROLE_INITIATOR;
        ike->ike_rekey_pending = 0u;
        ike->ike_rekey_count  += 1u;
        ike->state             = ESP_IKE_STATE_ESTABLISHED;
        *out_event             = ESP_IKE_EVENT_IKE_REKEYED;
        return ESP_IKE_OK;
    }

    ike->peer_child_spi = peer_spi;

    err = ikev2_install_child_sas(ike, ss, sizeof(ss), ike->nonce_i, peer_nonce, 1, 1, now_ns);
    esp_secure_zero(ss, sizeof(ss));
    if (err != ESP_IKE_OK) {
        return err;
    }

    ikev2_clear_tx_pending(ike, now_ns);
    ike->next_tx_msg_id += 1u;
    ike->rekey_count    += 1u;
    ike->state           = ESP_IKE_STATE_ESTABLISHED;
    *out_event           = ESP_IKE_EVENT_CHILD_SA_REKEYED;
    return ESP_IKE_OK;
}

/* --------------------------------------------------------------------------
 * INFORMATIONAL: DPD Liveness (RFC 7296 §2.4) & Delete / Teardown
 * -------------------------------------------------------------------------- */

esp_ike_err_t esp_ike_update_addresses(esp_ike_ctx_t *ike,
                                       uint32_t new_local_ip, uint16_t new_local_port,
                                       uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t inner[128];
    size_t inner_off = 0u;
    uint8_t flags;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ike->state != ESP_IKE_STATE_ESTABLISHED || !ike->mobike_negotiated || ike->awaiting_reply) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (ike->rng(ike->rng_ctx, ike->mobike_cookie2, sizeof(ike->mobike_cookie2)) != 0) {
        return ESP_IKE_ERR_RNG_FAILED;
    }
    ike->mobike_cookie2_valid = 1u;
    ike->rx_cookie2_valid     = 0u;

    ike->local_ip   = new_local_ip;
    ike->local_port = new_local_port;

    inner_off += ikev2_write_notify_payload(inner + inner_off,
                                            (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                            IKE_PROTO_NONE, NULL, 0u,
                                            (uint16_t)ESP_IKE_NOTIFY_UPDATE_SA_ADDRESSES, NULL, 0u);
    inner_off += ikev2_write_notify_payload(inner + inner_off,
                                            ike->enable_natt ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                            IKE_PROTO_NONE, NULL, 0u,
                                            (uint16_t)ESP_IKE_NOTIFY_COOKIE2,
                                            ike->mobike_cookie2, sizeof(ike->mobike_cookie2));
    if (ike->enable_natt) {
        uint8_t nat_src[20], nat_dst[20];
        ikev2_compute_nat_detection_hash(ike->spi_i, ike->spi_r, ike->local_ip, ike->local_port, nat_src);
        ikev2_compute_nat_detection_hash(ike->spi_i, ike->spi_r, ike->peer_ip,  ike->peer_port,  nat_dst);
        inner_off += ikev2_write_notify_payload(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                                IKE_PROTO_NONE, NULL, 0u,
                                                (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP, nat_src, 20u);
        inner_off += ikev2_write_notify_payload(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                                IKE_PROTO_NONE, NULL, 0u,
                                                (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP, nat_dst, 20u);
    }

    flags = (ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u;
    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                 ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                 inner, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(inner));
    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    ike->mobike_pending = 1u;
    ike->mobike_msg_id  = ike->next_tx_msg_id;
    ikev2_cache_tx_request(ike, out_buf, *out_len, 0u);
    return ESP_IKE_OK;
}

esp_ike_err_t esp_ike_close(esp_ike_ctx_t *ike,
                            uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t inner[16];
    uint8_t flags;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ike->state != ESP_IKE_STATE_ESTABLISHED && ike->state != ESP_IKE_STATE_REKEY_SENT) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    ikev2_write_pl_hdr(inner, (uint8_t)ESP_IKE_PAYLOAD_NONE, (uint16_t)(IKE_PL_HDR_SIZE + 4u));
    inner[4] = IKE_PROTO_IKE;
    inner[5] = 0u;
    ikev2_store_be16(inner + 6u, 0u);

    flags = (ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u;
    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                           ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_DELETE,
                           inner, IKE_PL_HDR_SIZE + 4u, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(inner));

    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    if (ike->esp != NULL) {
        esp_context_wipe(ike->esp);
    }
    esp_ike_wipe(ike);
    return ESP_IKE_OK;
}

static esp_ike_err_t handle_informational(esp_ike_ctx_t *ike,
                                          const uint8_t *in_buf, size_t in_len,
                                          int is_resp, uint32_t msg_id, uint64_t now_ns,
                                          uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                          esp_ike_event_t *out_event) {
    uint8_t plain[256];
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    esp_ike_err_t err;

    if (!is_resp && msg_id < ike->next_rx_msg_id) {
        return ESP_IKE_ERR_BAD_MSG_ID;
    }

    err = ikev2_open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
    if (err != ESP_IKE_OK) {
        esp_secure_zero(plain, sizeof(plain));
        return err;
    }

    /* RFC 4555 §3.5 MOBIKE UPDATE_SA_ADDRESSES response (empty or with COOKIE2 / NAT_DETECTION_* notifies) */
    if (is_resp && ike->mobike_pending && msg_id == ike->mobike_msg_id) {
        size_t off = 0u;
        uint8_t cur = pl_type;
        ike->rx_cookie2_valid = 0u;
        while (cur != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
            uint8_t next_pl;
            uint16_t pl_len;
            if (off + IKE_PL_HDR_SIZE > plain_len) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            next_pl = plain[off];
            pl_len  = ikev2_load_be16(plain + off + 2u);
            if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            if (cur == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
                ikev2_parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE,
                                        (size_t)pl_len - IKE_PL_HDR_SIZE);
                if (ike->last_notify_type < 16384u) {
                    esp_secure_zero(plain, sizeof(plain));
                    return ESP_IKE_ERR_UNSUPPORTED;
                }
            }
            off += (size_t)pl_len;
            cur = next_pl;
        }
        esp_secure_zero(plain, sizeof(plain));
        /* RFC 4555 §3.10: if peer echoed COOKIE2, verify constant-time match */
        if (ike->mobike_cookie2_valid && ike->rx_cookie2_valid &&
            !esp_ct_memeq(ike->rx_cookie2, ike->mobike_cookie2, sizeof(ike->mobike_cookie2))) {
            return ESP_IKE_ERR_AUTH_FAILED;
        }
        ike->mobike_cookie2_valid = 0u;
        ike->rx_cookie2_valid     = 0u;
        ikev2_clear_tx_pending(ike, now_ns);
        ike->next_tx_msg_id += 1u;
        *out_event = ESP_IKE_EVENT_MOBIKE_UPDATED;
        return ESP_IKE_OK;
    }

    /* RFC 7296 §2.4 Dead Peer Detection: empty encrypted INFORMATIONAL */
    if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONE && plain_len == 0u) {
        esp_secure_zero(plain, sizeof(plain));
        if (is_resp) {
            if (!ike->dpd_pending || msg_id != ike->dpd_msg_id) {
                return ESP_IKE_ERR_BAD_MSG_ID;
            }
            ikev2_clear_tx_pending(ike, now_ns);
            ike->next_tx_msg_id += 1u;
            *out_event = ESP_IKE_EVENT_DPD_OK;
            return ESP_IKE_OK;
        }
        /* Inbound DPD probe request: send empty encrypted INFORMATIONAL response */
        if (out_buf != NULL && out_len != NULL) {
            uint8_t flags = (uint8_t)(IKE_FLAG_RESPONSE |
                                      ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
            err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                   msg_id, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   NULL, 0u, out_buf, out_cap, out_len);
            if (err != ESP_IKE_OK) {
                return err;
            }
            err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
            if (err != ESP_IKE_OK) {
                return err;
            }
        }
        ike->last_rx_ns = now_ns;
        if (msg_id >= ike->next_rx_msg_id) {
            ike->next_rx_msg_id = msg_id + 1u;
        }
        return ESP_IKE_OK;
    }

    /* RFC 4555 MOBIKE UPDATE_SA_ADDRESSES inbound request */
    if (!is_resp && pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY && ike->mobike_negotiated) {
        size_t off = 0u;
        int got_update_sa = 0;
        ike->rx_cookie2_valid = 0u;
        while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
            uint8_t next_pl;
            uint16_t pl_len;
            if (off + IKE_PL_HDR_SIZE > plain_len) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            next_pl = plain[off];
            pl_len  = ikev2_load_be16(plain + off + 2u);
            if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
                ikev2_parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE,
                                        (size_t)pl_len - IKE_PL_HDR_SIZE);
                if (ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_UPDATE_SA_ADDRESSES) {
                    got_update_sa = 1;
                }
            }
            off += (size_t)pl_len;
            pl_type = next_pl;
        }
        esp_secure_zero(plain, sizeof(plain));
        if (got_update_sa) {
            if (out_buf != NULL && out_len != NULL) {
                uint8_t flags = (uint8_t)(IKE_FLAG_RESPONSE |
                                          ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
                if (ike->rx_cookie2_valid) {
                    uint8_t c2_inner[32];
                    size_t c2_len = ikev2_write_notify_payload(c2_inner, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                                               IKE_PROTO_NONE, NULL, 0u,
                                                               (uint16_t)ESP_IKE_NOTIFY_COOKIE2,
                                                               ike->rx_cookie2, sizeof(ike->rx_cookie2));
                    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                                 msg_id, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                                 c2_inner, c2_len, out_buf, out_cap, out_len);
                } else {
                    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                                 msg_id, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                                 NULL, 0u, out_buf, out_cap, out_len);
                }
                if (err != ESP_IKE_OK) {
                    return err;
                }
                err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
                if (err != ESP_IKE_OK) {
                    return err;
                }
            }
            ike->rx_cookie2_valid = 0u;
            ike->last_rx_ns = now_ns;
            if (msg_id >= ike->next_rx_msg_id) {
                ike->next_rx_msg_id = msg_id + 1u;
            }
            *out_event = ESP_IKE_EVENT_MOBIKE_UPDATED;
            return ESP_IKE_OK;
        }
        return ESP_IKE_ERR_UNSUPPORTED;
    }

    if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_DELETE) {
        uint8_t del_proto;
        if (plain_len < 8u) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_MALFORMED;
        }
        del_proto = plain[4];
        esp_secure_zero(plain, sizeof(plain));
        if (del_proto == IKE_PROTO_IKE) {
            if (ike->esp != NULL) {
                esp_context_wipe(ike->esp);
            }
            esp_ike_wipe(ike);
            *out_event = ESP_IKE_EVENT_CLOSED;
            return ESP_IKE_OK;
        }
        if (del_proto == IKE_PROTO_ESP) {
            if (!is_resp) {
                if (out_buf != NULL && out_len != NULL) {
                    uint8_t flags = (uint8_t)(IKE_FLAG_RESPONSE |
                                              ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
                    err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                                 msg_id, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                                 NULL, 0u, out_buf, out_cap, out_len);
                    if (err != ESP_IKE_OK) {
                        return err;
                    }
                    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
                    if (err != ESP_IKE_OK) {
                        return err;
                    }
                }
                ike->last_rx_ns     = now_ns;
                ike->next_rx_msg_id = msg_id + 1u;
            }
            return ESP_IKE_OK;
        }
        return ESP_IKE_ERR_UNSUPPORTED;
    }

    esp_secure_zero(plain, sizeof(plain));
    return ESP_IKE_ERR_UNSUPPORTED;
}

/* --------------------------------------------------------------------------
 * Sans-IO Poll: Retransmission Backoff (RFC 7296 §2.1) & DPD (RFC 7296 §2.4)
 * -------------------------------------------------------------------------- */

esp_ike_err_t esp_ike_poll(esp_ike_ctx_t *ike, uint64_t now_ns,
                           uint64_t *out_next_deadline_ns,
                           uint8_t *out_buf, size_t out_cap, size_t *out_len,
                           esp_ike_event_t *out_event) {
    if (ike == NULL || out_len == NULL || out_event == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    *out_len   = 0u;
    *out_event = ESP_IKE_EVENT_NONE;
    if (out_next_deadline_ns != NULL) {
        *out_next_deadline_ns = UINT64_MAX;
    }

    if (ike->state == ESP_IKE_STATE_UNINITIALIZED ||
        ike->state == ESP_IKE_STATE_IDLE ||
        ike->state == ESP_IKE_STATE_CLOSED) {
        return ESP_IKE_OK;
    }

    /* 1. Active retransmission timer for any in-flight request */
    if (ike->awaiting_reply && ike->retransmit_base_ns > 0u) {
        if (ike->next_retransmit_ns == 0u) {
            ike->last_tx_ns         = now_ns;
            ike->next_retransmit_ns = now_ns + ike->retransmit_base_ns;
        }

        if (now_ns >= ike->next_retransmit_ns) {
            if (ike->retransmit_count >= ike->max_retransmits) {
                if (ike->esp != NULL) {
                    esp_context_wipe(ike->esp);
                }
                esp_ike_wipe(ike);
                *out_event = ESP_IKE_EVENT_PEER_DEAD;
                return ESP_IKE_OK;
            }
            if (ike->tx_req_fragmented && ike->tx_frag_total > 1u) {
                esp_ike_err_t rerr = ikev2_retransmit_frag1(ike, out_buf, out_cap, out_len);
                if (rerr != ESP_IKE_OK) {
                    return rerr;
                }
            } else {
                if (out_buf == NULL || out_cap < ike->last_tx_len) {
                    return ESP_IKE_ERR_BUFFER_TOO_SMALL;
                }
                memcpy(out_buf, ike->last_tx_buf, ike->last_tx_len);
                *out_len = ike->last_tx_len;
            }
            ike->retransmit_count = (uint8_t)(ike->retransmit_count + 1u);
            ike->last_tx_ns = now_ns;
            {
                uint8_t shift = (ike->retransmit_count < 6u) ? ike->retransmit_count : 6u;
                ike->next_retransmit_ns = now_ns + (ike->retransmit_base_ns << shift);
            }
            *out_event = ESP_IKE_EVENT_RETRANSMIT;
        }

        if (out_next_deadline_ns != NULL) {
            *out_next_deadline_ns = ike->next_retransmit_ns;
        }
        return ESP_IKE_OK;
    }

    /* 2. Idle DPD liveness probe when established */
    if (ike->state == ESP_IKE_STATE_ESTABLISHED && ike->dpd_interval_ns > 0u) {
        uint64_t dpd_due = ike->last_rx_ns + ike->dpd_interval_ns;
        if (now_ns >= dpd_due) {
            uint8_t flags = (ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u;
            esp_ike_err_t err;
            if (out_buf == NULL) {
                return ESP_IKE_ERR_BUFFER_TOO_SMALL;
            }
            err = ikev2_build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                   ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   NULL, 0u, out_buf, out_cap, out_len);
            if (err != ESP_IKE_OK) {
                return err;
            }
            err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
            if (err != ESP_IKE_OK) {
                return err;
            }
            ike->dpd_pending    = 1u;
            ike->dpd_msg_id     = ike->next_tx_msg_id;
            ike->last_nat_ka_ns = now_ns;
            ikev2_cache_tx_request(ike, out_buf, *out_len, now_ns);
            *out_event = ESP_IKE_EVENT_DPD_SENT;
            if (out_next_deadline_ns != NULL && ike->next_retransmit_ns > 0u) {
                *out_next_deadline_ns = ike->next_retransmit_ns;
            }
            return ESP_IKE_OK;
        }
        if (out_next_deadline_ns != NULL && dpd_due < *out_next_deadline_ns) {
            *out_next_deadline_ns = dpd_due;
        }
    }

    /* 3. RFC 3948 §2.3 NAT-T 1-byte 0xFF keepalive when established */
    if (ike->state == ESP_IKE_STATE_ESTABLISHED &&
        ike->enable_natt &&
        ike->nat_keepalive_interval_ns > 0u) {
        uint64_t ka_due = ike->last_nat_ka_ns + ike->nat_keepalive_interval_ns;
        if (now_ns >= ka_due) {
            if (out_buf == NULL || out_cap < 1u) {
                return ESP_IKE_ERR_BUFFER_TOO_SMALL;
            }
            out_buf[0]          = ESP_IKE_NAT_KEEPALIVE_BYTE;
            *out_len            = 1u;
            ike->last_nat_ka_ns = now_ns;
            *out_event          = ESP_IKE_EVENT_NAT_KEEPALIVE;
            ka_due              = now_ns + ike->nat_keepalive_interval_ns;
        }
        if (out_next_deadline_ns != NULL && ka_due < *out_next_deadline_ns) {
            *out_next_deadline_ns = ka_due;
        }
    }

    return ESP_IKE_OK;
}

/* --------------------------------------------------------------------------
 * RFC 7296 §2.1 Responder Last-Response Cache (Retransmit on Lost Reply)
 * -------------------------------------------------------------------------- */

static void ikev2_cache_tx_response(esp_ike_ctx_t *ike, uint8_t exch, uint32_t msg_id,
                                    const uint8_t *buf, size_t len, uint8_t fragmented) {
    ike->last_resp_valid      = 0u;
    ike->last_resp_fragmented = 0u;
    ike->last_resp_len        = 0u;
    if (fragmented) {
        ike->last_resp_valid      = 1u;
        ike->last_resp_exch       = exch;
        ike->last_resp_msg_id     = msg_id;
        ike->last_resp_fragmented = 1u;
    } else if (buf != NULL && len > 0u && len <= sizeof(ike->last_resp_buf)) {
        memcpy(ike->last_resp_buf, buf, len);
        ike->last_resp_valid  = 1u;
        ike->last_resp_exch   = exch;
        ike->last_resp_msg_id = msg_id;
        ike->last_resp_len    = len;
    }
}

static esp_ike_err_t ikev2_replay_cached_response(esp_ike_ctx_t *ike,
                                                  const uint8_t *in_buf, size_t in_len,
                                                  int verify_sk,
                                                  uint8_t *out_buf, size_t out_cap,
                                                  size_t *out_len) {
    if (verify_sk) {
        uint8_t dummy_pl = 0u;
        size_t dummy_len = 0u;
        esp_ike_err_t verr = ikev2_open_sk_message(ike, in_buf, in_len, &dummy_pl,
                                                   ike->scratch, sizeof(ike->scratch), &dummy_len);
        esp_secure_zero(ike->scratch, dummy_len);
        if (verr != ESP_IKE_OK) {
            return verr;
        }
    }
    if (ike->last_resp_fragmented && ike->tx_frag_total > 1u &&
        ike->tx_frag_msg_id == ike->last_resp_msg_id) {
        return ikev2_retransmit_frag1(ike, out_buf, out_cap, out_len);
    }
    if (out_buf == NULL || out_cap < ike->last_resp_len) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_buf, ike->last_resp_buf, ike->last_resp_len);
    *out_len = ike->last_resp_len;
    return ESP_IKE_OK;
}

/* --------------------------------------------------------------------------
 * Top-Level Inbound Dispatch
 * -------------------------------------------------------------------------- */

esp_ike_err_t esp_ike_recv(esp_ike_ctx_t *ike,
                           const uint8_t *in_buf, size_t in_len,
                           uint64_t now_ns,
                           uint8_t *out_buf, size_t out_cap, size_t *out_len,
                           esp_ike_event_t *out_event) {
    uint8_t version, exch, flags;
    uint32_t msg_id, wire_len;
    int is_resp;

    if (ike == NULL || in_buf == NULL || out_len == NULL || out_event == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    *out_len   = 0u;
    *out_event = ESP_IKE_EVENT_NONE;

    /* RFC 3948 §2.3 1-byte 0xFF NAT keepalive */
    if (in_len == 1u && in_buf[0] == ESP_IKE_NAT_KEEPALIVE_BYTE) {
        ike->last_rx_ns = now_ns;
        *out_event      = ESP_IKE_EVENT_NAT_KEEPALIVE;
        return ESP_IKE_OK;
    }

    /* RFC 3948 §2.2 strip 4-byte 0x00000000 Non-ESP Marker if present */
    if (in_len >= ESP_IKE_NATT_MARKER_SIZE &&
        in_buf[0] == 0u && in_buf[1] == 0u && in_buf[2] == 0u && in_buf[3] == 0u) {
        in_buf += ESP_IKE_NATT_MARKER_SIZE;
        in_len -= ESP_IKE_NATT_MARKER_SIZE;
    }

    if (in_len < ESP_IKE_HDR_SIZE) {
        return ESP_IKE_ERR_MALFORMED;
    }

    version  = in_buf[17];
    exch     = in_buf[18];
    flags    = in_buf[19];
    msg_id   = ikev2_load_be32(in_buf + 20u);
    wire_len = ikev2_load_be32(in_buf + 24u);
    is_resp  = (flags & IKE_FLAG_RESPONSE) != 0u;

    if (version != ESP_IKE_VERSION || (size_t)wire_len != in_len) {
        return ESP_IKE_ERR_MALFORMED;
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_SA_INIT) {
        if (msg_id != 0u) {
            return ESP_IKE_ERR_BAD_MSG_ID;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER && ike->state == ESP_IKE_STATE_IDLE) {
            esp_ike_err_t rerr = handle_sa_init_req(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len);
            if (rerr == ESP_IKE_OK && *out_len > 0u) {
                ikev2_cache_tx_response(ike, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u, out_buf, *out_len, 0u);
            }
            return rerr;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER &&
            ike->state == ESP_IKE_STATE_INIT_DONE &&
            ike->last_resp_valid &&
            ike->last_resp_exch == (uint8_t)ESP_IKE_EXCH_SA_INIT &&
            ike->last_resp_msg_id == 0u &&
            ikev2_load_be64(in_buf) == ike->spi_i) {
            ike->last_rx_ns = now_ns;
            return ikev2_replay_cached_response(ike, in_buf, in_len, 0, out_buf, out_cap, out_len);
        }
        if (is_resp && ike->role == ESP_IKE_ROLE_INITIATOR && ike->state == ESP_IKE_STATE_INIT_SENT) {
            return handle_sa_init_resp(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len);
        }
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (ikev2_load_be64(in_buf) != ike->spi_i || ikev2_load_be64(in_buf + 8u) != ike->spi_r) {
        return ESP_IKE_ERR_BAD_SPI;
    }

    /* RFC 7383 Encrypted Fragment (SKF, payload type 53) reassembly */
    if (in_buf[16] == (uint8_t)ESP_IKE_PAYLOAD_SKF) {
        int complete = 0;
        esp_ike_err_t ferr;
        if (!ike->frag_negotiated) {
            return ESP_IKE_ERR_UNSUPPORTED;
        }
        ferr = ikev2_open_skf_fragment(ike, in_buf, in_len, exch, msg_id, &complete);
        if (ferr != ESP_IKE_OK) {
            return ferr;
        }
        if (!complete) {
            ike->last_rx_ns = now_ns;
            *out_event      = ESP_IKE_EVENT_FRAGMENT_RECV;
            return ESP_IKE_OK;
        }
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_INTERMEDIATE) {
        if (msg_id != 1u || !ike->intermediate_negotiated) {
            return ESP_IKE_ERR_BAD_MSG_ID;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER && ike->state == ESP_IKE_STATE_INIT_DONE) {
            esp_ike_err_t rerr = handle_intermediate_req(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len);
            if (rerr == ESP_IKE_OK && *out_len > 0u) {
                uint8_t is_frag = (ike->tx_frag_total > 1u && ike->tx_frag_msg_id == 1u) ? 1u : 0u;
                ikev2_cache_tx_response(ike, (uint8_t)ESP_IKE_EXCH_INTERMEDIATE, 1u, out_buf, *out_len, is_frag);
            }
            return rerr;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER &&
            ike->state == ESP_IKE_STATE_INTERMEDIATE_DONE &&
            ike->last_resp_valid &&
            ike->last_resp_exch == (uint8_t)ESP_IKE_EXCH_INTERMEDIATE &&
            ike->last_resp_msg_id == 1u) {
            ike->last_rx_ns = now_ns;
            return ikev2_replay_cached_response(ike, in_buf, in_len, 0, out_buf, out_cap, out_len);
        }
        if (is_resp && ike->role == ESP_IKE_ROLE_INITIATOR && ike->state == ESP_IKE_STATE_INTERMEDIATE_SENT) {
            return handle_intermediate_resp(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len);
        }
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_AUTH) {
        uint32_t auth_msg_id = ike->intermediate_negotiated ? 2u : 1u;
        esp_ike_state_t expected_r_state = ike->intermediate_negotiated
                                               ? ESP_IKE_STATE_INTERMEDIATE_DONE
                                               : ESP_IKE_STATE_INIT_DONE;
        if (msg_id != auth_msg_id) {
            return ESP_IKE_ERR_BAD_MSG_ID;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER && ike->state == expected_r_state) {
            esp_ike_err_t rerr = handle_auth_req(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len, out_event);
            if (rerr == ESP_IKE_OK && *out_len > 0u) {
                uint8_t is_frag = (ike->tx_frag_total > 1u && ike->tx_frag_msg_id == auth_msg_id) ? 1u : 0u;
                ikev2_cache_tx_response(ike, (uint8_t)ESP_IKE_EXCH_AUTH, auth_msg_id, out_buf, *out_len, is_frag);
            }
            return rerr;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER &&
            ike->state == ESP_IKE_STATE_ESTABLISHED &&
            ike->last_resp_valid &&
            ike->last_resp_exch == (uint8_t)ESP_IKE_EXCH_AUTH &&
            ike->last_resp_msg_id == auth_msg_id) {
            ike->last_rx_ns = now_ns;
            return ikev2_replay_cached_response(ike, in_buf, in_len, 1, out_buf, out_cap, out_len);
        }
        if (is_resp && ike->role == ESP_IKE_ROLE_INITIATOR && ike->state == ESP_IKE_STATE_AUTH_SENT) {
            return handle_auth_resp(ike, in_buf, in_len, now_ns, out_event);
        }
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA) {
        if (!is_resp && ike->state == ESP_IKE_STATE_ESTABLISHED) {
            if (ike->last_resp_valid &&
                ike->last_resp_exch == (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA &&
                msg_id == ike->last_resp_msg_id) {
                ike->last_rx_ns = now_ns;
                return ikev2_replay_cached_response(ike, in_buf, in_len, 1, out_buf, out_cap, out_len);
            }
            if (msg_id < ike->next_rx_msg_id) {
                return ESP_IKE_ERR_BAD_MSG_ID;
            }
            {
                esp_ike_err_t rerr = handle_create_child_req(ike, in_buf, in_len, msg_id, now_ns,
                                                             out_buf, out_cap, out_len, out_event);
                if (rerr == ESP_IKE_OK && *out_len > 0u) {
                    uint8_t is_frag = (ike->tx_frag_total > 1u && ike->tx_frag_msg_id == msg_id) ? 1u : 0u;
                    ikev2_cache_tx_response(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                            out_buf, *out_len, is_frag);
                }
                return rerr;
            }
        }
        if (!is_resp && ike->state == ESP_IKE_STATE_REKEY_SENT) {
            /* RFC 7296 §2.25: simultaneous rekey collision -> authenticate before TEMPORARY_FAILURE */
            uint8_t dummy_pl = 0u;
            size_t dummy_len = 0u;
            esp_ike_err_t verr = ikev2_open_sk_message(ike, in_buf, in_len, &dummy_pl,
                                                       ike->scratch, sizeof(ike->scratch), &dummy_len);
            esp_secure_zero(ike->scratch, sizeof(ike->scratch));
            if (verr != ESP_IKE_OK) {
                return verr;
            }
            ikev2_emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                        (uint16_t)ESP_IKE_NOTIFY_TEMPORARY_FAILURE,
                                        NULL, 0u, out_buf, out_cap, out_len);
            return ESP_IKE_OK;
        }
        if (is_resp && ike->state == ESP_IKE_STATE_REKEY_SENT) {
            if (msg_id != ike->next_tx_msg_id) {
                return ESP_IKE_ERR_BAD_MSG_ID;
            }
            return handle_create_child_resp(ike, in_buf, in_len, now_ns, out_event);
        }
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_INFORMATIONAL) {
        if (ike->state == ESP_IKE_STATE_ESTABLISHED || ike->state == ESP_IKE_STATE_REKEY_SENT) {
            return handle_informational(ike, in_buf, in_len, is_resp, msg_id, now_ns,
                                        out_buf, out_cap, out_len, out_event);
        }
        return ESP_IKE_ERR_INVALID_STATE;
    }

    return ESP_IKE_ERR_UNSUPPORTED;
}
