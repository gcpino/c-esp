/**
 * @file ikev2_wire.c
 * @brief RFC 7296 / RFC 3948 wire framing: NAT-T, SA/TS/Notify codecs, SPD binding & SK AEAD.
 */
#include "ikev2_internal.h"

esp_ike_err_t ikev2_natt_prepend_marker(const esp_ike_ctx_t *ike,
                                         uint8_t *buf, size_t cap, size_t *len) {
    if (!ike->enable_natt || buf == NULL || len == NULL || *len == 0u) {
        return ESP_IKE_OK;
    }
    if (*len + ESP_IKE_NATT_MARKER_SIZE > cap) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }
    memmove(buf + ESP_IKE_NATT_MARKER_SIZE, buf, *len);
    memset(buf, 0, ESP_IKE_NATT_MARKER_SIZE);
    *len += ESP_IKE_NATT_MARKER_SIZE;
    return ESP_IKE_OK;
}

int esp_ike_is_natt_ike(const uint8_t *udp_payload, size_t len) {
    if (udp_payload == NULL) {
        return 0;
    }
    if (len == 1u && udp_payload[0] == ESP_IKE_NAT_KEEPALIVE_BYTE) {
        return 1;
    }
    if (len >= ESP_IKE_NATT_MARKER_SIZE &&
        udp_payload[0] == 0u && udp_payload[1] == 0u &&
        udp_payload[2] == 0u && udp_payload[3] == 0u) {
        return 1;
    }
    return 0;
}


/* --------------------------------------------------------------------------
 * RFC 7296 §3.3 SA Proposal & Transform Builders / Parsers
 * -------------------------------------------------------------------------- */

static size_t write_transform(uint8_t *buf, uint8_t more, uint8_t t_type,
                              uint16_t t_id, int with_keylen256) {
    uint16_t len = with_keylen256 ? 12u : 8u;
    buf[0] = more;
    buf[1] = 0u;
    ikev2_store_be16(buf + 2u, len);
    buf[4] = t_type;
    buf[5] = 0u;
    ikev2_store_be16(buf + 6u, t_id);
    if (with_keylen256) {
        ikev2_store_be16(buf + 8u,  IKE_ATTR_KEY_LENGTH);
        ikev2_store_be16(buf + 10u, 256u);
    }
    return (size_t)len;
}

size_t ikev2_build_sa_ike_body(uint8_t *buf, uint8_t proposal_num,
                                esp_ike_aead_t aead, esp_ike_kem_t kem, esp_ike_kem_t addke1) {
    size_t off = 8u;
    int need_kl = (aead == ESP_IKE_AEAD_AES256_GCM);
    int has_addke = (addke1 != ESP_IKE_KEM_NONE);

    off += write_transform(buf + off, 3u, IKE_TRANS_ENCR, (uint16_t)aead, need_kl);
    off += write_transform(buf + off, 3u, IKE_TRANS_PRF,  IKE_PRF_HMAC_SHA2_256, 0);
    off += write_transform(buf + off, has_addke ? 3u : 0u, IKE_TRANS_KE, (uint16_t)kem, 0);
    if (has_addke) {
        off += write_transform(buf + off, 0u, IKE_TRANS_ADDKE1, (uint16_t)addke1, 0);
    }

    buf[0] = 0u;
    buf[1] = 0u;
    ikev2_store_be16(buf + 2u, (uint16_t)off);
    buf[4] = proposal_num;
    buf[5] = IKE_PROTO_IKE;
    buf[6] = 0u;
    buf[7] = has_addke ? 4u : 3u;
    return off;
}

size_t ikev2_build_sa_ike_rekey_body(uint8_t *buf, uint8_t proposal_num, uint64_t new_spi,
                                     esp_ike_aead_t aead, esp_ike_kem_t kem) {
    size_t off = 16u;
    int need_kl = (aead == ESP_IKE_AEAD_AES256_GCM);

    off += write_transform(buf + off, 3u, IKE_TRANS_ENCR, (uint16_t)aead, need_kl);
    off += write_transform(buf + off, 3u, IKE_TRANS_PRF,  IKE_PRF_HMAC_SHA2_256, 0);
    off += write_transform(buf + off, 0u, IKE_TRANS_KE,   (uint16_t)kem, 0);

    buf[0] = 0u;
    buf[1] = 0u;
    ikev2_store_be16(buf + 2u, (uint16_t)off);
    buf[4] = proposal_num;
    buf[5] = IKE_PROTO_IKE;
    buf[6] = 8u;
    buf[7] = 3u;
    ikev2_store_be64(buf + 8u, new_spi);
    return off;
}

size_t ikev2_build_sa_esp_body(uint8_t *buf, uint8_t proposal_num, uint32_t spi,
                                esp_ike_aead_t aead, uint8_t enable_esn,
                                int include_ke, esp_ike_kem_t kem) {
    size_t off = 12u;
    int need_kl = (aead == ESP_IKE_AEAD_AES256_GCM);
    uint8_t num_t = include_ke ? 3u : 2u;

    off += write_transform(buf + off, 3u, IKE_TRANS_ENCR, (uint16_t)aead, need_kl);
    if (include_ke) {
        off += write_transform(buf + off, 3u, IKE_TRANS_KE,  (uint16_t)kem, 0);
        off += write_transform(buf + off, 0u, IKE_TRANS_ESN, enable_esn ? 1u : 0u, 0);
    } else {
        off += write_transform(buf + off, 0u, IKE_TRANS_ESN, enable_esn ? 1u : 0u, 0);
    }

    buf[0] = 0u;
    buf[1] = 0u;
    ikev2_store_be16(buf + 2u, (uint16_t)off);
    buf[4] = proposal_num;
    buf[5] = IKE_PROTO_ESP;
    buf[6] = 4u;
    buf[7] = num_t;
    ikev2_store_be32(buf + 8u, spi);
    return off;
}

esp_ike_err_t ikev2_parse_sa_body(const uint8_t *body, size_t body_len,
                                   uint8_t expected_proto,
                                   esp_ike_aead_t expected_aead,
                                   int require_prf,
                                   int require_ke, esp_ike_kem_t expected_kem,
                                   esp_ike_kem_t expected_addke1,
                                   uint8_t expected_esn,
                                   uint8_t *out_prop_num, uint32_t *out_spi) {
    size_t off = 0u;

    while (off < body_len) {
        uint8_t more_p, prop_num, proto, spi_size, num_trans;
        uint16_t prop_len;
        size_t t_off, t_end;
        uint8_t t_idx;
        int ok_encr = 0, ok_prf = !require_prf, ok_ke = !require_ke;
        int ok_addke1 = (expected_addke1 == ESP_IKE_KEM_NONE);
        int ok_esn = (expected_proto != IKE_PROTO_ESP);
        uint32_t spi = 0u;

        if (off + 8u > body_len) {
            return ESP_IKE_ERR_MALFORMED;
        }
        more_p    = body[off];
        prop_len  = ikev2_load_be16(body + off + 2u);
        prop_num  = body[off + 4u];
        proto     = body[off + 5u];
        spi_size  = body[off + 6u];
        num_trans = body[off + 7u];

        if (prop_len < 8u + (uint16_t)spi_size || off + (size_t)prop_len > body_len) {
            return ESP_IKE_ERR_MALFORMED;
        }
        if (spi_size == 4u) {
            spi = ikev2_load_be32(body + off + 8u);
        }

        t_off = off + 8u + (size_t)spi_size;
        t_end = off + (size_t)prop_len;

        for (t_idx = 0u; t_idx < num_trans; ++t_idx) {
            uint16_t t_len, t_id;
            uint8_t t_type;
            if (t_off + 8u > t_end) {
                return ESP_IKE_ERR_MALFORMED;
            }
            t_len  = ikev2_load_be16(body + t_off + 2u);
            t_type = body[t_off + 4u];
            t_id   = ikev2_load_be16(body + t_off + 6u);
            if (t_len < 8u || t_off + (size_t)t_len > t_end) {
                return ESP_IKE_ERR_MALFORMED;
            }

            if (t_type == IKE_TRANS_ENCR && t_id == (uint16_t)expected_aead) {
                if (expected_aead == ESP_IKE_AEAD_AES256_GCM) {
                    if (t_len >= 12u &&
                        ikev2_load_be16(body + t_off + 8u)  == IKE_ATTR_KEY_LENGTH &&
                        ikev2_load_be16(body + t_off + 10u) == 256u) {
                        ok_encr = 1;
                    }
                } else {
                    ok_encr = 1;
                }
            } else if (t_type == IKE_TRANS_PRF && t_id == IKE_PRF_HMAC_SHA2_256) {
                ok_prf = 1;
            } else if (t_type == IKE_TRANS_KE && t_id == (uint16_t)expected_kem) {
                ok_ke = 1;
            } else if (t_type == IKE_TRANS_ADDKE1 &&
                       expected_addke1 != ESP_IKE_KEM_NONE &&
                       t_id == (uint16_t)expected_addke1) {
                ok_addke1 = 1;
            } else if (t_type == IKE_TRANS_ESN &&
                       expected_proto == IKE_PROTO_ESP &&
                       t_id == (uint16_t)(expected_esn ? 1u : 0u)) {
                ok_esn = 1;
            }

            t_off += (size_t)t_len;
        }

        if (proto == expected_proto && ok_encr && ok_prf && ok_ke && ok_addke1 && ok_esn) {
            if (expected_proto == IKE_PROTO_ESP && spi_size != 4u) {
                return ESP_IKE_ERR_MALFORMED;
            }
            if (out_prop_num != NULL) *out_prop_num = prop_num;
            if (out_spi != NULL)      *out_spi      = spi;
            return ESP_IKE_OK;
        }

        off += (size_t)prop_len;
        if (more_p == 0u) {
            break;
        }
    }

    return ESP_IKE_ERR_UNSUPPORTED;
}

esp_ike_err_t ikev2_parse_sa_ike_rekey_body(const uint8_t *body, size_t body_len,
                                            esp_ike_aead_t expected_aead,
                                            esp_ike_kem_t expected_kem,
                                            uint8_t *out_proposal_num,
                                            uint64_t *out_ike_spi) {
    size_t off = 0u;

    while (off < body_len) {
        uint8_t more_p, prop_num, proto, spi_size, num_trans;
        uint16_t prop_len;
        size_t t_off, t_end;
        uint8_t t_idx;
        int ok_encr = 0, ok_prf = 0, ok_ke = 0;

        if (off + 8u > body_len) {
            return ESP_IKE_ERR_MALFORMED;
        }
        more_p    = body[off];
        prop_len  = ikev2_load_be16(body + off + 2u);
        prop_num  = body[off + 4u];
        proto     = body[off + 5u];
        spi_size  = body[off + 6u];
        num_trans = body[off + 7u];

        if (prop_len < 8u + (uint16_t)spi_size || off + (size_t)prop_len > body_len) {
            return ESP_IKE_ERR_MALFORMED;
        }

        t_off = off + 8u + (size_t)spi_size;
        t_end = off + (size_t)prop_len;
        for (t_idx = 0u; t_idx < num_trans; ++t_idx) {
            uint16_t t_len, t_id;
            uint8_t t_type;
            if (t_off + 8u > t_end) {
                return ESP_IKE_ERR_MALFORMED;
            }
            t_len  = ikev2_load_be16(body + t_off + 2u);
            t_type = body[t_off + 4u];
            t_id   = ikev2_load_be16(body + t_off + 6u);
            if (t_len < 8u || t_off + (size_t)t_len > t_end) {
                return ESP_IKE_ERR_MALFORMED;
            }
            if (t_type == IKE_TRANS_ENCR && t_id == (uint16_t)expected_aead) {
                if (expected_aead == ESP_IKE_AEAD_AES256_GCM) {
                    if (t_len >= 12u &&
                        ikev2_load_be16(body + t_off + 8u)  == IKE_ATTR_KEY_LENGTH &&
                        ikev2_load_be16(body + t_off + 10u) == 256u) {
                        ok_encr = 1;
                    }
                } else {
                    ok_encr = 1;
                }
            } else if (t_type == IKE_TRANS_PRF && t_id == IKE_PRF_HMAC_SHA2_256) {
                ok_prf = 1;
            } else if (t_type == IKE_TRANS_KE && t_id == (uint16_t)expected_kem) {
                ok_ke = 1;
            }
            t_off += (size_t)t_len;
        }

        if (proto == IKE_PROTO_IKE && spi_size == 8u && ok_encr && ok_prf && ok_ke) {
            if (out_proposal_num != NULL) *out_proposal_num = prop_num;
            if (out_ike_spi != NULL)      *out_ike_spi      = ikev2_load_be64(body + off + 8u);
            return ESP_IKE_OK;
        }

        off += (size_t)prop_len;
        if (more_p == 0u) {
            break;
        }
    }

    return ESP_IKE_ERR_UNSUPPORTED;
}

/* RFC 7296 §3.15 Configuration Payload: CFG_REQUEST for INTERNAL_IP4_ADDRESS + INTERNAL_IP4_DNS */
size_t ikev2_build_cp_request_body(uint8_t *buf) {
    buf[0] = 1u; /* CFG_REQUEST */
    buf[1] = 0u;
    buf[2] = 0u;
    buf[3] = 0u;
    /* Attribute 1: INTERNAL_IP4_ADDRESS (type=1, len=0) */
    ikev2_store_be16(buf + 4u, 1u);
    ikev2_store_be16(buf + 6u, 0u);
    /* Attribute 2: INTERNAL_IP4_DNS (type=3, len=0) */
    ikev2_store_be16(buf + 8u, 3u);
    ikev2_store_be16(buf + 10u, 0u);
    return 12u;
}

void ikev2_parse_cp_reply_body(esp_ike_ctx_t *ike, const uint8_t *body, size_t body_len) {
    size_t off = 4u;
    if (body_len < 4u || body[0] != 2u) { /* CFG_REPLY = 2 */
        return;
    }
    while (off + 4u <= body_len) {
        uint16_t attr_type = (uint16_t)(ikev2_load_be16(body + off) & 0x7FFFu);
        uint16_t attr_len  = ikev2_load_be16(body + off + 2u);
        off += 4u;
        if (off + (size_t)attr_len > body_len) {
            break;
        }
        if (attr_type == 1u && attr_len == 4u) { /* INTERNAL_IP4_ADDRESS */
            ike->assigned_ip = ikev2_load_be32(body + off);
            if (ike->assigned_netmask == 0u) {
                ike->assigned_netmask = 0xFFFFFFFFu;
            }
        } else if (attr_type == 2u && attr_len == 4u) { /* INTERNAL_IP4_NETMASK */
            ike->assigned_netmask = ikev2_load_be32(body + off);
        } else if (attr_type == 3u && attr_len == 4u && ike->assigned_dns_count < 2u) { /* INTERNAL_IP4_DNS */
            ike->assigned_dns[ike->assigned_dns_count++] = ikev2_load_be32(body + off);
        }
        off += (size_t)attr_len;
    }
}

/* --------------------------------------------------------------------------
 * RFC 7296 §2.9 & §3.13 Traffic Selector Narrowing + SPD Auto-Binding
 * -------------------------------------------------------------------------- */

esp_ike_ts_t ikev2_normalize_ts(const esp_ike_ts_t *ts) {
    esp_ike_ts_t n = *ts;
    if (n.start_port == 0u && n.end_port == 0u) {
        n.end_port = 65535u;
    }
    if (n.start_addr == 0u && n.end_addr == 0u) {
        n.end_addr = 0xFFFFFFFFu;
    }
    return n;
}

esp_ike_err_t esp_ike_ts_narrow(const esp_ike_ts_t *a, const esp_ike_ts_t *b, esp_ike_ts_t *out) {
    esp_ike_ts_t na, nb, res;

    if (a == NULL || b == NULL || out == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    na = ikev2_normalize_ts(a);
    nb = ikev2_normalize_ts(b);

    if (na.ip_proto != 0u && nb.ip_proto != 0u && na.ip_proto != nb.ip_proto) {
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }
    res.ip_proto   = (na.ip_proto != 0u) ? na.ip_proto : nb.ip_proto;
    res.start_port = (na.start_port > nb.start_port) ? na.start_port : nb.start_port;
    res.end_port   = (na.end_port   < nb.end_port)   ? na.end_port   : nb.end_port;
    res.start_addr = (na.start_addr > nb.start_addr) ? na.start_addr : nb.start_addr;
    res.end_addr   = (na.end_addr   < nb.end_addr)   ? na.end_addr   : nb.end_addr;

    if (res.start_port > res.end_port || res.start_addr > res.end_addr) {
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }

    *out = res;
    return ESP_IKE_OK;
}

size_t ikev2_build_ts_body(uint8_t *buf, const esp_ike_ts_t *ts) {
    esp_ike_ts_t n = ikev2_normalize_ts(ts);
    buf[0] = 1u;
    buf[1] = 0u;
    buf[2] = 0u;
    buf[3] = 0u;
    buf[4] = IKE_TS_IPV4_RANGE;
    buf[5] = n.ip_proto;
    ikev2_store_be16(buf + 6u,  IKE_TS_IPV4_SIZE);
    ikev2_store_be16(buf + 8u,  n.start_port);
    ikev2_store_be16(buf + 10u, n.end_port);
    ikev2_store_be32(buf + 12u, n.start_addr);
    ikev2_store_be32(buf + 16u, n.end_addr);
    return 4u + IKE_TS_IPV4_SIZE;
}

esp_ike_err_t ikev2_parse_ts_body(const uint8_t *body, size_t body_len, esp_ike_ts_t *out) {
    uint16_t ts_len;
    if (body_len < 4u + IKE_TS_IPV4_SIZE || body[0] == 0u) {
        return ESP_IKE_ERR_MALFORMED;
    }
    if (body[4] != IKE_TS_IPV4_RANGE) {
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }
    ts_len = ikev2_load_be16(body + 6u);
    if (ts_len != IKE_TS_IPV4_SIZE) {
        return ESP_IKE_ERR_MALFORMED;
    }
    out->ip_proto   = body[5];
    out->start_port = ikev2_load_be16(body + 8u);
    out->end_port   = ikev2_load_be16(body + 10u);
    out->start_addr = ikev2_load_be32(body + 12u);
    out->end_addr   = ikev2_load_be32(body + 16u);
    if (out->start_port > out->end_port || out->start_addr > out->end_addr) {
        return ESP_IKE_ERR_MALFORMED;
    }
    return ESP_IKE_OK;
}

/* Compute covering subnet mask for IPv4 range [start, end] (exact for all CIDR blocks). */
static uint32_t range_to_mask(uint32_t start, uint32_t end) {
    uint32_t diff = start ^ end;
    diff |= diff >> 1u;
    diff |= diff >> 2u;
    diff |= diff >> 4u;
    diff |= diff >> 8u;
    diff |= diff >> 16u;
    return ~diff;
}

void ikev2_bind_spd_from_negotiated_ts(esp_ike_ctx_t *ike) {
    const esp_ike_ts_t *src_ts;
    const esp_ike_ts_t *dst_ts;
    esp_spd_rule_t rule;
    size_t i;

    if (ike->spd == NULL) {
        return;
    }

    /* Outbound SPD rule maps local traffic -> remote traffic under peer_child_spi */
    if (ike->role == ESP_IKE_ROLE_INITIATOR) {
        src_ts = &ike->negotiated_tsi;
        dst_ts = &ike->negotiated_tsr;
    } else {
        src_ts = &ike->negotiated_tsr;
        dst_ts = &ike->negotiated_tsi;
    }

    memset(&rule, 0, sizeof(rule));
    rule.src_mask     = range_to_mask(src_ts->start_addr, src_ts->end_addr);
    rule.src_ip       = src_ts->start_addr & rule.src_mask;
    rule.dst_mask     = range_to_mask(dst_ts->start_addr, dst_ts->end_addr);
    rule.dst_ip       = dst_ts->start_addr & rule.dst_mask;
    rule.src_port_min = src_ts->start_port;
    rule.src_port_max = src_ts->end_port;
    rule.dst_port_min = dst_ts->start_port;
    rule.dst_port_max = dst_ts->end_port;
    rule.protocol     = (src_ts->ip_proto != 0u) ? src_ts->ip_proto : dst_ts->ip_proto;
    rule.priority     = 10u;
    rule.spi          = ike->peer_child_spi;
    rule.action       = ESP_SPD_PROTECT;

    /* Update existing matching PROTECT rule in place on rekey */
    for (i = 0u; i < ike->spd->count; ++i) {
        esp_spd_rule_t *r = &ike->spd->rules[i];
        if (r->action == ESP_SPD_PROTECT &&
            r->src_ip == rule.src_ip && r->src_mask == rule.src_mask &&
            r->dst_ip == rule.dst_ip && r->dst_mask == rule.dst_mask &&
            r->src_port_min == rule.src_port_min && r->src_port_max == rule.src_port_max &&
            r->dst_port_min == rule.dst_port_min && r->dst_port_max == rule.dst_port_max &&
            r->protocol == rule.protocol) {
            r->spi = rule.spi;
            return;
        }
    }

    (void)esp_spd_add_rule(ike->spd, &rule);
}


/* --------------------------------------------------------------------------
 * Wire Header, Notify, SK AEAD & Retransmit Cache Helpers
 * -------------------------------------------------------------------------- */

void ikev2_write_ike_hdr(uint8_t *buf, uint64_t spi_i, uint64_t spi_r,
                          uint8_t next_pl, uint8_t exch, uint8_t flags,
                          uint32_t msg_id, uint32_t total_len) {
    ikev2_store_be64(buf +  0u, spi_i);
    ikev2_store_be64(buf +  8u, spi_r);
    buf[16] = next_pl;
    buf[17] = ESP_IKE_VERSION;
    buf[18] = exch;
    buf[19] = flags;
    ikev2_store_be32(buf + 20u, msg_id);
    ikev2_store_be32(buf + 24u, total_len);
}

size_t ikev2_write_pl_hdr(uint8_t *buf, uint8_t next_pl, uint16_t pl_len) {
    buf[0] = next_pl;
    buf[1] = 0u;
    ikev2_store_be16(buf + 2u, pl_len);
    return IKE_PL_HDR_SIZE;
}

size_t ikev2_write_notify_payload(uint8_t *buf, uint8_t next_pl,
                                   uint8_t proto, const uint8_t *spi, uint8_t spi_size,
                                   uint16_t notify_type,
                                   const uint8_t *data, size_t data_len) {
    uint16_t pl_len = (uint16_t)(IKE_PL_HDR_SIZE + 4u + (size_t)spi_size + data_len);
    size_t off = ikev2_write_pl_hdr(buf, next_pl, pl_len);
    buf[off + 0u] = proto;
    buf[off + 1u] = spi_size;
    ikev2_store_be16(buf + off + 2u, notify_type);
    off += 4u;
    if (spi_size > 0u && spi != NULL) {
        memcpy(buf + off, spi, spi_size);
        off += spi_size;
    }
    if (data_len > 0u && data != NULL) {
        memcpy(buf + off, data, data_len);
        off += data_len;
    }
    return off;
}

void ikev2_emit_unencrypted_notify(const esp_ike_ctx_t *ike,
                                    uint64_t spi_i, uint64_t spi_r,
                                    uint8_t exch, uint32_t msg_id,
                                    uint16_t notify_type,
                                    const uint8_t *data, size_t data_len,
                                    uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t pl_len = IKE_PL_HDR_SIZE + 4u + data_len;
    size_t total  = ESP_IKE_HDR_SIZE + pl_len;
    size_t natt_oh = (ike != NULL && ike->enable_natt) ? ESP_IKE_NATT_MARKER_SIZE : 0u;
    if (out_buf == NULL || out_len == NULL || out_cap < total + natt_oh) {
        return;
    }
    ikev2_write_ike_hdr(out_buf, spi_i, spi_r, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                  exch, IKE_FLAG_RESPONSE, msg_id, (uint32_t)total);
    (void)ikev2_write_notify_payload(out_buf + ESP_IKE_HDR_SIZE, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                               IKE_PROTO_NONE, NULL, 0u, notify_type, data, data_len);
    *out_len = total;
    if (ike != NULL) {
        (void)ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    }
}

void ikev2_cache_tx_request(esp_ike_ctx_t *ike, const uint8_t *buf, size_t len, uint64_t now_ns) {
    if (len <= sizeof(ike->last_tx_buf)) {
        memcpy(ike->last_tx_buf, buf, len);
        ike->last_tx_len       = len;
        ike->tx_req_fragmented = (ike->tx_frag_total > 1u) ? 1u : 0u;
        ike->awaiting_reply    = 1u;
        ike->retransmit_count  = 0u;
        ike->last_tx_ns        = now_ns;
        ike->next_retransmit_ns = (now_ns > 0u && ike->retransmit_base_ns > 0u)
                                      ? (now_ns + ike->retransmit_base_ns)
                                      : 0u;
    }
}

void ikev2_clear_tx_pending(esp_ike_ctx_t *ike, uint64_t now_ns) {
    ike->awaiting_reply     = 0u;
    ike->dpd_pending        = 0u;
    ike->mobike_pending     = 0u;
    ike->retransmit_count   = 0u;
    ike->next_retransmit_ns = 0u;
    ike->last_tx_len        = 0u;
    ike->tx_req_fragmented  = 0u;
    ike->tx_frag_next       = 0u;
    if (!ike->last_resp_fragmented) {
        ike->tx_frag_total      = 0u;
        ike->tx_frag_plain_len  = 0u;
        esp_secure_zero(ike->tx_frag_plain, sizeof(ike->tx_frag_plain));
    }
    ike->last_rx_ns         = now_ns;
}

static size_t skf_max_chunk(const esp_ike_ctx_t *ike) {
    size_t natt_oh = ike->enable_natt ? ESP_IKE_NATT_MARKER_SIZE : 0u;
    size_t skf_oh  = ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u + IKE_SK_IV_SIZE + 1u + IKE_SK_ICV_SIZE;
    if ((size_t)ike->max_frag_size <= natt_oh + skf_oh) {
        return 0u;
    }
    return (size_t)ike->max_frag_size - natt_oh - skf_oh;
}

static esp_ike_err_t build_skf_fragment(esp_ike_ctx_t *ike, uint8_t exch, uint8_t flags,
                                        uint32_t msg_id, uint8_t frag_next_pl,
                                        uint16_t frag_num, uint16_t total_frags,
                                        const uint8_t *chunk, size_t chunk_len,
                                        uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    const esp_crypto_vtable_t *aead = ikev2_aead_vtable(ike->aead);
    const uint8_t *key  = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_ei : ike->sk_er;
    const uint8_t *salt = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_ei_salt : ike->sk_er_salt;
    size_t ct_len  = chunk_len + 1u;
    size_t skf_len = IKE_PL_HDR_SIZE + 4u + IKE_SK_IV_SIZE + ct_len + IKE_SK_ICV_SIZE;
    size_t total   = ESP_IKE_HDR_SIZE + skf_len;
    uint8_t nonce[12];
    uint8_t iv[IKE_SK_IV_SIZE];
    uint8_t *ct_ptr;
    uint8_t *tag_ptr;

    if (aead == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }
    if (out_cap < total || skf_len > 0xFFFFu) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    ike->sk_tx_iv += 1u;
    ikev2_store_be64(iv, ike->sk_tx_iv);
    memcpy(nonce,      salt, 4u);
    memcpy(nonce + 4u, iv,   IKE_SK_IV_SIZE);

    ikev2_write_ike_hdr(out_buf, ike->spi_i, ike->spi_r,
                        (uint8_t)ESP_IKE_PAYLOAD_SKF, exch, flags, msg_id, (uint32_t)total);
    ikev2_write_pl_hdr(out_buf + ESP_IKE_HDR_SIZE, frag_next_pl, (uint16_t)skf_len);
    ikev2_store_be16(out_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE,      frag_num);
    ikev2_store_be16(out_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 2u, total_frags);

    memcpy(out_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u, iv, IKE_SK_IV_SIZE);
    ct_ptr  = out_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u + IKE_SK_IV_SIZE;
    tag_ptr = ct_ptr + ct_len;

    if (chunk_len > 0u && chunk != NULL) {
        memcpy(ct_ptr, chunk, chunk_len);
    }
    ct_ptr[chunk_len] = 0u;

    /* RFC 7383 §2.5.2: AAD covers 28B IKE header + 4B SKF generic header + 4B frag_num/total = 36B */
    if (aead->aead_encrypt(key, nonce, out_buf, ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u,
                           ct_ptr, ct_len, tag_ptr) != ESP_OK) {
        esp_secure_zero(nonce, sizeof(nonce));
        return ESP_IKE_ERR_CRYPTO;
    }

    esp_secure_zero(nonce, sizeof(nonce));
    *out_len = total;
    return ESP_IKE_OK;
}

esp_ike_err_t ikev2_build_sk_message(esp_ike_ctx_t *ike, uint8_t exch, uint8_t flags,
                                      uint32_t msg_id, uint8_t first_inner_pl,
                                      const uint8_t *inner_buf, size_t inner_len,
                                      uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    const esp_crypto_vtable_t *aead = ikev2_aead_vtable(ike->aead);
    const uint8_t *key  = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_ei : ike->sk_er;
    const uint8_t *salt = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_ei_salt : ike->sk_er_salt;
    size_t ct_len  = inner_len + 1u;
    size_t sk_len  = IKE_PL_HDR_SIZE + IKE_SK_IV_SIZE + ct_len + IKE_SK_ICV_SIZE;
    size_t total   = ESP_IKE_HDR_SIZE + sk_len;
    size_t natt_oh = ike->enable_natt ? ESP_IKE_NATT_MARKER_SIZE : 0u;
    uint8_t nonce[12];
    uint8_t iv[IKE_SK_IV_SIZE];
    uint8_t *ct_ptr;
    uint8_t *tag_ptr;

    ike->tx_frag_next = 0u;

    if (aead == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }

    /* RFC 7383: fragment outbound SK message if negotiated and wire size exceeds max_frag_size */
    if (ike->frag_negotiated && ike->max_frag_size >= ESP_IKE_MIN_FRAG_SIZE &&
        (total + natt_oh) > (size_t)ike->max_frag_size && inner_len > 0u) {
        size_t max_chunk = skf_max_chunk(ike);
        size_t num_frags;
        size_t first_len;

        if (max_chunk == 0u || inner_len > sizeof(ike->tx_frag_plain)) {
            return ESP_IKE_ERR_BUFFER_TOO_SMALL;
        }
        num_frags = (inner_len + max_chunk - 1u) / max_chunk;
        if (num_frags > ESP_IKE_MAX_FRAGS) {
            return ESP_IKE_ERR_BUFFER_TOO_SMALL;
        }

        ike->last_resp_fragmented = 0u;
        memcpy(ike->tx_frag_plain, inner_buf, inner_len);
        ike->tx_frag_plain_len = inner_len;
        ike->tx_frag_exch      = exch;
        ike->tx_frag_flags     = flags;
        ike->tx_frag_first_pl  = first_inner_pl;
        ike->tx_frag_msg_id    = msg_id;
        ike->tx_frag_total     = (uint8_t)num_frags;
        ike->tx_frag_next      = (num_frags > 1u) ? 2u : 0u;

        first_len = (inner_len < max_chunk) ? inner_len : max_chunk;
        return build_skf_fragment(ike, exch, flags, msg_id, first_inner_pl,
                                  1u, (uint16_t)num_frags,
                                  ike->tx_frag_plain, first_len,
                                  out_buf, out_cap, out_len);
    }

    if (out_cap < total || sk_len > 0xFFFFu) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    ike->sk_tx_iv += 1u;
    ikev2_store_be64(iv, ike->sk_tx_iv);
    memcpy(nonce,      salt, 4u);
    memcpy(nonce + 4u, iv,   IKE_SK_IV_SIZE);

    ikev2_write_ike_hdr(out_buf, ike->spi_i, ike->spi_r,
                  (uint8_t)ESP_IKE_PAYLOAD_SK, exch, flags, msg_id, (uint32_t)total);
    ikev2_write_pl_hdr(out_buf + ESP_IKE_HDR_SIZE, first_inner_pl, (uint16_t)sk_len);

    memcpy(out_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE, iv, IKE_SK_IV_SIZE);
    ct_ptr  = out_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + IKE_SK_IV_SIZE;
    tag_ptr = ct_ptr + ct_len;

    if (inner_len > 0u && inner_buf != NULL) {
        memcpy(ct_ptr, inner_buf, inner_len);
    }
    ct_ptr[inner_len] = 0u;

    if (aead->aead_encrypt(key, nonce, out_buf, ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE,
                           ct_ptr, ct_len, tag_ptr) != ESP_OK) {
        esp_secure_zero(nonce, sizeof(nonce));
        return ESP_IKE_ERR_CRYPTO;
    }

    esp_secure_zero(nonce, sizeof(nonce));
    *out_len = total;
    return ESP_IKE_OK;
}

esp_ike_err_t esp_ike_next_fragment(esp_ike_ctx_t *ike,
                                    uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t max_chunk, off, chunk_len;
    uint16_t frag_num;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    *out_len = 0u;

    if (ike->tx_frag_next == 0u || ike->tx_frag_next > ike->tx_frag_total) {
        return ESP_IKE_OK;
    }

    max_chunk = skf_max_chunk(ike);
    if (max_chunk == 0u) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    frag_num  = (uint16_t)ike->tx_frag_next;
    off       = (size_t)(frag_num - 1u) * max_chunk;
    chunk_len = ike->tx_frag_plain_len - off;
    if (chunk_len > max_chunk) {
        chunk_len = max_chunk;
    }

    /* RFC 7383 §2.5.2: Next Payload MUST be 0 (NONE) for fragments 2..N */
    err = build_skf_fragment(ike, ike->tx_frag_exch, ike->tx_frag_flags,
                             ike->tx_frag_msg_id, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                             frag_num, (uint16_t)ike->tx_frag_total,
                             ike->tx_frag_plain + off, chunk_len,
                             out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        *out_len = 0u;
        return err;
    }

    if (ike->tx_frag_next >= ike->tx_frag_total) {
        ike->tx_frag_next = 0u;
        if (ike->pending_int_key_update) {
            ikev2_update_ike_keys_intermediate(ike, ike->pending_int_ss);
            esp_secure_zero(ike->pending_int_ss, sizeof(ike->pending_int_ss));
            ike->pending_int_key_update = 0u;
        }
        if (ike->pending_ike_rekey_update) {
            ikev2_rekey_ike_keys(ike, ike->pending_rekey_ss,
                                 ike->pending_rekey_ni, ike->pending_rekey_nr,
                                 ike->pending_rekey_spi_i, ike->pending_rekey_spi_r);
            ike->role = ESP_IKE_ROLE_RESPONDER;
            esp_secure_zero(ike->pending_rekey_ss, sizeof(ike->pending_rekey_ss));
            esp_secure_zero(ike->pending_rekey_ni, sizeof(ike->pending_rekey_ni));
            esp_secure_zero(ike->pending_rekey_nr, sizeof(ike->pending_rekey_nr));
            ike->pending_rekey_spi_i      = 0u;
            ike->pending_rekey_spi_r      = 0u;
            ike->pending_ike_rekey_update = 0u;
        }
        /* Keep tx_frag_plain while an in-flight request or cached response may need retransmission. */
        if (!ike->tx_req_fragmented && !ike->last_resp_fragmented) {
            ike->tx_frag_total     = 0u;
            ike->tx_frag_plain_len = 0u;
            esp_secure_zero(ike->tx_frag_plain, sizeof(ike->tx_frag_plain));
        }
    } else {
        ike->tx_frag_next += 1u;
    }
    return ESP_IKE_OK;
}

esp_ike_err_t ikev2_retransmit_frag1(esp_ike_ctx_t *ike,
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t max_chunk, first_len;
    esp_ike_err_t err;

    if ((!ike->tx_req_fragmented && !ike->last_resp_fragmented) ||
        ike->tx_frag_total <= 1u || ike->tx_frag_plain_len == 0u) {
        return ESP_IKE_ERR_INVALID_STATE;
    }
    max_chunk = skf_max_chunk(ike);
    if (max_chunk == 0u) {
        return ESP_IKE_ERR_INVALID_STATE;
    }
    first_len = (ike->tx_frag_plain_len < max_chunk) ? ike->tx_frag_plain_len : max_chunk;

    err = build_skf_fragment(ike, ike->tx_frag_exch, ike->tx_frag_flags,
                             ike->tx_frag_msg_id, ike->tx_frag_first_pl,
                             1u, (uint16_t)ike->tx_frag_total,
                             ike->tx_frag_plain, first_len,
                             out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }
    err = ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        *out_len = 0u;
        return err;
    }
    ike->tx_frag_next = 2u;
    return ESP_IKE_OK;
}

void ikev2_emit_encrypted_notify(esp_ike_ctx_t *ike, uint8_t exch, uint32_t msg_id,
                                  uint16_t notify_type,
                                  const uint8_t *data, size_t data_len,
                                  uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t inner[64];
    size_t inner_len;
    uint8_t flags;
    if (out_buf == NULL || out_len == NULL || data_len > 32u) {
        return;
    }
    inner_len = ikev2_write_notify_payload(inner, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                     IKE_PROTO_NONE, NULL, 0u, notify_type, data, data_len);
    flags = (uint8_t)(IKE_FLAG_RESPONSE |
                      ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
    if (ikev2_build_sk_message(ike, exch, flags, msg_id, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                               inner, inner_len, out_buf, out_cap, out_len) == ESP_IKE_OK) {
        (void)ikev2_natt_prepend_marker(ike, out_buf, out_cap, out_len);
    }
    esp_secure_zero(inner, sizeof(inner));
}

void ikev2_reset_rx_frag(esp_ike_ctx_t *ike) {
    ike->rx_frag_msg_id       = 0u;
    ike->rx_frag_exch         = 0u;
    ike->rx_frag_first_pl     = 0u;
    ike->rx_frag_total        = 0u;
    ike->rx_frag_mask         = 0u;
    ike->rx_reassembled_ready = 0u;
    ike->rx_frag_used         = 0u;
    esp_secure_zero(ike->rx_frag_buf, sizeof(ike->rx_frag_buf));
}

esp_ike_err_t ikev2_open_skf_fragment(esp_ike_ctx_t *ike,
                                      const uint8_t *in_buf, size_t in_len,
                                      uint8_t exch, uint32_t msg_id,
                                      int *out_complete) {
    const esp_crypto_vtable_t *aead = ikev2_aead_vtable(ike->aead);
    const uint8_t *key  = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_er : ike->sk_ei;
    const uint8_t *salt = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_er_salt : ike->sk_ei_salt;
    uint8_t skf_next_pl;
    uint16_t skf_len, frag_num, total_frags;
    size_t ct_len, slice_len;
    uint8_t nonce[12];
    uint8_t *slice = ike->scratch;
    uint8_t pad_len, bit, complete_mask;

    *out_complete = 0;

    if (aead == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }
    if (in_len < ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u + IKE_SK_IV_SIZE + 1u + IKE_SK_ICV_SIZE) {
        return ESP_IKE_ERR_MALFORMED;
    }
    if (in_buf[16] != (uint8_t)ESP_IKE_PAYLOAD_SKF) {
        return ESP_IKE_ERR_MALFORMED;
    }

    skf_next_pl = in_buf[ESP_IKE_HDR_SIZE];
    skf_len     = ikev2_load_be16(in_buf + ESP_IKE_HDR_SIZE + 2u);
    if ((size_t)skf_len != in_len - ESP_IKE_HDR_SIZE ||
        skf_len < IKE_PL_HDR_SIZE + 4u + IKE_SK_IV_SIZE + 1u + IKE_SK_ICV_SIZE) {
        return ESP_IKE_ERR_MALFORMED;
    }

    frag_num    = ikev2_load_be16(in_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE);
    total_frags = ikev2_load_be16(in_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 2u);
    if (frag_num == 0u || total_frags == 0u ||
        total_frags > ESP_IKE_MAX_FRAGS || frag_num > total_frags) {
        return ESP_IKE_ERR_MALFORMED;
    }
    if (frag_num > 1u && skf_next_pl != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        return ESP_IKE_ERR_MALFORMED;
    }

    ct_len = (size_t)skf_len - IKE_PL_HDR_SIZE - 4u - IKE_SK_IV_SIZE - IKE_SK_ICV_SIZE;
    if (ct_len > sizeof(ike->scratch)) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    /* RFC 7383 §2.6: authenticate and decrypt fragment BEFORE mutating reassembly state */
    memcpy(nonce,      salt, 4u);
    memcpy(nonce + 4u, in_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u, IKE_SK_IV_SIZE);
    memcpy(slice,      in_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u + IKE_SK_IV_SIZE, ct_len);

    if (aead->aead_decrypt(key, nonce, in_buf, ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + 4u,
                           slice, ct_len,
                           in_buf + in_len - IKE_SK_ICV_SIZE) != ESP_OK) {
        esp_secure_zero(nonce, sizeof(nonce));
        esp_secure_zero(slice, ct_len);
        return ESP_IKE_ERR_AUTH_FAILED;
    }
    esp_secure_zero(nonce, sizeof(nonce));

    pad_len = slice[ct_len - 1u];
    if ((size_t)pad_len + 1u > ct_len) {
        esp_secure_zero(slice, ct_len);
        return ESP_IKE_ERR_MALFORMED;
    }
    slice_len = ct_len - 1u - (size_t)pad_len;

    if (ike->rx_frag_mask == 0u || ike->rx_frag_msg_id != msg_id ||
        ike->rx_frag_exch != exch || ike->rx_frag_total != (uint8_t)total_frags) {
        ikev2_reset_rx_frag(ike);
        ike->rx_frag_msg_id = msg_id;
        ike->rx_frag_exch   = exch;
        ike->rx_frag_total  = (uint8_t)total_frags;
    }

    bit = (uint8_t)(1u << (frag_num - 1u));
    if ((ike->rx_frag_mask & bit) != 0u) {
        /* Duplicate authenticated fragment: drop without error */
        esp_secure_zero(slice, ct_len);
        return ESP_IKE_OK;
    }

    if ((size_t)ike->rx_frag_used + slice_len > sizeof(ike->rx_frag_buf)) {
        esp_secure_zero(slice, ct_len);
        ikev2_reset_rx_frag(ike);
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    if (slice_len > 0u) {
        memcpy(ike->rx_frag_buf + ike->rx_frag_used, slice, slice_len);
    }
    ike->rx_frag_off[frag_num - 1u] = ike->rx_frag_used;
    ike->rx_frag_len[frag_num - 1u] = (uint16_t)slice_len;
    ike->rx_frag_used               = (uint16_t)(ike->rx_frag_used + (uint16_t)slice_len);
    ike->rx_frag_mask              |= bit;
    if (frag_num == 1u) {
        ike->rx_frag_first_pl = skf_next_pl;
    }
    esp_secure_zero(slice, ct_len);

    complete_mask = (uint8_t)((1u << total_frags) - 1u);
    if (ike->rx_frag_mask == complete_mask) {
        ike->rx_reassembled_ready = 1u;
        *out_complete = 1;
    }
    return ESP_IKE_OK;
}

esp_ike_err_t ikev2_open_sk_message(esp_ike_ctx_t *ike,
                                     const uint8_t *in_buf, size_t in_len,
                                     uint8_t *out_first_pl,
                                     uint8_t *plain_out, size_t plain_cap, size_t *plain_len) {
    const esp_crypto_vtable_t *aead = ikev2_aead_vtable(ike->aead);
    const uint8_t *key  = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_er : ike->sk_ei;
    const uint8_t *salt = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_er_salt : ike->sk_ei_salt;
    uint16_t sk_len;
    size_t ct_len;
    uint8_t nonce[12];
    uint8_t pad_len;

    /* Consume pre-authenticated RFC 7383 reassembled plaintext when available */
    if (ike->rx_reassembled_ready) {
        size_t pos = 0u;
        for (uint8_t i = 0u; i < ike->rx_frag_total; i++) {
            size_t flen = (size_t)ike->rx_frag_len[i];
            if (pos + flen > plain_cap) {
                ikev2_reset_rx_frag(ike);
                return ESP_IKE_ERR_BUFFER_TOO_SMALL;
            }
            if (flen > 0u) {
                memcpy(plain_out + pos, ike->rx_frag_buf + ike->rx_frag_off[i], flen);
                pos += flen;
            }
        }
        *out_first_pl = ike->rx_frag_first_pl;
        *plain_len    = pos;
        ikev2_reset_rx_frag(ike);
        return ESP_IKE_OK;
    }

    if (aead == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }
    if (in_len < ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + IKE_SK_IV_SIZE + 1u + IKE_SK_ICV_SIZE) {
        return ESP_IKE_ERR_MALFORMED;
    }
    if (in_buf[16] != (uint8_t)ESP_IKE_PAYLOAD_SK) {
        return ESP_IKE_ERR_MALFORMED;
    }

    *out_first_pl = in_buf[ESP_IKE_HDR_SIZE];
    sk_len        = ikev2_load_be16(in_buf + ESP_IKE_HDR_SIZE + 2u);
    if ((size_t)sk_len != in_len - ESP_IKE_HDR_SIZE ||
        sk_len < IKE_PL_HDR_SIZE + IKE_SK_IV_SIZE + 1u + IKE_SK_ICV_SIZE) {
        return ESP_IKE_ERR_MALFORMED;
    }

    ct_len = (size_t)sk_len - IKE_PL_HDR_SIZE - IKE_SK_IV_SIZE - IKE_SK_ICV_SIZE;
    if (ct_len > plain_cap) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(nonce,      salt, 4u);
    memcpy(nonce + 4u, in_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE, IKE_SK_IV_SIZE);
    memcpy(plain_out,  in_buf + ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + IKE_SK_IV_SIZE, ct_len);

    if (aead->aead_decrypt(key, nonce, in_buf, ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE,
                           plain_out, ct_len,
                           in_buf + in_len - IKE_SK_ICV_SIZE) != ESP_OK) {
        esp_secure_zero(nonce, sizeof(nonce));
        esp_secure_zero(plain_out, ct_len);
        return ESP_IKE_ERR_AUTH_FAILED;
    }
    esp_secure_zero(nonce, sizeof(nonce));

    pad_len = plain_out[ct_len - 1u];
    if ((size_t)pad_len + 1u > ct_len) {
        esp_secure_zero(plain_out, ct_len);
        return ESP_IKE_ERR_MALFORMED;
    }
    *plain_len = ct_len - 1u - (size_t)pad_len;
    return ESP_IKE_OK;
}


/* Parse a Notify payload body and record diagnostics / REKEY_SA / INVALID_KE_PAYLOAD. */
void ikev2_parse_notify_body(esp_ike_ctx_t *ike, const uint8_t *body, size_t body_len) {
    uint8_t proto, spi_size;
    uint16_t ntype;
    size_t data_off;

    if (body_len < 4u) {
        return;
    }
    proto    = body[0];
    spi_size = body[1];
    ntype    = ikev2_load_be16(body + 2u);
    data_off = 4u + (size_t)spi_size;
    if (data_off > body_len) {
        return;
    }

    ike->last_notify_type = ntype;
    if (ntype == (uint16_t)ESP_IKE_NOTIFY_REKEY_SA && proto == IKE_PROTO_ESP && spi_size == 4u) {
        ike->rekeyed_peer_spi = ikev2_load_be32(body + 4u);
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD && (body_len - data_off) >= 2u) {
        ike->peer_preferred_kem = ikev2_load_be16(body + data_off);
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP && (body_len - data_off) == 20u) {
        uint8_t expected[20];
        uint64_t r_spi = (ike->state == ESP_IKE_STATE_IDLE) ? 0u : ike->spi_r;
        ikev2_compute_nat_detection_hash(ike->spi_i, r_spi, ike->peer_ip, ike->peer_port, expected);
        if (!esp_ct_memeq(body + data_off, expected, 20u)) {
            ike->nat_detected_peer = 1u;
        }
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP && (body_len - data_off) == 20u) {
        uint8_t expected[20];
        uint64_t r_spi = (ike->state == ESP_IKE_STATE_IDLE) ? 0u : ike->spi_r;
        ikev2_compute_nat_detection_hash(ike->spi_i, r_spi, ike->local_ip, ike->local_port, expected);
        if (!esp_ct_memeq(body + data_off, expected, 20u)) {
            ike->nat_detected_local = 1u;
        }
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_FRAGMENTATION_SUPPORTED &&
               proto == 0u && spi_size == 0u &&
               ike->max_frag_size >= ESP_IKE_MIN_FRAG_SIZE) {
        ike->frag_negotiated = 1u;
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_MOBIKE_SUPPORTED &&
               proto == 0u && spi_size == 0u &&
               ike->enable_mobike) {
        ike->mobike_negotiated = 1u;
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_INTERMEDIATE_EXCH_SUPPORTED &&
               proto == 0u && spi_size == 0u &&
               ike->addke1 != ESP_IKE_KEM_NONE) {
        ike->intermediate_negotiated = 1u;
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_COOKIE &&
               proto == 0u && spi_size == 0u) {
        size_t clen = body_len - data_off;
        if (clen >= 1u && clen <= sizeof(ike->init_cookie)) {
            memcpy(ike->init_cookie, body + data_off, clen);
            ike->init_cookie_len = clen;
        }
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_COOKIE2 &&
               proto == 0u && spi_size == 0u &&
               (body_len - data_off) == 16u) {
        memcpy(ike->rx_cookie2, body + data_off, 16u);
        ike->rx_cookie2_valid = 1u;
    }
}

