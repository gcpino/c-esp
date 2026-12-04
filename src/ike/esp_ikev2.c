/**
 * @file esp_ikev2.c
 * @brief Zero-allocation Sans-IO RFC 7296 IKEv2 control plane with strongSwan-compatible
 *        wire framing, PRF_HMAC_SHA2_256, RFC 8031 X25519, X-Wing (ML-KEM-768 + X25519)
 *        hybrid PQ KEM, DPD, retransmission timers, Notify handling, and SPD TS narrowing.
 */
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
#define IKE_AUTH_METHOD_PSK   2u

#define IKE_PROTO_NONE        0u
#define IKE_PROTO_IKE         1u
#define IKE_PROTO_ESP         3u

#define IKE_TRANS_ENCR        1u
#define IKE_TRANS_PRF         2u
#define IKE_TRANS_KE          4u
#define IKE_TRANS_ESN         5u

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

static uint16_t load_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t load_be64(const uint8_t *p) {
    return ((uint64_t)load_be32(p) << 32) | (uint64_t)load_be32(p + 4);
}

static void store_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void store_be64(uint8_t *p, uint64_t v) {
    store_be32(p,     (uint32_t)(v >> 32));
    store_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

/* --------------------------------------------------------------------------
 * Freestanding FIPS 180-4 SHA-256 & RFC 4868 PRF_HMAC_SHA2_256
 * -------------------------------------------------------------------------- */

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0u; i < 16u; ++i) {
        w[i] = load_be32(block + i * 4u);
    }
    for (i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0u; i < 64u; ++i) {
        uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + SHA256_K[i] + w[i];
        uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + mj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    esp_secure_zero(w, sizeof(w));
}

static void sha256_init(esp_ike_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0u;
    ctx->buf_len  = 0u;
}

static void sha256_update(esp_ike_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t i = 0u;
    ctx->bitcount += (uint64_t)len * 8u;
    if (ctx->buf_len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64u) {
            sha256_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (i + 64u <= len) {
        sha256_transform(ctx->state, data + i);
        i += 64u;
    }
    if (i < len) {
        memcpy(ctx->buf, data + i, len - i);
        ctx->buf_len = len - i;
    }
}

static void sha256_final(esp_ike_sha256_ctx_t *ctx, uint8_t out[32]) {
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_transform(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    store_be64(ctx->buf + 56u, ctx->bitcount);
    sha256_transform(ctx->state, ctx->buf);
    for (i = 0u; i < 8u; ++i) {
        store_be32(out + i * 4u, ctx->state[i]);
    }
}

static void sha256_once(const uint8_t *data, size_t len, uint8_t out[32]) {
    esp_ike_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
    esp_secure_zero(&ctx, sizeof(ctx));
}

static void hmac_sha256_init(esp_ike_hmac_ctx_t *ctx, const uint8_t *key, size_t key_len) {
    uint8_t kblock[64];
    uint8_t ipad[64];
    size_t i;

    memset(kblock, 0, sizeof(kblock));
    if (key_len > 64u) {
        sha256_once(key, key_len, kblock);
    } else {
        memcpy(kblock, key, key_len);
    }

    for (i = 0u; i < 64u; ++i) {
        ipad[i]          = (uint8_t)(kblock[i] ^ 0x36u);
        ctx->opad_key[i] = (uint8_t)(kblock[i] ^ 0x5Cu);
    }

    sha256_init(&ctx->inner);
    sha256_update(&ctx->inner, ipad, sizeof(ipad));

    esp_secure_zero(kblock, sizeof(kblock));
    esp_secure_zero(ipad, sizeof(ipad));
}

static void hmac_sha256_update(esp_ike_hmac_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len > 0u) {
        sha256_update(&ctx->inner, data, len);
    }
}

static void hmac_sha256_final(esp_ike_hmac_ctx_t *ctx, uint8_t out[32]) {
    uint8_t inner_hash[32];
    esp_ike_sha256_ctx_t outer;

    sha256_final(&ctx->inner, inner_hash);
    sha256_init(&outer);
    sha256_update(&outer, ctx->opad_key, sizeof(ctx->opad_key));
    sha256_update(&outer, inner_hash, sizeof(inner_hash));
    sha256_final(&outer, out);

    esp_secure_zero(inner_hash, sizeof(inner_hash));
    esp_secure_zero(&outer, sizeof(outer));
}

static void prf_hmac_sha256(const uint8_t *key, size_t key_len,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t out[32]) {
    esp_ike_hmac_ctx_t ctx;
    hmac_sha256_init(&ctx, key, key_len);
    hmac_sha256_update(&ctx, msg, msg_len);
    hmac_sha256_final(&ctx, out);
    esp_secure_zero(&ctx, sizeof(ctx));
}

static void prf_plus(const uint8_t key[32], const uint8_t *seed, size_t seed_len,
                     uint8_t *out, size_t out_len) {
    uint8_t t_prev[32];
    uint8_t counter = 1u;
    size_t produced = 0u;
    esp_ike_hmac_ctx_t ctx;

    while (produced < out_len) {
        size_t chunk = (out_len - produced < 32u) ? (out_len - produced) : 32u;
        hmac_sha256_init(&ctx, key, 32u);
        if (counter > 1u) {
            hmac_sha256_update(&ctx, t_prev, sizeof(t_prev));
        }
        hmac_sha256_update(&ctx, seed, seed_len);
        hmac_sha256_update(&ctx, &counter, 1u);
        hmac_sha256_final(&ctx, t_prev);
        memcpy(out + produced, t_prev, chunk);
        produced += chunk;
        counter = (uint8_t)(counter + 1u);
    }

    esp_secure_zero(t_prev, sizeof(t_prev));
    esp_secure_zero(&ctx, sizeof(ctx));
}

/* --------------------------------------------------------------------------
 * Freestanding SHA-1 for RFC 7296 §2.23 NAT_DETECTION_*_IP (20-byte digest)
 * -------------------------------------------------------------------------- */

static uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

static void sha1_22bytes(const uint8_t msg[22], uint8_t out[20]) {
    uint8_t block[64];
    uint32_t w[80];
    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu,
             h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    uint32_t a, b, c, d, e;
    size_t i;

    memset(block, 0, sizeof(block));
    memcpy(block, msg, 22u);
    block[22] = 0x80u;
    store_be64(block + 56u, 22u * 8u);

    for (i = 0u; i < 16u; ++i) {
        w[i] = load_be32(block + i * 4u);
    }
    for (i = 16u; i < 80u; ++i) {
        w[i] = rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
    }

    a = h0; b = h1; c = h2; d = h3; e = h4;
    for (i = 0u; i < 80u; ++i) {
        uint32_t f, k, tmp;
        if (i < 20u) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40u) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60u) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        tmp = rotl32(a, 5u) + f + e + k + w[i];
        e = d; d = c; c = rotl32(b, 30u); b = a; a = tmp;
    }

    store_be32(out +  0u, h0 + a);
    store_be32(out +  4u, h1 + b);
    store_be32(out +  8u, h2 + c);
    store_be32(out + 12u, h3 + d);
    store_be32(out + 16u, h4 + e);
}

/* RFC 7296 §2.23: SHA-1(SPI_I | SPI_R | IPv4_BE | Port_BE) */
static void compute_nat_detection_hash(uint64_t spi_i, uint64_t spi_r,
                                       uint32_t ip_host, uint16_t port_host,
                                       uint8_t out[20]) {
    uint8_t buf[22];
    store_be64(buf +  0u, spi_i);
    store_be64(buf +  8u, spi_r);
    store_be32(buf + 16u, ip_host);
    store_be16(buf + 20u, port_host);
    sha1_22bytes(buf, out);
}

static esp_ike_err_t natt_prepend_marker(const esp_ike_ctx_t *ike,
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
 * Crypto & Key Exchange Dispatch
 * -------------------------------------------------------------------------- */

static const esp_crypto_vtable_t *aead_vtable(esp_ike_aead_t aead) {
    switch (aead) {
        case ESP_IKE_AEAD_CHACHA20_POLY1305: return esp_crypto_default_vtable();
        case ESP_IKE_AEAD_AES256_GCM:        return esp_crypto_aes256_gcm_vtable();
        default:                             return NULL;
    }
}

static int kem_is_supported(esp_ike_kem_t kem) {
    return (kem == ESP_IKE_KEM_X25519 ||
            kem == ESP_IKE_KEM_MLKEM768 ||
            kem == ESP_IKE_KEM_XWING);
}

static size_t kem_pk_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519)   return XW_X25519_BYTES;
    if (kem == ESP_IKE_KEM_MLKEM768) return xw_kem_mlkem768()->pk_bytes;
    return xw_kem_xwing()->pk_bytes;
}

static size_t kem_ct_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519)   return XW_X25519_BYTES;
    if (kem == ESP_IKE_KEM_MLKEM768) return xw_kem_mlkem768()->ct_bytes;
    return xw_kem_xwing()->ct_bytes;
}

static size_t kem_sk_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519)   return XW_X25519_BYTES;
    if (kem == ESP_IKE_KEM_MLKEM768) return xw_kem_mlkem768()->sk_bytes;
    return xw_kem_xwing()->sk_bytes;
}

static size_t kem_keygen_seed_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519)   return XW_X25519_BYTES;
    if (kem == ESP_IKE_KEM_MLKEM768) return xw_kem_mlkem768()->keygen_seed_bytes;
    return xw_kem_xwing()->keygen_seed_bytes;
}

static size_t kem_encaps_seed_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519)   return XW_X25519_BYTES;
    if (kem == ESP_IKE_KEM_MLKEM768) return xw_kem_mlkem768()->encaps_seed_bytes;
    return xw_kem_xwing()->encaps_seed_bytes;
}

static void ike_kem_keygen(esp_ike_kem_t kem, uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    if (kem == ESP_IKE_KEM_X25519) {
        memcpy(sk, seed, XW_X25519_BYTES);
        xw_x25519_base(pk, sk);
    } else if (kem == ESP_IKE_KEM_MLKEM768) {
        xw_kem_mlkem768()->keygen_derand(pk, sk, seed);
    } else {
        xw_kem_xwing()->keygen_derand(pk, sk, seed);
    }
}

static int ike_kem_encaps(esp_ike_kem_t kem, uint8_t *ct, uint8_t ss[32],
                          const uint8_t *pk, const uint8_t *eseed) {
    if (kem == ESP_IKE_KEM_X25519) {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        xw_x25519_base(ct, eseed);
        xw_x25519(ss, eseed, pk);
        return esp_ct_memeq(ss, zero, 32u) ? -1 : 0;
    }
    if (kem == ESP_IKE_KEM_MLKEM768) {
        return xw_kem_mlkem768()->encaps_derand(ct, ss, pk, eseed);
    }
    return xw_kem_xwing()->encaps_derand(ct, ss, pk, eseed);
}

static int ike_kem_decaps(esp_ike_kem_t kem, uint8_t ss[32],
                          const uint8_t *ct, const uint8_t *sk) {
    if (kem == ESP_IKE_KEM_X25519) {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        xw_x25519(ss, sk, ct);
        return esp_ct_memeq(ss, zero, 32u) ? -1 : 0;
    }
    if (kem == ESP_IKE_KEM_MLKEM768) {
        return xw_kem_mlkem768()->decaps(ss, ct, sk);
    }
    return xw_kem_xwing()->decaps(ss, ct, sk);
}

/* --------------------------------------------------------------------------
 * RFC 7296 §3.3 SA Proposal & Transform Builders / Parsers
 * -------------------------------------------------------------------------- */

static size_t write_transform(uint8_t *buf, uint8_t more, uint8_t t_type,
                              uint16_t t_id, int with_keylen256) {
    uint16_t len = with_keylen256 ? 12u : 8u;
    buf[0] = more;
    buf[1] = 0u;
    store_be16(buf + 2u, len);
    buf[4] = t_type;
    buf[5] = 0u;
    store_be16(buf + 6u, t_id);
    if (with_keylen256) {
        store_be16(buf + 8u,  IKE_ATTR_KEY_LENGTH);
        store_be16(buf + 10u, 256u);
    }
    return (size_t)len;
}

static size_t build_sa_ike_body(uint8_t *buf, uint8_t proposal_num,
                                esp_ike_aead_t aead, esp_ike_kem_t kem) {
    size_t off = 8u;
    int need_kl = (aead == ESP_IKE_AEAD_AES256_GCM);

    off += write_transform(buf + off, 3u, IKE_TRANS_ENCR, (uint16_t)aead, need_kl);
    off += write_transform(buf + off, 3u, IKE_TRANS_PRF,  IKE_PRF_HMAC_SHA2_256, 0);
    off += write_transform(buf + off, 0u, IKE_TRANS_KE,   (uint16_t)kem, 0);

    buf[0] = 0u;
    buf[1] = 0u;
    store_be16(buf + 2u, (uint16_t)off);
    buf[4] = proposal_num;
    buf[5] = IKE_PROTO_IKE;
    buf[6] = 0u;
    buf[7] = 3u;
    return off;
}

static size_t build_sa_esp_body(uint8_t *buf, uint8_t proposal_num, uint32_t spi,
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
    store_be16(buf + 2u, (uint16_t)off);
    buf[4] = proposal_num;
    buf[5] = IKE_PROTO_ESP;
    buf[6] = 4u;
    buf[7] = num_t;
    store_be32(buf + 8u, spi);
    return off;
}

static esp_ike_err_t parse_sa_body(const uint8_t *body, size_t body_len,
                                   uint8_t expected_proto,
                                   esp_ike_aead_t expected_aead,
                                   int require_prf,
                                   int require_ke, esp_ike_kem_t expected_kem,
                                   uint8_t *out_prop_num, uint32_t *out_spi) {
    size_t off = 0u;

    while (off < body_len) {
        uint8_t more_p, prop_num, proto, spi_size, num_trans;
        uint16_t prop_len;
        size_t t_off, t_end;
        uint8_t t_idx;
        int ok_encr = 0, ok_prf = !require_prf, ok_ke = !require_ke;
        uint32_t spi = 0u;

        if (off + 8u > body_len) {
            return ESP_IKE_ERR_MALFORMED;
        }
        more_p    = body[off];
        prop_len  = load_be16(body + off + 2u);
        prop_num  = body[off + 4u];
        proto     = body[off + 5u];
        spi_size  = body[off + 6u];
        num_trans = body[off + 7u];

        if (prop_len < 8u + (uint16_t)spi_size || off + (size_t)prop_len > body_len) {
            return ESP_IKE_ERR_MALFORMED;
        }
        if (spi_size == 4u) {
            spi = load_be32(body + off + 8u);
        }

        t_off = off + 8u + (size_t)spi_size;
        t_end = off + (size_t)prop_len;

        for (t_idx = 0u; t_idx < num_trans; ++t_idx) {
            uint16_t t_len, t_id;
            uint8_t t_type;
            if (t_off + 8u > t_end) {
                return ESP_IKE_ERR_MALFORMED;
            }
            t_len  = load_be16(body + t_off + 2u);
            t_type = body[t_off + 4u];
            t_id   = load_be16(body + t_off + 6u);
            if (t_len < 8u || t_off + (size_t)t_len > t_end) {
                return ESP_IKE_ERR_MALFORMED;
            }

            if (t_type == IKE_TRANS_ENCR && t_id == (uint16_t)expected_aead) {
                if (expected_aead == ESP_IKE_AEAD_AES256_GCM) {
                    if (t_len >= 12u &&
                        load_be16(body + t_off + 8u)  == IKE_ATTR_KEY_LENGTH &&
                        load_be16(body + t_off + 10u) == 256u) {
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

        if (proto == expected_proto && ok_encr && ok_prf && ok_ke) {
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

/* --------------------------------------------------------------------------
 * RFC 7296 §2.9 & §3.13 Traffic Selector Narrowing + SPD Auto-Binding
 * -------------------------------------------------------------------------- */

static esp_ike_ts_t normalize_ts(const esp_ike_ts_t *ts) {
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

    na = normalize_ts(a);
    nb = normalize_ts(b);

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

static size_t build_ts_body(uint8_t *buf, const esp_ike_ts_t *ts) {
    esp_ike_ts_t n = normalize_ts(ts);
    buf[0] = 1u;
    buf[1] = 0u;
    buf[2] = 0u;
    buf[3] = 0u;
    buf[4] = IKE_TS_IPV4_RANGE;
    buf[5] = n.ip_proto;
    store_be16(buf + 6u,  IKE_TS_IPV4_SIZE);
    store_be16(buf + 8u,  n.start_port);
    store_be16(buf + 10u, n.end_port);
    store_be32(buf + 12u, n.start_addr);
    store_be32(buf + 16u, n.end_addr);
    return 4u + IKE_TS_IPV4_SIZE;
}

static esp_ike_err_t parse_ts_body(const uint8_t *body, size_t body_len, esp_ike_ts_t *out) {
    uint16_t ts_len;
    if (body_len < 4u + IKE_TS_IPV4_SIZE || body[0] == 0u) {
        return ESP_IKE_ERR_MALFORMED;
    }
    if (body[4] != IKE_TS_IPV4_RANGE) {
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }
    ts_len = load_be16(body + 6u);
    if (ts_len != IKE_TS_IPV4_SIZE) {
        return ESP_IKE_ERR_MALFORMED;
    }
    out->ip_proto   = body[5];
    out->start_port = load_be16(body + 8u);
    out->end_port   = load_be16(body + 10u);
    out->start_addr = load_be32(body + 12u);
    out->end_addr   = load_be32(body + 16u);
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

static void bind_spd_from_negotiated_ts(esp_ike_ctx_t *ike) {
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
 * Key Schedule & Automatic Child SA Installation
 * -------------------------------------------------------------------------- */

static void derive_ike_keys(esp_ike_ctx_t *ike, const uint8_t shared_secret[32]) {
    uint8_t nonces[ESP_IKE_NONCE_SIZE * 2u];
    uint8_t skeyseed[32];
    uint8_t seed[ESP_IKE_NONCE_SIZE * 2u + 16u];
    uint8_t keymat[IKE_KEYMAT_SIZE];

    memcpy(nonces,                      ike->nonce_i, ESP_IKE_NONCE_SIZE);
    memcpy(nonces + ESP_IKE_NONCE_SIZE, ike->nonce_r, ESP_IKE_NONCE_SIZE);

    prf_hmac_sha256(nonces, sizeof(nonces), shared_secret, 32u, skeyseed);

    memcpy(seed, nonces, sizeof(nonces));
    store_be64(seed + 64u, ike->spi_i);
    store_be64(seed + 72u, ike->spi_r);

    prf_plus(skeyseed, seed, sizeof(seed), keymat, sizeof(keymat));

    memcpy(ike->sk_d,       keymat +   0u, 32u);
    memcpy(ike->sk_ei,      keymat +  32u, 32u);
    memcpy(ike->sk_ei_salt, keymat +  64u,  4u);
    memcpy(ike->sk_er,      keymat +  68u, 32u);
    memcpy(ike->sk_er_salt, keymat + 100u,  4u);
    memcpy(ike->sk_pi,      keymat + 104u, 32u);
    memcpy(ike->sk_pr,      keymat + 136u, 32u);

    esp_secure_zero(nonces, sizeof(nonces));
    esp_secure_zero(skeyseed, sizeof(skeyseed));
    esp_secure_zero(seed, sizeof(seed));
    esp_secure_zero(keymat, sizeof(keymat));
}

static esp_ike_err_t install_child_sas(esp_ike_ctx_t *ike,
                                       const uint8_t *pfs_ss, size_t pfs_ss_len,
                                       const uint8_t ni[ESP_IKE_NONCE_SIZE],
                                       const uint8_t nr[ESP_IKE_NONCE_SIZE],
                                       int is_rekey, uint64_t now_ns) {
    uint8_t seed[32u + ESP_IKE_NONCE_SIZE * 2u];
    size_t seed_len = 0u;
    uint8_t keymat[IKE_CHILD_KEYMAT_SIZE];
    const uint8_t *tx_key, *tx_salt, *rx_key, *rx_salt;
    const esp_crypto_vtable_t *aead = aead_vtable(ike->aead);
    esp_err_t rc1, rc2;

    if (aead == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }

    if (pfs_ss != NULL && pfs_ss_len > 0u) {
        memcpy(seed, pfs_ss, pfs_ss_len);
        seed_len += pfs_ss_len;
    }
    memcpy(seed + seed_len, ni, ESP_IKE_NONCE_SIZE);
    seed_len += ESP_IKE_NONCE_SIZE;
    memcpy(seed + seed_len, nr, ESP_IKE_NONCE_SIZE);
    seed_len += ESP_IKE_NONCE_SIZE;

    prf_plus(ike->sk_d, seed, seed_len, keymat, sizeof(keymat));

    if (ike->role == ESP_IKE_ROLE_INITIATOR) {
        tx_key  = keymat +  0u;
        tx_salt = keymat + 32u;
        rx_key  = keymat + 36u;
        rx_salt = keymat + 68u;
    } else {
        rx_key  = keymat +  0u;
        rx_salt = keymat + 32u;
        tx_key  = keymat + 36u;
        tx_salt = keymat + 68u;
    }

    if (!is_rekey) {
        if (esp_context_set_crypto(ike->esp, aead) != ESP_OK) {
            esp_secure_zero(seed, sizeof(seed));
            esp_secure_zero(keymat, sizeof(keymat));
            return ESP_IKE_ERR_ESP_INSTALL;
        }
        rc1 = esp_sa_install(ike->esp, ESP_DIR_INBOUND, ike->local_child_spi,
                             rx_key, rx_salt, &ike->child_lifetime, now_ns);
        rc2 = esp_sa_install(ike->esp, ESP_DIR_OUTBOUND, ike->peer_child_spi,
                             tx_key, tx_salt, &ike->child_lifetime, now_ns);
    } else {
        rc1 = esp_sa_rekey(ike->esp, ESP_DIR_INBOUND, ike->local_child_spi,
                           rx_key, rx_salt, &ike->child_lifetime,
                           ike->rekey_overlap_ns, now_ns);
        rc2 = esp_sa_rekey(ike->esp, ESP_DIR_OUTBOUND, ike->peer_child_spi,
                           tx_key, tx_salt, &ike->child_lifetime,
                           ike->rekey_overlap_ns, now_ns);
    }

    esp_secure_zero(seed, sizeof(seed));
    esp_secure_zero(keymat, sizeof(keymat));

    if (rc1 != ESP_OK || rc2 != ESP_OK) {
        return ESP_IKE_ERR_ESP_INSTALL;
    }

    bind_spd_from_negotiated_ts(ike);
    return ESP_IKE_OK;
}

static esp_ike_err_t generate_valid_child_spi(esp_ike_ctx_t *ike, uint32_t *out_spi) {
    uint8_t raw[4];
    uint32_t spi;
    if (ike->rng(ike->rng_ctx, raw, sizeof(raw)) != 0) {
        return ESP_IKE_ERR_RNG_FAILED;
    }
    spi = load_be32(raw);
    if (spi < ESP_MIN_VALID_SPI) {
        spi += ESP_MIN_VALID_SPI;
    }
    *out_spi = spi;
    return ESP_IKE_OK;
}

/* --------------------------------------------------------------------------
 * Wire Header, Notify, SK AEAD & Retransmit Cache Helpers
 * -------------------------------------------------------------------------- */

static void write_ike_hdr(uint8_t *buf, uint64_t spi_i, uint64_t spi_r,
                          uint8_t next_pl, uint8_t exch, uint8_t flags,
                          uint32_t msg_id, uint32_t total_len) {
    store_be64(buf +  0u, spi_i);
    store_be64(buf +  8u, spi_r);
    buf[16] = next_pl;
    buf[17] = ESP_IKE_VERSION;
    buf[18] = exch;
    buf[19] = flags;
    store_be32(buf + 20u, msg_id);
    store_be32(buf + 24u, total_len);
}

static size_t write_pl_hdr(uint8_t *buf, uint8_t next_pl, uint16_t pl_len) {
    buf[0] = next_pl;
    buf[1] = 0u;
    store_be16(buf + 2u, pl_len);
    return IKE_PL_HDR_SIZE;
}

static size_t write_notify_payload(uint8_t *buf, uint8_t next_pl,
                                   uint8_t proto, const uint8_t *spi, uint8_t spi_size,
                                   uint16_t notify_type,
                                   const uint8_t *data, size_t data_len) {
    uint16_t pl_len = (uint16_t)(IKE_PL_HDR_SIZE + 4u + (size_t)spi_size + data_len);
    size_t off = write_pl_hdr(buf, next_pl, pl_len);
    buf[off + 0u] = proto;
    buf[off + 1u] = spi_size;
    store_be16(buf + off + 2u, notify_type);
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

static void emit_unencrypted_notify(uint64_t spi_i, uint64_t spi_r,
                                    uint8_t exch, uint32_t msg_id,
                                    uint16_t notify_type,
                                    const uint8_t *data, size_t data_len,
                                    uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t pl_len = IKE_PL_HDR_SIZE + 4u + data_len;
    size_t total  = ESP_IKE_HDR_SIZE + pl_len;
    if (out_buf == NULL || out_len == NULL || out_cap < total) {
        return;
    }
    write_ike_hdr(out_buf, spi_i, spi_r, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                  exch, IKE_FLAG_RESPONSE, msg_id, (uint32_t)total);
    (void)write_notify_payload(out_buf + ESP_IKE_HDR_SIZE, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                               IKE_PROTO_NONE, NULL, 0u, notify_type, data, data_len);
    *out_len = total;
}

static void cache_tx_request(esp_ike_ctx_t *ike, const uint8_t *buf, size_t len, uint64_t now_ns) {
    if (len <= sizeof(ike->last_tx_buf)) {
        memcpy(ike->last_tx_buf, buf, len);
        ike->last_tx_len      = len;
        ike->awaiting_reply   = 1u;
        ike->retransmit_count = 0u;
        ike->last_tx_ns       = now_ns;
        ike->next_retransmit_ns = (now_ns > 0u && ike->retransmit_base_ns > 0u)
                                      ? (now_ns + ike->retransmit_base_ns)
                                      : 0u;
    }
}

static void clear_tx_pending(esp_ike_ctx_t *ike, uint64_t now_ns) {
    ike->awaiting_reply     = 0u;
    ike->dpd_pending        = 0u;
    ike->retransmit_count   = 0u;
    ike->next_retransmit_ns = 0u;
    ike->last_tx_len        = 0u;
    ike->last_rx_ns         = now_ns;
}

static esp_ike_err_t build_sk_message(esp_ike_ctx_t *ike, uint8_t exch, uint8_t flags,
                                      uint32_t msg_id, uint8_t first_inner_pl,
                                      const uint8_t *inner_buf, size_t inner_len,
                                      uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    const esp_crypto_vtable_t *aead = aead_vtable(ike->aead);
    const uint8_t *key  = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_ei : ike->sk_er;
    const uint8_t *salt = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_ei_salt : ike->sk_er_salt;
    size_t ct_len = inner_len + 1u;
    size_t sk_len = IKE_PL_HDR_SIZE + IKE_SK_IV_SIZE + ct_len + IKE_SK_ICV_SIZE;
    size_t total  = ESP_IKE_HDR_SIZE + sk_len;
    uint8_t nonce[12];
    uint8_t iv[IKE_SK_IV_SIZE];
    uint8_t *ct_ptr;
    uint8_t *tag_ptr;

    if (aead == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }
    if (out_cap < total || sk_len > 0xFFFFu) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    ike->sk_tx_iv += 1u;
    store_be64(iv, ike->sk_tx_iv);
    memcpy(nonce,      salt, 4u);
    memcpy(nonce + 4u, iv,   IKE_SK_IV_SIZE);

    write_ike_hdr(out_buf, ike->spi_i, ike->spi_r,
                  (uint8_t)ESP_IKE_PAYLOAD_SK, exch, flags, msg_id, (uint32_t)total);
    write_pl_hdr(out_buf + ESP_IKE_HDR_SIZE, first_inner_pl, (uint16_t)sk_len);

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

static void emit_encrypted_notify(esp_ike_ctx_t *ike, uint8_t exch, uint32_t msg_id,
                                  uint16_t notify_type,
                                  const uint8_t *data, size_t data_len,
                                  uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t inner[64];
    size_t inner_len;
    uint8_t flags;
    if (out_buf == NULL || out_len == NULL || data_len > 32u) {
        return;
    }
    inner_len = write_notify_payload(inner, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                     IKE_PROTO_NONE, NULL, 0u, notify_type, data, data_len);
    flags = (uint8_t)(IKE_FLAG_RESPONSE |
                      ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
    (void)build_sk_message(ike, exch, flags, msg_id, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                           inner, inner_len, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(inner));
}

static esp_ike_err_t open_sk_message(const esp_ike_ctx_t *ike,
                                     const uint8_t *in_buf, size_t in_len,
                                     uint8_t *out_first_pl,
                                     uint8_t *plain_out, size_t plain_cap, size_t *plain_len) {
    const esp_crypto_vtable_t *aead = aead_vtable(ike->aead);
    const uint8_t *key  = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_er : ike->sk_ei;
    const uint8_t *salt = (ike->role == ESP_IKE_ROLE_INITIATOR) ? ike->sk_er_salt : ike->sk_ei_salt;
    uint16_t sk_len;
    size_t ct_len;
    uint8_t nonce[12];
    uint8_t pad_len;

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
    sk_len        = load_be16(in_buf + ESP_IKE_HDR_SIZE + 2u);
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

static void compute_psk_auth(const esp_ike_hmac_ctx_t *init_hmac,
                             const uint8_t peer_nonce[ESP_IKE_NONCE_SIZE],
                             const uint8_t sk_p[32],
                             const uint8_t *id_body, size_t id_body_len,
                             uint8_t auth_out[32]) {
    esp_ike_hmac_ctx_t h = *init_hmac;
    uint8_t mac_id[32];

    prf_hmac_sha256(sk_p, 32u, id_body, id_body_len, mac_id);
    hmac_sha256_update(&h, peer_nonce, ESP_IKE_NONCE_SIZE);
    hmac_sha256_update(&h, mac_id, sizeof(mac_id));
    hmac_sha256_final(&h, auth_out);

    esp_secure_zero(mac_id, sizeof(mac_id));
    esp_secure_zero(&h, sizeof(h));
}

/* Parse a Notify payload body and record diagnostics / REKEY_SA / INVALID_KE_PAYLOAD. */
static void parse_notify_body(esp_ike_ctx_t *ike, const uint8_t *body, size_t body_len) {
    uint8_t proto, spi_size;
    uint16_t ntype;
    size_t data_off;

    if (body_len < 4u) {
        return;
    }
    proto    = body[0];
    spi_size = body[1];
    ntype    = load_be16(body + 2u);
    data_off = 4u + (size_t)spi_size;
    if (data_off > body_len) {
        return;
    }

    ike->last_notify_type = ntype;
    if (ntype == (uint16_t)ESP_IKE_NOTIFY_REKEY_SA && proto == IKE_PROTO_ESP && spi_size == 4u) {
        ike->rekeyed_peer_spi = load_be32(body + 4u);
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD && (body_len - data_off) >= 2u) {
        ike->peer_preferred_kem = load_be16(body + data_off);
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP && (body_len - data_off) == 20u) {
        uint8_t expected[20];
        uint64_t r_spi = (ike->state == ESP_IKE_STATE_IDLE) ? 0u : ike->spi_r;
        compute_nat_detection_hash(ike->spi_i, r_spi, ike->peer_ip, ike->peer_port, expected);
        if (!esp_ct_memeq(body + data_off, expected, 20u)) {
            ike->nat_detected_peer = 1u;
        }
    } else if (ntype == (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP && (body_len - data_off) == 20u) {
        uint8_t expected[20];
        uint64_t r_spi = (ike->state == ESP_IKE_STATE_IDLE) ? 0u : ike->spi_r;
        compute_nat_detection_hash(ike->spi_i, r_spi, ike->local_ip, ike->local_port, expected);
        if (!esp_ct_memeq(body + data_off, expected, 20u)) {
            ike->nat_detected_local = 1u;
        }
    }
}

/* --------------------------------------------------------------------------
 * Public Lifecycle & Initiation API
 * -------------------------------------------------------------------------- */

esp_ike_err_t esp_ike_init(esp_ike_ctx_t *ike, esp_context_t *esp, const esp_ike_config_t *cfg) {
    uint8_t auth_key[32];

    if (ike == NULL || esp == NULL || cfg == NULL || cfg->rng == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (cfg->psk == NULL || cfg->psk_len == 0u || cfg->psk_len > ESP_IKE_MAX_PSK_SIZE) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (cfg->local_id == NULL || cfg->local_id_len == 0u || cfg->local_id_len > ESP_IKE_MAX_ID_SIZE) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (cfg->peer_id == NULL || cfg->peer_id_len == 0u || cfg->peer_id_len > ESP_IKE_MAX_ID_SIZE) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (!kem_is_supported(cfg->kem) || aead_vtable(cfg->aead) == NULL) {
        return ESP_IKE_ERR_UNSUPPORTED;
    }

    esp_secure_zero(ike, sizeof(*ike));
    ike->esp                   = esp;
    ike->spd                   = cfg->spd;
    ike->state                 = ESP_IKE_STATE_IDLE;
    ike->role                  = cfg->role;
    ike->aead                  = cfg->aead;
    ike->kem                   = cfg->kem;
    ike->id_type               = (cfg->id_type == 0) ? ESP_IKE_ID_FQDN : cfg->id_type;
    ike->selected_proposal_num = 1u;
    ike->psk_len               = cfg->psk_len;
    ike->local_id_len          = cfg->local_id_len;
    ike->peer_id_len           = cfg->peer_id_len;
    ike->local_ts              = normalize_ts(&cfg->local_ts);
    ike->remote_ts             = normalize_ts(&cfg->remote_ts);
    ike->child_lifetime        = cfg->child_lifetime;
    ike->rekey_overlap_ns      = cfg->rekey_overlap_ns;
    ike->retransmit_base_ns        = cfg->retransmit_base_ns;
    ike->max_retransmits           = (cfg->max_retransmits == 0u) ? ESP_IKE_DEFAULT_MAX_RETX : cfg->max_retransmits;
    ike->dpd_interval_ns           = cfg->dpd_interval_ns;
    ike->enable_natt               = cfg->enable_natt ? 1u : 0u;
    ike->local_ip                  = cfg->local_ip;
    ike->local_port                = (cfg->local_port == 0u && ike->enable_natt) ? 4500u : cfg->local_port;
    ike->peer_ip                   = cfg->peer_ip;
    ike->peer_port                 = (cfg->peer_port == 0u && ike->enable_natt) ? 4500u : cfg->peer_port;
    ike->nat_keepalive_interval_ns = (cfg->nat_keepalive_interval_ns == 0u && ike->enable_natt)
                                         ? ESP_IKE_DEFAULT_NAT_KA_NS
                                         : cfg->nat_keepalive_interval_ns;
    ike->rng                       = cfg->rng;
    ike->rng_ctx               = cfg->rng_ctx;

    memcpy(ike->psk,      cfg->psk,      cfg->psk_len);
    memcpy(ike->local_id, cfg->local_id, cfg->local_id_len);
    memcpy(ike->peer_id,  cfg->peer_id,  cfg->peer_id_len);

    prf_hmac_sha256(ike->psk, ike->psk_len,
                    (const uint8_t *)IKE_KEY_PAD, IKE_KEY_PAD_LEN, auth_key);
    hmac_sha256_init(&ike->auth_i_hmac, auth_key, sizeof(auth_key));
    hmac_sha256_init(&ike->auth_r_hmac, auth_key, sizeof(auth_key));
    esp_secure_zero(auth_key, sizeof(auth_key));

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
    size_t sa_body_len, sa_pl_len, ke_pl_len, ni_pl_len, nat_pl_len, pk_len, total, off;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ike->role != ESP_IKE_ROLE_INITIATOR || ike->state != ESP_IKE_STATE_IDLE) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    pk_len      = kem_pk_len(ike->kem);
    sa_body_len = build_sa_ike_body(sa_body, 1u, ike->aead, ike->kem);
    sa_pl_len   = IKE_PL_HDR_SIZE + sa_body_len;
    ke_pl_len   = IKE_PL_HDR_SIZE + 4u + pk_len;
    ni_pl_len   = IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE;
    nat_pl_len  = ike->enable_natt ? (2u * (IKE_PL_HDR_SIZE + 4u + 20u)) : 0u;
    total       = ESP_IKE_HDR_SIZE + sa_pl_len + ke_pl_len + ni_pl_len + nat_pl_len;

    if (out_cap < total + (ike->enable_natt ? ESP_IKE_NATT_MARKER_SIZE : 0u)) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    if (ike->rng(ike->rng_ctx, spi_bytes, sizeof(spi_bytes)) != 0 ||
        ike->rng(ike->rng_ctx, ike->nonce_i, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, seed, kem_keygen_seed_len(ike->kem)) != 0) {
        esp_secure_zero(seed, sizeof(seed));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    ike->spi_i = load_be64(spi_bytes);
    if (ike->spi_i == 0u) {
        ike->spi_i = 1u;
    }
    ike->spi_r = 0u;

    ike_kem_keygen(ike->kem, pk, ike->kem_sk, seed);
    ike->kem_sk_len = kem_sk_len(ike->kem);
    esp_secure_zero(seed, sizeof(seed));

    write_ike_hdr(out_buf, ike->spi_i, 0u, (uint8_t)ESP_IKE_PAYLOAD_SA,
                  (uint8_t)ESP_IKE_EXCH_SA_INIT, IKE_FLAG_INITIATOR,
                  0u, (uint32_t)total);

    off = ESP_IKE_HDR_SIZE;
    off += write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_KE, (uint16_t)sa_pl_len);
    memcpy(out_buf + off, sa_body, sa_body_len);
    off += sa_body_len;

    off += write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONCE, (uint16_t)ke_pl_len);
    store_be16(out_buf + off,      (uint16_t)ike->kem);
    store_be16(out_buf + off + 2u, 0u);
    memcpy(out_buf + off + 4u, pk, pk_len);
    off += 4u + pk_len;

    off += write_pl_hdr(out_buf + off,
                        ike->enable_natt ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                        (uint16_t)ni_pl_len);
    memcpy(out_buf + off, ike->nonce_i, ESP_IKE_NONCE_SIZE);
    off += ESP_IKE_NONCE_SIZE;

    if (ike->enable_natt) {
        compute_nat_detection_hash(ike->spi_i, 0u, ike->local_ip, ike->local_port, nat_src);
        compute_nat_detection_hash(ike->spi_i, 0u, ike->peer_ip,  ike->peer_port,  nat_dst);
        off += write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                    IKE_PROTO_NONE, NULL, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP, nat_src, 20u);
        (void)write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   IKE_PROTO_NONE, NULL, 0u,
                                   (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP, nat_dst, 20u);
    }

    /* Transcript AUTH hash covers raw IKEv2 message WITHOUT the 4-byte Non-ESP marker */
    hmac_sha256_update(&ike->auth_i_hmac, out_buf, total);

    *out_len = total;
    err = natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    cache_tx_request(ike, out_buf, *out_len, 0u);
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

    ike->spi_i = load_be64(in_buf);
    if (ike->spi_i == 0u || load_be64(in_buf + 8u) != 0u) {
        return ESP_IKE_ERR_BAD_SPI;
    }

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > in_len) {
            emit_unencrypted_notify(ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_INVALID_SYNTAX, NULL, 0u,
                                    out_buf, out_cap, out_len);
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = in_buf[off];
        pl_flags = in_buf[off + 1u];
        pl_len   = load_be16(in_buf + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > in_len) {
            emit_unencrypted_notify(ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_INVALID_SYNTAX, NULL, 0u,
                                    out_buf, out_cap, out_len);
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = parse_sa_body(in_buf + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_IKE, ike->aead, 1, 1, ike->kem,
                                &ike->selected_proposal_num, NULL);
            if (err != ESP_IKE_OK) {
                emit_unencrypted_notify(ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                        (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN, NULL, 0u,
                                        out_buf, out_cap, out_len);
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u) {
                return ESP_IKE_ERR_MALFORMED;
            }
            if (load_be16(in_buf + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
                uint8_t pref[2];
                store_be16(pref, (uint16_t)ike->kem);
                emit_unencrypted_notify(ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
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
            parse_notify_body(ike, in_buf + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            emit_unencrypted_notify(ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD,
                                    &pl_type, 1u, out_buf, out_cap, out_len);
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_ni || peer_pk == NULL || peer_pk_len != kem_pk_len(ike->kem)) {
        emit_unencrypted_notify(ike->spi_i, 0u, (uint8_t)ESP_IKE_EXCH_SA_INIT, 0u,
                                (uint16_t)ESP_IKE_NOTIFY_INVALID_SYNTAX, NULL, 0u,
                                out_buf, out_cap, out_len);
        return ESP_IKE_ERR_MALFORMED;
    }

    hmac_sha256_update(&ike->auth_i_hmac, in_buf, in_len);

    ct_len      = kem_ct_len(ike->kem);
    sa_body_len = build_sa_ike_body(sa_body, ike->selected_proposal_num, ike->aead, ike->kem);
    sa_pl_len   = IKE_PL_HDR_SIZE + sa_body_len;
    ke_pl_len   = IKE_PL_HDR_SIZE + 4u + ct_len;
    nr_pl_len   = IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE;
    total       = ESP_IKE_HDR_SIZE + sa_pl_len + ke_pl_len + nr_pl_len +
                  (ike->enable_natt ? (2u * (IKE_PL_HDR_SIZE + 4u + 20u)) : 0u);
    if (out_cap < total + (ike->enable_natt ? ESP_IKE_NATT_MARKER_SIZE : 0u)) {
        return ESP_IKE_ERR_BUFFER_TOO_SMALL;
    }

    if (ike->rng(ike->rng_ctx, spi_bytes, sizeof(spi_bytes)) != 0 ||
        ike->rng(ike->rng_ctx, ike->nonce_r, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, eseed, kem_encaps_seed_len(ike->kem)) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    ike->spi_r = load_be64(spi_bytes);
    if (ike->spi_r == 0u) {
        ike->spi_r = 1u;
    }

    if (ike_kem_encaps(ike->kem, ct, ss, peer_pk, eseed) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(ss, sizeof(ss));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(eseed, sizeof(eseed));

    derive_ike_keys(ike, ss);
    esp_secure_zero(ss, sizeof(ss));

    write_ike_hdr(out_buf, ike->spi_i, ike->spi_r, (uint8_t)ESP_IKE_PAYLOAD_SA,
                  (uint8_t)ESP_IKE_EXCH_SA_INIT, IKE_FLAG_RESPONSE,
                  0u, (uint32_t)total);

    off = ESP_IKE_HDR_SIZE;
    off += write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_KE, (uint16_t)sa_pl_len);
    memcpy(out_buf + off, sa_body, sa_body_len);
    off += sa_body_len;

    off += write_pl_hdr(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONCE, (uint16_t)ke_pl_len);
    store_be16(out_buf + off,      (uint16_t)ike->kem);
    store_be16(out_buf + off + 2u, 0u);
    memcpy(out_buf + off + 4u, ct, ct_len);
    off += 4u + ct_len;

    off += write_pl_hdr(out_buf + off,
                        ike->enable_natt ? (uint8_t)ESP_IKE_PAYLOAD_NOTIFY : (uint8_t)ESP_IKE_PAYLOAD_NONE,
                        (uint16_t)nr_pl_len);
    memcpy(out_buf + off, ike->nonce_r, ESP_IKE_NONCE_SIZE);
    off += ESP_IKE_NONCE_SIZE;

    if (ike->enable_natt) {
        uint8_t nat_src[20], nat_dst[20];
        compute_nat_detection_hash(ike->spi_i, ike->spi_r, ike->local_ip, ike->local_port, nat_src);
        compute_nat_detection_hash(ike->spi_i, ike->spi_r, ike->peer_ip,  ike->peer_port,  nat_dst);
        off += write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                                    IKE_PROTO_NONE, NULL, 0u,
                                    (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP, nat_src, 20u);
        (void)write_notify_payload(out_buf + off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   IKE_PROTO_NONE, NULL, 0u,
                                   (uint16_t)ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP, nat_dst, 20u);
    }

    hmac_sha256_update(&ike->auth_r_hmac, out_buf, total);

    ike->last_rx_ns     = now_ns;
    ike->next_rx_msg_id = 1u;
    ike->next_tx_msg_id = 1u;
    ike->state          = ESP_IKE_STATE_INIT_DONE;
    *out_len            = total;
    return natt_prepend_marker(ike, out_buf, out_cap, out_len);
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

    uint8_t inner[512];
    uint8_t id_body[4u + ESP_IKE_MAX_ID_SIZE];
    uint8_t auth_digest[32];
    uint8_t sa_body[64];
    uint8_t tsi_body[24], tsr_body[24];
    size_t id_body_len, sa_body_len, tsi_len, tsr_len;
    size_t inner_off = 0u;
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (load_be64(in_buf) != ike->spi_i) {
        return ESP_IKE_ERR_BAD_SPI;
    }
    ike->spi_r = load_be64(in_buf + 8u);

    while (pl_type != (uint8_t)ESP_IKE_PAYLOAD_NONE) {
        uint8_t next_pl, pl_flags;
        uint16_t pl_len;
        if (off + IKE_PL_HDR_SIZE > in_len) {
            return ESP_IKE_ERR_MALFORMED;
        }
        next_pl  = in_buf[off];
        pl_flags = in_buf[off + 1u];
        pl_len   = load_be16(in_buf + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > in_len) {
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = parse_sa_body(in_buf + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_IKE, ike->aead, 1, 1, ike->kem,
                                &ike->selected_proposal_num, NULL);
            if (err != ESP_IKE_OK) {
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                load_be16(in_buf + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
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
            parse_notify_body(ike, in_buf + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_nr || peer_ct == NULL || peer_ct_len != kem_ct_len(ike->kem)) {
        if (ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN ||
            ike->last_notify_type == (uint16_t)ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD) {
            return ESP_IKE_ERR_UNSUPPORTED;
        }
        return ESP_IKE_ERR_MALFORMED;
    }

    ike->spi_r = load_be64(in_buf + 8u);
    if (ike->spi_r == 0u) {
        return ESP_IKE_ERR_BAD_SPI;
    }

    if (ike_kem_decaps(ike->kem, ss, peer_ct, ike->kem_sk) != 0) {
        esp_secure_zero(ss, sizeof(ss));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(ike->kem_sk, sizeof(ike->kem_sk));
    ike->kem_sk_len = 0u;

    derive_ike_keys(ike, ss);
    esp_secure_zero(ss, sizeof(ss));

    hmac_sha256_update(&ike->auth_r_hmac, in_buf, in_len);

    err = generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        return err;
    }

    id_body[0] = (uint8_t)ike->id_type;
    id_body[1] = 0u;
    id_body[2] = 0u;
    id_body[3] = 0u;
    memcpy(id_body + 4u, ike->local_id, ike->local_id_len);
    id_body_len = 4u + ike->local_id_len;

    compute_psk_auth(&ike->auth_i_hmac, ike->nonce_r, ike->sk_pi,
                     id_body, id_body_len, auth_digest);

    sa_body_len = build_sa_esp_body(sa_body, 1u, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 0, ike->kem);
    tsi_len     = build_ts_body(tsi_body, &ike->local_ts);
    tsr_len     = build_ts_body(tsr_body, &ike->remote_ts);

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_AUTH,
                              (uint16_t)(IKE_PL_HDR_SIZE + id_body_len));
    memcpy(inner + inner_off, id_body, id_body_len);
    inner_off += id_body_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_SA,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + 32u));
    inner[inner_off + 0u] = IKE_AUTH_METHOD_PSK;
    inner[inner_off + 1u] = 0u;
    inner[inner_off + 2u] = 0u;
    inner[inner_off + 3u] = 0u;
    memcpy(inner + inner_off + 4u, auth_digest, 32u);
    inner_off += 4u + 32u;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    err = build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_AUTH, IKE_FLAG_INITIATOR,
                           1u, (uint8_t)ESP_IKE_PAYLOAD_IDI,
                           inner, inner_off, out_buf, out_cap, out_len);

    esp_secure_zero(inner, sizeof(inner));
    esp_secure_zero(auth_digest, sizeof(auth_digest));

    if (err != ESP_IKE_OK) {
        return err;
    }

    err = natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    clear_tx_pending(ike, now_ns);
    cache_tx_request(ike, out_buf, *out_len, now_ns);
    ike->next_tx_msg_id = 2u;
    ike->next_rx_msg_id = 1u;
    ike->state          = ESP_IKE_STATE_AUTH_SENT;
    return ESP_IKE_OK;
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
    uint32_t peer_spi = 0u;
    uint8_t child_prop_num = 1u;
    esp_ike_ts_t peer_tsi, peer_tsr, narrowed_tsi, narrowed_tsr;
    int got_sa = 0, got_tsi = 0, got_tsr = 0;

    uint8_t expected_auth[32];
    uint8_t idr_body[4u + ESP_IKE_MAX_ID_SIZE];
    uint8_t auth_r[32];
    uint8_t sa_body[64], tsi_body[24], tsr_body[24];
    size_t idr_body_len, sa_body_len, tsi_len, tsr_len;
    uint8_t inner[512];
    size_t inner_off = 0u;
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    err = open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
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
        pl_len   = load_be16(plain + off + 2u);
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
            if (pl_len != IKE_PL_HDR_SIZE + 4u + 32u ||
                plain[off + IKE_PL_HDR_SIZE] != IKE_AUTH_METHOD_PSK) {
                esp_secure_zero(plain, sizeof(plain));
                emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
                                      (uint16_t)ESP_IKE_NOTIFY_AUTHENTICATION_FAILED,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return ESP_IKE_ERR_AUTH_FAILED;
            }
            peer_auth = plain + off + IKE_PL_HDR_SIZE + 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_ESP, ike->aead, 0, 0, ike->kem,
                                &child_prop_num, &peer_spi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
                                      (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSI) {
            err = parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE, &peer_tsi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
                                      (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return err;
            }
            got_tsi = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSR) {
            err = parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE, &peer_tsr);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
                                      (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return err;
            }
            got_tsr = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(plain));
            emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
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
        emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
                              (uint16_t)ESP_IKE_NOTIFY_AUTHENTICATION_FAILED,
                              NULL, 0u, out_buf, out_cap, out_len);
        return ESP_IKE_ERR_AUTH_FAILED;
    }

    compute_psk_auth(&ike->auth_i_hmac, ike->nonce_r, ike->sk_pi,
                     idi_body, idi_body_len, expected_auth);
    if (!esp_ct_memeq(peer_auth, expected_auth, 32u)) {
        esp_secure_zero(expected_auth, sizeof(expected_auth));
        esp_secure_zero(plain, sizeof(plain));
        emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
                              (uint16_t)ESP_IKE_NOTIFY_AUTHENTICATION_FAILED,
                              NULL, 0u, out_buf, out_cap, out_len);
        return ESP_IKE_ERR_AUTH_FAILED;
    }
    esp_secure_zero(expected_auth, sizeof(expected_auth));
    esp_secure_zero(plain, sizeof(plain));

    /* RFC 7296 §2.9 Traffic Selector Narrowing */
    if (esp_ike_ts_narrow(&peer_tsi, &ike->remote_ts, &narrowed_tsi) != ESP_IKE_OK ||
        esp_ike_ts_narrow(&peer_tsr, &ike->local_ts,  &narrowed_tsr) != ESP_IKE_OK) {
        emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_AUTH, 1u,
                              (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                              NULL, 0u, out_buf, out_cap, out_len);
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }
    ike->negotiated_tsi = narrowed_tsi;
    ike->negotiated_tsr = narrowed_tsr;

    ike->peer_child_spi = peer_spi;
    err = generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        return err;
    }

    err = install_child_sas(ike, NULL, 0u, ike->nonce_i, ike->nonce_r, 0, now_ns);
    if (err != ESP_IKE_OK) {
        return err;
    }

    idr_body[0] = (uint8_t)ike->id_type;
    idr_body[1] = 0u;
    idr_body[2] = 0u;
    idr_body[3] = 0u;
    memcpy(idr_body + 4u, ike->local_id, ike->local_id_len);
    idr_body_len = 4u + ike->local_id_len;

    compute_psk_auth(&ike->auth_r_hmac, ike->nonce_i, ike->sk_pr,
                     idr_body, idr_body_len, auth_r);

    sa_body_len = build_sa_esp_body(sa_body, child_prop_num, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 0, ike->kem);
    tsi_len     = build_ts_body(tsi_body, &ike->negotiated_tsi);
    tsr_len     = build_ts_body(tsr_body, &ike->negotiated_tsr);

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_AUTH,
                              (uint16_t)(IKE_PL_HDR_SIZE + idr_body_len));
    memcpy(inner + inner_off, idr_body, idr_body_len);
    inner_off += idr_body_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_SA,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + 32u));
    inner[inner_off + 0u] = IKE_AUTH_METHOD_PSK;
    inner[inner_off + 1u] = 0u;
    inner[inner_off + 2u] = 0u;
    inner[inner_off + 3u] = 0u;
    memcpy(inner + inner_off + 4u, auth_r, 32u);
    inner_off += 4u + 32u;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    err = build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_AUTH, IKE_FLAG_RESPONSE,
                           1u, (uint8_t)ESP_IKE_PAYLOAD_IDR,
                           inner, inner_off, out_buf, out_cap, out_len);

    esp_secure_zero(inner, sizeof(inner));
    esp_secure_zero(auth_r, sizeof(auth_r));
    esp_secure_zero(&ike->auth_i_hmac, sizeof(ike->auth_i_hmac));
    esp_secure_zero(&ike->auth_r_hmac, sizeof(ike->auth_r_hmac));

    if (err != ESP_IKE_OK) {
        return err;
    }

    ike->last_rx_ns     = now_ns;
    ike->last_nat_ka_ns = now_ns;
    ike->next_rx_msg_id = 2u;
    ike->next_tx_msg_id = 2u;
    ike->state          = ESP_IKE_STATE_ESTABLISHED;
    *out_event          = ESP_IKE_EVENT_SA_ESTABLISHED;
    return natt_prepend_marker(ike, out_buf, out_cap, out_len);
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
    uint32_t peer_spi = 0u;
    esp_ike_ts_t resp_tsi, resp_tsr, chk_tsi, chk_tsr;
    int got_sa = 0, got_tsi = 0, got_tsr = 0;

    uint8_t expected_auth[32];
    esp_ike_err_t err;

    err = open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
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
        pl_len   = load_be16(plain + off + 2u);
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
            if (pl_len != IKE_PL_HDR_SIZE + 4u + 32u ||
                plain[off + IKE_PL_HDR_SIZE] != IKE_AUTH_METHOD_PSK) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_AUTH_FAILED;
            }
            peer_auth = plain + off + IKE_PL_HDR_SIZE + 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_ESP, ike->aead, 0, 0, ike->kem,
                                NULL, &peer_spi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSI) {
            if (parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &resp_tsi) != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_TS_UNACCEPTABLE;
            }
            got_tsi = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSR) {
            if (parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &resp_tsr) != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_TS_UNACCEPTABLE;
            }
            got_tsr = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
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

    compute_psk_auth(&ike->auth_r_hmac, ike->nonce_i, ike->sk_pr,
                     idr_body, idr_body_len, expected_auth);
    if (!esp_ct_memeq(peer_auth, expected_auth, 32u)) {
        esp_secure_zero(expected_auth, sizeof(expected_auth));
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_AUTH_FAILED;
    }

    esp_secure_zero(expected_auth, sizeof(expected_auth));
    esp_secure_zero(plain, sizeof(plain));
    esp_secure_zero(&ike->auth_i_hmac, sizeof(ike->auth_i_hmac));
    esp_secure_zero(&ike->auth_r_hmac, sizeof(ike->auth_r_hmac));

    /* Verify Responder's narrowed TS is within our proposed policy */
    if (esp_ike_ts_narrow(&resp_tsi, &ike->local_ts,  &chk_tsi) != ESP_IKE_OK ||
        esp_ike_ts_narrow(&resp_tsr, &ike->remote_ts, &chk_tsr) != ESP_IKE_OK) {
        return ESP_IKE_ERR_TS_UNACCEPTABLE;
    }
    ike->negotiated_tsi = chk_tsi;
    ike->negotiated_tsr = chk_tsr;

    ike->peer_child_spi = peer_spi;
    err = install_child_sas(ike, NULL, 0u, ike->nonce_i, ike->nonce_r, 0, now_ns);
    if (err != ESP_IKE_OK) {
        return err;
    }

    clear_tx_pending(ike, now_ns);
    ike->last_nat_ka_ns = now_ns;
    ike->next_rx_msg_id = 2u;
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
    uint8_t inner[ESP_IKE_MAX_MSG_SIZE];
    size_t sa_body_len, tsi_len, tsr_len, pk_len;
    size_t inner_off = 0u;
    uint32_t old_local_spi;
    uint8_t flags;
    esp_ike_err_t err;

    if (ike == NULL || out_buf == NULL || out_len == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }
    if (ike->state != ESP_IKE_STATE_ESTABLISHED) {
        return ESP_IKE_ERR_INVALID_STATE;
    }

    old_local_spi = ike->local_child_spi;
    store_be32(old_spi_be, old_local_spi);

    err = generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        return err;
    }

    if (ike->rng(ike->rng_ctx, ike->nonce_i, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, seed, kem_keygen_seed_len(ike->kem)) != 0) {
        esp_secure_zero(seed, sizeof(seed));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    pk_len = kem_pk_len(ike->kem);
    ike_kem_keygen(ike->kem, pk, ike->kem_sk, seed);
    ike->kem_sk_len = kem_sk_len(ike->kem);
    esp_secure_zero(seed, sizeof(seed));

    sa_body_len = build_sa_esp_body(sa_body, 1u, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 1, ike->kem);
    tsi_len     = build_ts_body(tsi_body, &ike->negotiated_tsi);
    tsr_len     = build_ts_body(tsr_body, &ike->negotiated_tsr);

    /* RFC 7296 §1.3.3: N(REKEY_SA) | SA | Ni | KEi | TSi | TSr */
    inner_off += write_notify_payload(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_SA,
                                      IKE_PROTO_ESP, old_spi_be, 4u,
                                      (uint16_t)ESP_IKE_NOTIFY_REKEY_SA, NULL, 0u);

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONCE,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_KE,
                              (uint16_t)(IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE));
    memcpy(inner + inner_off, ike->nonce_i, ESP_IKE_NONCE_SIZE);
    inner_off += ESP_IKE_NONCE_SIZE;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + pk_len));
    store_be16(inner + inner_off,      (uint16_t)ike->kem);
    store_be16(inner + inner_off + 2u, 0u);
    memcpy(inner + inner_off + 4u, pk, pk_len);
    inner_off += 4u + pk_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    flags = (ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u;
    err = build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, flags,
                           ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_NOTIFY,
                           inner, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(inner));

    if (err != ESP_IKE_OK) {
        return err;
    }

    err = natt_prepend_marker(ike, out_buf, out_cap, out_len);
    if (err != ESP_IKE_OK) {
        return err;
    }

    cache_tx_request(ike, out_buf, *out_len, 0u);
    ike->state = ESP_IKE_STATE_REKEY_SENT;
    return ESP_IKE_OK;
}

static esp_ike_err_t handle_create_child_req(esp_ike_ctx_t *ike,
                                             const uint8_t *in_buf, size_t in_len,
                                             uint32_t msg_id, uint64_t now_ns,
                                             uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                             esp_ike_event_t *out_event) {
    uint8_t plain[ESP_IKE_MAX_MSG_SIZE];
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;

    uint32_t peer_spi = 0u;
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
    uint8_t inner[ESP_IKE_MAX_MSG_SIZE];
    size_t sa_body_len, tsi_len, tsr_len, ct_len;
    size_t inner_off = 0u;
    uint8_t flags;
    esp_ike_err_t err;

    if (out_buf == NULL) {
        return ESP_IKE_ERR_INVALID_ARG;
    }

    err = open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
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
        pl_len   = load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_ESP, ike->aead, 0, 1, ike->kem,
                                &prop_num, &peer_spi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                      (uint16_t)ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN,
                                      NULL, 0u, out_buf, out_cap, out_len);
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONCE) {
            if (pl_len != IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            memcpy(peer_nonce, plain + off + IKE_PL_HDR_SIZE, ESP_IKE_NONCE_SIZE);
            got_nonce = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                load_be16(plain + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_pk     = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_pk_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSI) {
            if (parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &req_tsi) == ESP_IKE_OK) {
                got_tsi = 1;
            }
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_TSR) {
            if (parse_ts_body(plain + off + IKE_PL_HDR_SIZE,
                              (size_t)pl_len - IKE_PL_HDR_SIZE, &req_tsr) == ESP_IKE_OK) {
                got_tsr = 1;
            }
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if ((pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(plain));
            emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                  (uint16_t)ESP_IKE_NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD,
                                  &pl_type, 1u, out_buf, out_cap, out_len);
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_nonce || peer_spi < ESP_MIN_VALID_SPI ||
        peer_pk == NULL || peer_pk_len != kem_pk_len(ike->kem)) {
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_MALFORMED;
    }

    if (got_tsi && got_tsr) {
        esp_ike_ts_t n_tsi, n_tsr;
        if (esp_ike_ts_narrow(&req_tsi, &ike->remote_ts, &n_tsi) != ESP_IKE_OK ||
            esp_ike_ts_narrow(&req_tsr, &ike->local_ts,  &n_tsr) != ESP_IKE_OK) {
            esp_secure_zero(plain, sizeof(plain));
            emit_encrypted_notify(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, msg_id,
                                  (uint16_t)ESP_IKE_NOTIFY_TS_UNACCEPTABLE,
                                  NULL, 0u, out_buf, out_cap, out_len);
            return ESP_IKE_ERR_TS_UNACCEPTABLE;
        }
        ike->negotiated_tsi = n_tsi;
        ike->negotiated_tsr = n_tsr;
    }

    if (ike->rng(ike->rng_ctx, local_nonce, ESP_IKE_NONCE_SIZE) != 0 ||
        ike->rng(ike->rng_ctx, eseed, kem_encaps_seed_len(ike->kem)) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_RNG_FAILED;
    }

    if (ike_kem_encaps(ike->kem, ct, ss, peer_pk, eseed) != 0) {
        esp_secure_zero(eseed, sizeof(eseed));
        esp_secure_zero(ss, sizeof(ss));
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(eseed, sizeof(eseed));
    esp_secure_zero(plain, sizeof(plain));

    ike->peer_child_spi = peer_spi;
    err = generate_valid_child_spi(ike, &ike->local_child_spi);
    if (err != ESP_IKE_OK) {
        esp_secure_zero(ss, sizeof(ss));
        return err;
    }

    err = install_child_sas(ike, ss, sizeof(ss), peer_nonce, local_nonce, 1, now_ns);
    esp_secure_zero(ss, sizeof(ss));
    if (err != ESP_IKE_OK) {
        return err;
    }

    ct_len      = kem_ct_len(ike->kem);
    sa_body_len = build_sa_esp_body(sa_body, prop_num, ike->local_child_spi,
                                    ike->aead, ike->esp->enable_esn, 1, ike->kem);
    tsi_len     = build_ts_body(tsi_body, &ike->negotiated_tsi);
    tsr_len     = build_ts_body(tsr_body, &ike->negotiated_tsr);

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONCE,
                              (uint16_t)(IKE_PL_HDR_SIZE + sa_body_len));
    memcpy(inner + inner_off, sa_body, sa_body_len);
    inner_off += sa_body_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_KE,
                              (uint16_t)(IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE));
    memcpy(inner + inner_off, local_nonce, ESP_IKE_NONCE_SIZE);
    inner_off += ESP_IKE_NONCE_SIZE;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSI,
                              (uint16_t)(IKE_PL_HDR_SIZE + 4u + ct_len));
    store_be16(inner + inner_off,      (uint16_t)ike->kem);
    store_be16(inner + inner_off + 2u, 0u);
    memcpy(inner + inner_off + 4u, ct, ct_len);
    inner_off += 4u + ct_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_TSR,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsi_len));
    memcpy(inner + inner_off, tsi_body, tsi_len);
    inner_off += tsi_len;

    inner_off += write_pl_hdr(inner + inner_off, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                              (uint16_t)(IKE_PL_HDR_SIZE + tsr_len));
    memcpy(inner + inner_off, tsr_body, tsr_len);
    inner_off += tsr_len;

    flags = (uint8_t)(IKE_FLAG_RESPONSE |
                      ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
    err = build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA, flags,
                           msg_id, (uint8_t)ESP_IKE_PAYLOAD_SA,
                           inner, inner_off, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(inner));

    if (err != ESP_IKE_OK) {
        return err;
    }

    ike->last_rx_ns     = now_ns;
    ike->next_rx_msg_id = msg_id + 1u;
    ike->rekey_count   += 1u;
    *out_event          = ESP_IKE_EVENT_CHILD_SA_REKEYED;
    return natt_prepend_marker(ike, out_buf, out_cap, out_len);
}

static esp_ike_err_t handle_create_child_resp(esp_ike_ctx_t *ike,
                                              const uint8_t *in_buf, size_t in_len,
                                              uint64_t now_ns,
                                              esp_ike_event_t *out_event) {
    uint8_t plain[ESP_IKE_MAX_MSG_SIZE];
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    size_t off = 0u;

    uint32_t peer_spi = 0u;
    const uint8_t *peer_ct = NULL;
    size_t peer_ct_len = 0u;
    uint8_t peer_nonce[ESP_IKE_NONCE_SIZE];
    int got_sa = 0, got_nonce = 0;
    uint8_t ss[32];
    esp_ike_err_t err;

    err = open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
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
        pl_len   = load_be16(plain + off + 2u);
        if (pl_len < IKE_PL_HDR_SIZE || off + (size_t)pl_len > plain_len) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_MALFORMED;
        }

        if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_SA) {
            err = parse_sa_body(plain + off + IKE_PL_HDR_SIZE,
                                (size_t)pl_len - IKE_PL_HDR_SIZE,
                                IKE_PROTO_ESP, ike->aead, 0, 1, ike->kem,
                                NULL, &peer_spi);
            if (err != ESP_IKE_OK) {
                esp_secure_zero(plain, sizeof(plain));
                return err;
            }
            got_sa = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONCE) {
            if (pl_len != IKE_PL_HDR_SIZE + ESP_IKE_NONCE_SIZE) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_MALFORMED;
            }
            memcpy(peer_nonce, plain + off + IKE_PL_HDR_SIZE, ESP_IKE_NONCE_SIZE);
            got_nonce = 1;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_KE) {
            if (pl_len < IKE_PL_HDR_SIZE + 4u ||
                load_be16(plain + off + IKE_PL_HDR_SIZE) != (uint16_t)ike->kem) {
                esp_secure_zero(plain, sizeof(plain));
                return ESP_IKE_ERR_UNSUPPORTED;
            }
            peer_ct     = plain + off + IKE_PL_HDR_SIZE + 4u;
            peer_ct_len = (size_t)pl_len - IKE_PL_HDR_SIZE - 4u;
        } else if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NOTIFY) {
            parse_notify_body(ike, plain + off + IKE_PL_HDR_SIZE, (size_t)pl_len - IKE_PL_HDR_SIZE);
        } else if (pl_type != (uint8_t)ESP_IKE_PAYLOAD_TSI &&
                   pl_type != (uint8_t)ESP_IKE_PAYLOAD_TSR &&
                   (pl_flags & IKE_PL_FLAG_CRITICAL) != 0u) {
            esp_secure_zero(plain, sizeof(plain));
            return ESP_IKE_ERR_CRITICAL_PAYLOAD;
        }

        off += (size_t)pl_len;
        pl_type = next_pl;
    }

    if (!got_sa || !got_nonce || peer_spi < ESP_MIN_VALID_SPI ||
        peer_ct == NULL || peer_ct_len != kem_ct_len(ike->kem)) {
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_MALFORMED;
    }

    if (ike_kem_decaps(ike->kem, ss, peer_ct, ike->kem_sk) != 0) {
        esp_secure_zero(ss, sizeof(ss));
        esp_secure_zero(plain, sizeof(plain));
        return ESP_IKE_ERR_CRYPTO;
    }
    esp_secure_zero(ike->kem_sk, sizeof(ike->kem_sk));
    ike->kem_sk_len = 0u;
    esp_secure_zero(plain, sizeof(plain));

    ike->peer_child_spi = peer_spi;

    err = install_child_sas(ike, ss, sizeof(ss), ike->nonce_i, peer_nonce, 1, now_ns);
    esp_secure_zero(ss, sizeof(ss));
    if (err != ESP_IKE_OK) {
        return err;
    }

    clear_tx_pending(ike, now_ns);
    ike->next_tx_msg_id += 1u;
    ike->rekey_count    += 1u;
    ike->state           = ESP_IKE_STATE_ESTABLISHED;
    *out_event           = ESP_IKE_EVENT_CHILD_SA_REKEYED;
    return ESP_IKE_OK;
}

/* --------------------------------------------------------------------------
 * INFORMATIONAL: DPD Liveness (RFC 7296 §2.4) & Delete / Teardown
 * -------------------------------------------------------------------------- */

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

    write_pl_hdr(inner, (uint8_t)ESP_IKE_PAYLOAD_NONE, (uint16_t)(IKE_PL_HDR_SIZE + 4u));
    inner[4] = IKE_PROTO_IKE;
    inner[5] = 0u;
    store_be16(inner + 6u, 0u);

    flags = (ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u;
    err = build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                           ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_DELETE,
                           inner, IKE_PL_HDR_SIZE + 4u, out_buf, out_cap, out_len);
    esp_secure_zero(inner, sizeof(inner));

    if (err != ESP_IKE_OK) {
        return err;
    }

    err = natt_prepend_marker(ike, out_buf, out_cap, out_len);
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
    uint8_t plain[128];
    size_t plain_len = 0u;
    uint8_t pl_type = 0u;
    esp_ike_err_t err;

    err = open_sk_message(ike, in_buf, in_len, &pl_type, plain, sizeof(plain), &plain_len);
    esp_secure_zero(plain, sizeof(plain));
    if (err != ESP_IKE_OK) {
        return err;
    }

    /* RFC 7296 §2.4 Dead Peer Detection: empty encrypted INFORMATIONAL */
    if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_NONE && plain_len == 0u) {
        if (is_resp) {
            if (!ike->dpd_pending || msg_id != ike->dpd_msg_id) {
                return ESP_IKE_ERR_BAD_MSG_ID;
            }
            clear_tx_pending(ike, now_ns);
            ike->next_tx_msg_id += 1u;
            *out_event = ESP_IKE_EVENT_DPD_OK;
            return ESP_IKE_OK;
        }
        /* Inbound DPD probe request: send empty encrypted INFORMATIONAL response */
        if (out_buf != NULL && out_len != NULL) {
            uint8_t flags = (uint8_t)(IKE_FLAG_RESPONSE |
                                      ((ike->role == ESP_IKE_ROLE_INITIATOR) ? IKE_FLAG_INITIATOR : 0u));
            err = build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                   msg_id, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   NULL, 0u, out_buf, out_cap, out_len);
            if (err != ESP_IKE_OK) {
                return err;
            }
            err = natt_prepend_marker(ike, out_buf, out_cap, out_len);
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

    if (pl_type == (uint8_t)ESP_IKE_PAYLOAD_DELETE) {
        if (ike->esp != NULL) {
            esp_context_wipe(ike->esp);
        }
        esp_ike_wipe(ike);
        *out_event = ESP_IKE_EVENT_CLOSED;
        return ESP_IKE_OK;
    }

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
            if (out_buf == NULL || out_cap < ike->last_tx_len) {
                return ESP_IKE_ERR_BUFFER_TOO_SMALL;
            }
            memcpy(out_buf, ike->last_tx_buf, ike->last_tx_len);
            *out_len = ike->last_tx_len;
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
            err = build_sk_message(ike, (uint8_t)ESP_IKE_EXCH_INFORMATIONAL, flags,
                                   ike->next_tx_msg_id, (uint8_t)ESP_IKE_PAYLOAD_NONE,
                                   NULL, 0u, out_buf, out_cap, out_len);
            if (err != ESP_IKE_OK) {
                return err;
            }
            err = natt_prepend_marker(ike, out_buf, out_cap, out_len);
            if (err != ESP_IKE_OK) {
                return err;
            }
            ike->dpd_pending    = 1u;
            ike->dpd_msg_id     = ike->next_tx_msg_id;
            ike->last_nat_ka_ns = now_ns;
            cache_tx_request(ike, out_buf, *out_len, now_ns);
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
    msg_id   = load_be32(in_buf + 20u);
    wire_len = load_be32(in_buf + 24u);
    is_resp  = (flags & IKE_FLAG_RESPONSE) != 0u;

    if (version != ESP_IKE_VERSION || (size_t)wire_len != in_len) {
        return ESP_IKE_ERR_MALFORMED;
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_SA_INIT) {
        if (msg_id != 0u) {
            return ESP_IKE_ERR_BAD_MSG_ID;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER && ike->state == ESP_IKE_STATE_IDLE) {
            return handle_sa_init_req(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len);
        }
        if (is_resp && ike->role == ESP_IKE_ROLE_INITIATOR && ike->state == ESP_IKE_STATE_INIT_SENT) {
            return handle_sa_init_resp(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len);
        }
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (load_be64(in_buf) != ike->spi_i || load_be64(in_buf + 8u) != ike->spi_r) {
        return ESP_IKE_ERR_BAD_SPI;
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_AUTH) {
        if (msg_id != 1u) {
            return ESP_IKE_ERR_BAD_MSG_ID;
        }
        if (!is_resp && ike->role == ESP_IKE_ROLE_RESPONDER && ike->state == ESP_IKE_STATE_INIT_DONE) {
            return handle_auth_req(ike, in_buf, in_len, now_ns, out_buf, out_cap, out_len, out_event);
        }
        if (is_resp && ike->role == ESP_IKE_ROLE_INITIATOR && ike->state == ESP_IKE_STATE_AUTH_SENT) {
            return handle_auth_resp(ike, in_buf, in_len, now_ns, out_event);
        }
        return ESP_IKE_ERR_INVALID_STATE;
    }

    if (exch == (uint8_t)ESP_IKE_EXCH_CREATE_CHILD_SA) {
        if (!is_resp && ike->state == ESP_IKE_STATE_ESTABLISHED) {
            if (msg_id < ike->next_rx_msg_id) {
                return ESP_IKE_ERR_BAD_MSG_ID;
            }
            return handle_create_child_req(ike, in_buf, in_len, msg_id, now_ns,
                                           out_buf, out_cap, out_len, out_event);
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
