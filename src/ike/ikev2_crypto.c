/**
 * @file ikev2_crypto.c
 * @brief Freestanding SHA-256, HMAC-SHA256, PRF+, SHA-1 NAT hash, KEM dispatch & IKEv2 KDF.
 */
#include "ikev2_internal.h"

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
        w[i] = ikev2_load_be32(block + i * 4u);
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
    ikev2_store_be64(ctx->buf + 56u, ctx->bitcount);
    sha256_transform(ctx->state, ctx->buf);
    for (i = 0u; i < 8u; ++i) {
        ikev2_store_be32(out + i * 4u, ctx->state[i]);
    }
}

static void sha256_once(const uint8_t *data, size_t len, uint8_t out[32]) {
    esp_ike_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
    esp_secure_zero(&ctx, sizeof(ctx));
}

void ikev2_hmac_sha256_init(esp_ike_hmac_ctx_t *ctx, const uint8_t *key, size_t key_len) {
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

void ikev2_hmac_sha256_update(esp_ike_hmac_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len > 0u) {
        sha256_update(&ctx->inner, data, len);
    }
}

void ikev2_hmac_sha256_final(esp_ike_hmac_ctx_t *ctx, uint8_t out[32]) {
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

void ikev2_prf_hmac_sha256(const uint8_t *key, size_t key_len,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t out[32]) {
    esp_ike_hmac_ctx_t ctx;
    ikev2_hmac_sha256_init(&ctx, key, key_len);
    ikev2_hmac_sha256_update(&ctx, msg, msg_len);
    ikev2_hmac_sha256_final(&ctx, out);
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
        ikev2_hmac_sha256_init(&ctx, key, 32u);
        if (counter > 1u) {
            ikev2_hmac_sha256_update(&ctx, t_prev, sizeof(t_prev));
        }
        ikev2_hmac_sha256_update(&ctx, seed, seed_len);
        ikev2_hmac_sha256_update(&ctx, &counter, 1u);
        ikev2_hmac_sha256_final(&ctx, t_prev);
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
    ikev2_store_be64(block + 56u, 22u * 8u);

    for (i = 0u; i < 16u; ++i) {
        w[i] = ikev2_load_be32(block + i * 4u);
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

    ikev2_store_be32(out +  0u, h0 + a);
    ikev2_store_be32(out +  4u, h1 + b);
    ikev2_store_be32(out +  8u, h2 + c);
    ikev2_store_be32(out + 12u, h3 + d);
    ikev2_store_be32(out + 16u, h4 + e);
}

/* RFC 7296 §2.23: SHA-1(SPI_I | SPI_R | IPv4_BE | Port_BE) */
void ikev2_compute_nat_detection_hash(uint64_t spi_i, uint64_t spi_r,
                                       uint32_t ip_host, uint16_t port_host,
                                       uint8_t out[20]) {
    uint8_t buf[22];
    ikev2_store_be64(buf +  0u, spi_i);
    ikev2_store_be64(buf +  8u, spi_r);
    ikev2_store_be32(buf + 16u, ip_host);
    ikev2_store_be16(buf + 20u, port_host);
    sha1_22bytes(buf, out);
}


/* --------------------------------------------------------------------------
 * Crypto & Key Exchange Dispatch
 * -------------------------------------------------------------------------- */

const esp_crypto_vtable_t *ikev2_aead_vtable(esp_ike_aead_t aead) {
    switch (aead) {
        case ESP_IKE_AEAD_CHACHA20_POLY1305: return esp_crypto_default_vtable();
        case ESP_IKE_AEAD_AES256_GCM:        return esp_crypto_aes256_gcm_hw_vtable();
        default:                             return NULL;
    }
}

static int kem_is_mlkem768(esp_ike_kem_t kem) {
    return (kem == ESP_IKE_KEM_MLKEM768 || kem == ESP_IKE_KEM_MLKEM768_IANA);
}

int ikev2_kem_is_supported(esp_ike_kem_t kem) {
    return (kem == ESP_IKE_KEM_X25519 ||
            kem_is_mlkem768(kem) ||
            kem == ESP_IKE_KEM_XWING);
}

size_t ikev2_kem_pk_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519) return XW_X25519_BYTES;
    if (kem_is_mlkem768(kem))      return xw_kem_mlkem768()->pk_bytes;
    return xw_kem_xwing()->pk_bytes;
}

size_t ikev2_kem_ct_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519) return XW_X25519_BYTES;
    if (kem_is_mlkem768(kem))      return xw_kem_mlkem768()->ct_bytes;
    return xw_kem_xwing()->ct_bytes;
}

size_t ikev2_kem_sk_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519) return XW_X25519_BYTES;
    if (kem_is_mlkem768(kem))      return xw_kem_mlkem768()->sk_bytes;
    return xw_kem_xwing()->sk_bytes;
}

size_t ikev2_kem_keygen_seed_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519) return XW_X25519_BYTES;
    if (kem_is_mlkem768(kem))      return xw_kem_mlkem768()->keygen_seed_bytes;
    return xw_kem_xwing()->keygen_seed_bytes;
}

size_t ikev2_kem_encaps_seed_len(esp_ike_kem_t kem) {
    if (kem == ESP_IKE_KEM_X25519) return XW_X25519_BYTES;
    if (kem_is_mlkem768(kem))      return xw_kem_mlkem768()->encaps_seed_bytes;
    return xw_kem_xwing()->encaps_seed_bytes;
}

void ikev2_kem_keygen(esp_ike_kem_t kem, uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    if (kem == ESP_IKE_KEM_X25519) {
        memcpy(sk, seed, XW_X25519_BYTES);
        xw_x25519_base(pk, sk);
    } else if (kem_is_mlkem768(kem)) {
        xw_kem_mlkem768()->keygen_derand(pk, sk, seed);
    } else {
        xw_kem_xwing()->keygen_derand(pk, sk, seed);
    }
}

int ikev2_kem_encaps(esp_ike_kem_t kem, uint8_t *ct, uint8_t ss[32],
                          const uint8_t *pk, const uint8_t *eseed) {
    if (kem == ESP_IKE_KEM_X25519) {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        xw_x25519_base(ct, eseed);
        xw_x25519(ss, eseed, pk);
        return esp_ct_memeq(ss, zero, 32u) ? -1 : 0;
    }
    if (kem_is_mlkem768(kem)) {
        return xw_kem_mlkem768()->encaps_derand(ct, ss, pk, eseed);
    }
    return xw_kem_xwing()->encaps_derand(ct, ss, pk, eseed);
}

int ikev2_kem_decaps(esp_ike_kem_t kem, uint8_t ss[32],
                          const uint8_t *ct, const uint8_t *sk) {
    if (kem == ESP_IKE_KEM_X25519) {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        xw_x25519(ss, sk, ct);
        return esp_ct_memeq(ss, zero, 32u) ? -1 : 0;
    }
    if (kem_is_mlkem768(kem)) {
        return xw_kem_mlkem768()->decaps(ss, ct, sk);
    }
    return xw_kem_xwing()->decaps(ss, ct, sk);
}


/* --------------------------------------------------------------------------
 * Key Schedule & Automatic Child SA Installation
 * -------------------------------------------------------------------------- */

void ikev2_derive_ike_keys(esp_ike_ctx_t *ike, const uint8_t shared_secret[32]) {
    uint8_t nonces[ESP_IKE_NONCE_SIZE * 2u];
    uint8_t skeyseed[32];
    uint8_t seed[ESP_IKE_NONCE_SIZE * 2u + 16u];
    uint8_t keymat[IKE_KEYMAT_SIZE];

    memcpy(nonces,                      ike->nonce_i, ESP_IKE_NONCE_SIZE);
    memcpy(nonces + ESP_IKE_NONCE_SIZE, ike->nonce_r, ESP_IKE_NONCE_SIZE);

    ikev2_prf_hmac_sha256(nonces, sizeof(nonces), shared_secret, 32u, skeyseed);

    memcpy(seed, nonces, sizeof(nonces));
    ikev2_store_be64(seed + 64u, ike->spi_i);
    ikev2_store_be64(seed + 72u, ike->spi_r);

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

/* RFC 9370 §2.2.2: SKEYSEED(1) = prf(SK_d(0), SK_1 | Ni | Nr) -> re-derive IKE SA keys */
void ikev2_update_ike_keys_intermediate(esp_ike_ctx_t *ike, const uint8_t shared_secret[32]) {
    uint8_t in_seed[32u + ESP_IKE_NONCE_SIZE * 2u];
    uint8_t skeyseed[32];
    uint8_t seed[ESP_IKE_NONCE_SIZE * 2u + 16u];
    uint8_t keymat[IKE_KEYMAT_SIZE];

    memcpy(in_seed,                          shared_secret, 32u);
    memcpy(in_seed + 32u,                    ike->nonce_i,  ESP_IKE_NONCE_SIZE);
    memcpy(in_seed + 32u + ESP_IKE_NONCE_SIZE, ike->nonce_r, ESP_IKE_NONCE_SIZE);

    ikev2_prf_hmac_sha256(ike->sk_d, 32u, in_seed, sizeof(in_seed), skeyseed);

    memcpy(seed,                      ike->nonce_i, ESP_IKE_NONCE_SIZE);
    memcpy(seed + ESP_IKE_NONCE_SIZE, ike->nonce_r, ESP_IKE_NONCE_SIZE);
    ikev2_store_be64(seed + 64u, ike->spi_i);
    ikev2_store_be64(seed + 72u, ike->spi_r);

    prf_plus(skeyseed, seed, sizeof(seed), keymat, sizeof(keymat));

    memcpy(ike->sk_d,       keymat +   0u, 32u);
    memcpy(ike->sk_ei,      keymat +  32u, 32u);
    memcpy(ike->sk_ei_salt, keymat +  64u,  4u);
    memcpy(ike->sk_er,      keymat +  68u, 32u);
    memcpy(ike->sk_er_salt, keymat + 100u,  4u);
    memcpy(ike->sk_pi,      keymat + 104u, 32u);
    memcpy(ike->sk_pr,      keymat + 136u, 32u);

    esp_secure_zero(in_seed, sizeof(in_seed));
    esp_secure_zero(skeyseed, sizeof(skeyseed));
    esp_secure_zero(seed, sizeof(seed));
    esp_secure_zero(keymat, sizeof(keymat));
}

/* RFC 7296 §2.18: SKEYSEED_new = prf(SK_d_old, g^ir | Ni | Nr) -> rotate IKE SA keys & SPIs */
void ikev2_rekey_ike_keys(esp_ike_ctx_t *ike, const uint8_t shared_secret[32],
                          const uint8_t ni[ESP_IKE_NONCE_SIZE],
                          const uint8_t nr[ESP_IKE_NONCE_SIZE],
                          uint64_t new_spi_i, uint64_t new_spi_r) {
    uint8_t in_seed[32u + ESP_IKE_NONCE_SIZE * 2u];
    uint8_t skeyseed[32];
    uint8_t seed[ESP_IKE_NONCE_SIZE * 2u + 16u];
    uint8_t keymat[IKE_KEYMAT_SIZE];

    memcpy(in_seed,                            shared_secret, 32u);
    memcpy(in_seed + 32u,                      ni,            ESP_IKE_NONCE_SIZE);
    memcpy(in_seed + 32u + ESP_IKE_NONCE_SIZE, nr,            ESP_IKE_NONCE_SIZE);

    ikev2_prf_hmac_sha256(ike->sk_d, 32u, in_seed, sizeof(in_seed), skeyseed);

    memcpy(seed,                      ni, ESP_IKE_NONCE_SIZE);
    memcpy(seed + ESP_IKE_NONCE_SIZE, nr, ESP_IKE_NONCE_SIZE);
    ikev2_store_be64(seed + 64u, new_spi_i);
    ikev2_store_be64(seed + 72u, new_spi_r);

    prf_plus(skeyseed, seed, sizeof(seed), keymat, sizeof(keymat));

    memcpy(ike->sk_d,       keymat +   0u, 32u);
    memcpy(ike->sk_ei,      keymat +  32u, 32u);
    memcpy(ike->sk_ei_salt, keymat +  64u,  4u);
    memcpy(ike->sk_er,      keymat +  68u, 32u);
    memcpy(ike->sk_er_salt, keymat + 100u,  4u);
    memcpy(ike->sk_pi,      keymat + 104u, 32u);
    memcpy(ike->sk_pr,      keymat + 136u, 32u);

    ike->spi_i          = new_spi_i;
    ike->spi_r          = new_spi_r;
    ike->next_tx_msg_id = 0u;
    ike->next_rx_msg_id = 0u;
    ike->sk_tx_iv       = 0u;

    esp_secure_zero(in_seed, sizeof(in_seed));
    esp_secure_zero(skeyseed, sizeof(skeyseed));
    esp_secure_zero(seed, sizeof(seed));
    esp_secure_zero(keymat, sizeof(keymat));
}

/* RFC 9242 §3.3.2:
 *   IntAuth_*A = IKE_HDR(Next=SK, AdjustedLen=28+4+inner_len) ||
 *                SK_HDR(Next=inner_first_pl, AdjustedPlLen=4+inner_len)
 *   IntAuth_*P = decrypted inner payloads (excluding IV, padding, pad_len, ICV)
 *   IntAuth    = prf(SK_p, IntAuth_*A | IntAuth_*P)
 */
void ikev2_compute_int_auth(const uint8_t sk_p[32],
                            uint64_t spi_i, uint64_t spi_r, uint8_t flags,
                            uint8_t inner_first_pl,
                            const uint8_t *inner_plain, size_t inner_len,
                            uint8_t out_int_auth[32]) {
    uint8_t hdr[ESP_IKE_HDR_SIZE];
    uint8_t sk_hdr[IKE_PL_HDR_SIZE];
    uint32_t adj_total = (uint32_t)(ESP_IKE_HDR_SIZE + IKE_PL_HDR_SIZE + inner_len);
    uint16_t adj_pl    = (uint16_t)(IKE_PL_HDR_SIZE + inner_len);
    esp_ike_hmac_ctx_t h;

    ikev2_write_ike_hdr(hdr, spi_i, spi_r, (uint8_t)ESP_IKE_PAYLOAD_SK,
                        (uint8_t)ESP_IKE_EXCH_INTERMEDIATE, flags, 1u, adj_total);
    ikev2_write_pl_hdr(sk_hdr, inner_first_pl, adj_pl);
    ikev2_hmac_sha256_init(&h, sk_p, 32u);
    ikev2_hmac_sha256_update(&h, hdr, sizeof(hdr));
    ikev2_hmac_sha256_update(&h, sk_hdr, sizeof(sk_hdr));
    ikev2_hmac_sha256_update(&h, inner_plain, inner_len);
    ikev2_hmac_sha256_final(&h, out_int_auth);
    esp_secure_zero(&h, sizeof(h));
}

esp_ike_err_t ikev2_install_child_sas(esp_ike_ctx_t *ike,
                                       const uint8_t *pfs_ss, size_t pfs_ss_len,
                                       const uint8_t ni[ESP_IKE_NONCE_SIZE],
                                       const uint8_t nr[ESP_IKE_NONCE_SIZE],
                                       int child_is_initiator,
                                       int is_rekey, uint64_t now_ns) {
    uint8_t seed[32u + ESP_IKE_NONCE_SIZE * 2u];
    size_t seed_len = 0u;
    uint8_t keymat[IKE_CHILD_KEYMAT_SIZE];
    const uint8_t *tx_key, *tx_salt, *rx_key, *rx_salt;
    const esp_crypto_vtable_t *aead = ikev2_aead_vtable(ike->aead);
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

    /* RFC 7296 §2.17: first half of KEYMAT is Child-SA-initiator -> responder */
    if (child_is_initiator) {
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

    ikev2_bind_spd_from_negotiated_ts(ike);
    return ESP_IKE_OK;
}

esp_ike_err_t ikev2_generate_valid_child_spi(esp_ike_ctx_t *ike, uint32_t *out_spi) {
    uint8_t raw[4];
    uint32_t spi;
    if (ike->rng(ike->rng_ctx, raw, sizeof(raw)) != 0) {
        return ESP_IKE_ERR_RNG_FAILED;
    }
    spi = ikev2_load_be32(raw);
    if (spi < ESP_MIN_VALID_SPI) {
        spi += ESP_MIN_VALID_SPI;
    }
    *out_spi = spi;
    return ESP_IKE_OK;
}


void ikev2_compute_psk_auth(const esp_ike_hmac_ctx_t *init_hmac,
                             const uint8_t peer_nonce[ESP_IKE_NONCE_SIZE],
                             const uint8_t sk_p[32],
                             const uint8_t *id_body, size_t id_body_len,
                             const uint8_t *int_auth, size_t int_auth_len,
                             uint8_t auth_out[32]) {
    esp_ike_hmac_ctx_t h = *init_hmac;
    uint8_t mac_id[32];

    ikev2_prf_hmac_sha256(sk_p, 32u, id_body, id_body_len, mac_id);
    ikev2_hmac_sha256_update(&h, peer_nonce, ESP_IKE_NONCE_SIZE);
    ikev2_hmac_sha256_update(&h, mac_id, sizeof(mac_id));
    if (int_auth != NULL && int_auth_len > 0u) {
        ikev2_hmac_sha256_update(&h, int_auth, int_auth_len);
    }
    ikev2_hmac_sha256_final(&h, auth_out);

    esp_secure_zero(mac_id, sizeof(mac_id));
    esp_secure_zero(&h, sizeof(h));
}
