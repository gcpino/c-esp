/**
 * @file ikev2_ed25519.c
 * @brief Freestanding, zero-allocation, constant-time RFC 8032 Ed25519 & FIPS 180-4 SHA-512
 *        for RFC 7427 IKEv2 Digital Signature authentication (AUTH_METHOD = 14, no X.509).
 */
#include "ikev2_internal.h"

/* --------------------------------------------------------------------------
 * Freestanding FIPS 180-4 SHA-512 (Streaming)
 * -------------------------------------------------------------------------- */

typedef struct {
    uint64_t state[8];
    uint64_t len_lo;
    uint64_t len_hi;
    uint8_t  buf[128];
    size_t   buf_len;
} ed_sha512_ctx_t;

static const uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static inline uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64u - n));
}

static void sha512_transform(uint64_t state[8], const uint8_t block[128]) {
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0u; i < 16u; ++i) {
        w[i] = ikev2_load_be64(block + i * 8u);
    }
    for (i = 16u; i < 80u; ++i) {
        uint64_t s0 = rotr64(w[i - 15u], 1u) ^ rotr64(w[i - 15u], 8u) ^ (w[i - 15u] >> 7u);
        uint64_t s1 = rotr64(w[i - 2u], 19u) ^ rotr64(w[i - 2u], 61u) ^ (w[i - 2u] >> 6u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0u; i < 80u; ++i) {
        uint64_t s1 = rotr64(e, 14u) ^ rotr64(e, 18u) ^ rotr64(e, 41u);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + s1 + ch + SHA512_K[i] + w[i];
        uint64_t s0 = rotr64(a, 28u) ^ rotr64(a, 34u) ^ rotr64(a, 39u);
        uint64_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = s0 + mj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    esp_secure_zero(w, sizeof(w));
}

static void sha512_init(ed_sha512_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667f3bcc908ULL; ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL; ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL; ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL; ctx->state[7] = 0x5be0cd19137e2179ULL;
    ctx->len_lo   = 0ULL;
    ctx->len_hi   = 0ULL;
    ctx->buf_len  = 0u;
}

static void sha512_update(ed_sha512_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t i = 0u;
    uint64_t bits = (uint64_t)len * 8ULL;
    ctx->len_lo += bits;
    if (ctx->len_lo < bits) {
        ctx->len_hi += 1ULL;
    }
    if (ctx->buf_len > 0u) {
        size_t take = 128u - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 128u) {
            sha512_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (i + 128u <= len) {
        sha512_transform(ctx->state, data + i);
        i += 128u;
    }
    if (i < len) {
        memcpy(ctx->buf, data + i, len - i);
        ctx->buf_len = len - i;
    }
}

static void sha512_final(ed_sha512_ctx_t *ctx, uint8_t out[64]) {
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 112u) {
        memset(ctx->buf + ctx->buf_len, 0, 128u - ctx->buf_len);
        sha512_transform(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 112u - ctx->buf_len);
    ikev2_store_be64(ctx->buf + 112u, ctx->len_hi);
    ikev2_store_be64(ctx->buf + 120u, ctx->len_lo);
    sha512_transform(ctx->state, ctx->buf);
    for (i = 0u; i < 8u; ++i) {
        ikev2_store_be64(out + i * 8u, ctx->state[i]);
    }
}

/* --------------------------------------------------------------------------
 * Constant-Time GF(2^255 - 19) Arithmetic (16 x 16-bit limbs, portable C11)
 * -------------------------------------------------------------------------- */

typedef int64_t gf[16];

static const gf GF_0 = {0};
static const gf GF_1 = {1};
static const gf GF_D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const gf GF_D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf GF_BX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf GF_BY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const gf GF_I = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

static void gf_set(gf o, const gf a) {
    for (int i = 0; i < 16; ++i) o[i] = a[i];
}

static void gf_car(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) & 15] += (i == 15) ? (38 * (c - 1)) : (c - 1);
        o[i] -= c * (1LL << 16);
    }
}

static void gf_sel(gf p, gf q, int b) {
    uint64_t mask = 0ULL - (uint64_t)xw_ct_barrier_u32((uint32_t)b & 1u);
    for (int i = 0; i < 16; ++i) {
        uint64_t up = (uint64_t)p[i];
        uint64_t uq = (uint64_t)q[i];
        uint64_t t  = mask & (up ^ uq);
        p[i] = (int64_t)(up ^ t);
        q[i] = (int64_t)(uq ^ t);
    }
}

static void gf_pack(uint8_t o[32], const gf n) {
    gf m, t;
    gf_set(t, n);
    gf_car(t);
    gf_car(t);
    gf_car(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        gf_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

static void gf_unpack(gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void gf_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; ++i) t[i] = 0;
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    gf_car(o);
    gf_car(o);
}

static void gf_sq(gf o, const gf a) {
    gf_mul(o, a, a);
}

static void gf_inv(gf o, const gf i) {
    gf c;
    gf_set(c, i);
    for (int a = 253; a >= 0; --a) {
        gf_sq(c, c);
        if (a != 2 && a != 4) {
            gf_mul(c, c, i);
        }
    }
    gf_set(o, c);
}

static void gf_pow2523(gf o, const gf i) {
    gf c;
    gf_set(c, i);
    for (int a = 250; a >= 0; --a) {
        gf_sq(c, c);
        if (a != 1) {
            gf_mul(c, c, i);
        }
    }
    gf_set(o, c);
}

static int gf_is_zero(const gf a) {
    uint8_t d[32];
    uint8_t z[32];
    memset(z, 0, sizeof(z));
    gf_pack(d, a);
    return esp_ct_memeq(d, z, 32u);
}

static int gf_parity(const gf a) {
    uint8_t d[32];
    gf_pack(d, a);
    return (int)(d[0] & 1u);
}

/* --------------------------------------------------------------------------
 * Twisted Edwards25519 Point Operations (Extended Coordinates X, Y, Z, T)
 * -------------------------------------------------------------------------- */

typedef struct {
    gf x, y, z, t;
} ed_pt_t;

static void ed_cswap(ed_pt_t *p, ed_pt_t *q, int b) {
    gf_sel(p->x, q->x, b);
    gf_sel(p->y, q->y, b);
    gf_sel(p->z, q->z, b);
    gf_sel(p->t, q->t, b);
}

static void ed_add(ed_pt_t *p, const ed_pt_t *q) {
    gf a, b, c, d, e, f, g, h, t;

    gf_sub(a, p->y, p->x);
    gf_sub(t, q->y, q->x);
    gf_mul(a, a, t);
    gf_add(b, p->x, p->y);
    gf_add(t, q->x, q->y);
    gf_mul(b, b, t);
    gf_mul(c, p->t, q->t);
    gf_mul(c, c, GF_D2);
    gf_mul(d, p->z, q->z);
    gf_add(d, d, d);
    gf_sub(e, b, a);
    gf_sub(f, d, c);
    gf_add(g, d, c);
    gf_add(h, b, a);

    gf_mul(p->x, e, f);
    gf_mul(p->y, h, g);
    gf_mul(p->z, g, f);
    gf_mul(p->t, e, h);
}

static void ed_scalarmult(ed_pt_t *p, const ed_pt_t *base, const uint8_t s[32]) {
    ed_pt_t q = *base;
    gf_set(p->x, GF_0);
    gf_set(p->y, GF_1);
    gf_set(p->z, GF_1);
    gf_set(p->t, GF_0);

    for (int i = 255; i >= 0; --i) {
        int b = (int)((s[i >> 3] >> (i & 7)) & 1u);
        ed_cswap(p, &q, b);
        ed_add(&q, p);
        ed_add(p, p);
        ed_cswap(p, &q, b);
    }
}

static void ed_scalarmult_base(ed_pt_t *p, const uint8_t s[32]) {
    ed_pt_t base;
    gf_set(base.x, GF_BX);
    gf_set(base.y, GF_BY);
    gf_set(base.z, GF_1);
    gf_mul(base.t, GF_BX, GF_BY);
    ed_scalarmult(p, &base, s);
}

static void ed_pack(uint8_t out[32], const ed_pt_t *p) {
    gf tx, ty, zi;
    gf_inv(zi, p->z);
    gf_mul(tx, p->x, zi);
    gf_mul(ty, p->y, zi);
    gf_pack(out, ty);
    out[31] ^= (uint8_t)(gf_parity(tx) << 7);
}

static int ed_unpack(ed_pt_t *p, const uint8_t in[32]) {
    gf t, chk, num, den, den2, den4, den6;
    gf_set(p->z, GF_1);
    gf_unpack(p->y, in);
    gf_sq(num, p->y);
    gf_mul(den, num, GF_D);
    gf_sub(num, num, p->z);       /* y^2 - 1 */
    gf_add(den, p->z, den);       /* d*y^2 + 1 */

    gf_sq(den2, den);
    gf_sq(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);            /* num * den^7 */
    gf_pow2523(t, t);
    gf_mul(t, t, num);
    gf_mul(t, t, den);
    gf_mul(t, t, den);
    gf_mul(p->x, t, den);         /* candidate sqrt(num / den) */

    gf_sq(chk, p->x);
    gf_mul(chk, chk, den);
    gf_sub(chk, chk, num);
    if (!gf_is_zero(chk)) {
        gf_mul(p->x, p->x, GF_I);
        gf_sq(chk, p->x);
        gf_mul(chk, chk, den);
        gf_sub(chk, chk, num);
        if (!gf_is_zero(chk)) {
            return -1;
        }
    }

    int want_sign = (int)(in[31] >> 7);
    if (gf_is_zero(p->x) && want_sign != 0) {
        return -1;
    }
    if (gf_parity(p->x) != want_sign) {
        gf_sub(p->x, GF_0, p->x);
    }
    gf_mul(p->t, p->x, p->y);
    return 0;
}

/* --------------------------------------------------------------------------
 * Scalar Reduction mod L = 2^252 + 27742317777372353535851937790883648493
 * -------------------------------------------------------------------------- */

static const uint64_t ED_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static void sc_mod_l(uint8_t r[32], int64_t x[64]) {
    int64_t carry;
    for (int i = 63; i >= 32; --i) {
        carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)ED_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * (int64_t)ED_L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * (int64_t)ED_L[j];
    }
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void sc_reduce64(uint8_t out[32], const uint8_t in[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = (int64_t)in[i];
    sc_mod_l(out, x);
    esp_secure_zero(x, sizeof(x));
}

static void sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32], const uint8_t c[32]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = 0;
    for (int i = 0; i < 32; ++i) x[i] = (int64_t)c[i];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += (int64_t)a[i] * (int64_t)b[j];
        }
    }
    sc_mod_l(out, x);
    esp_secure_zero(x, sizeof(x));
}

static int sc_is_canonical(const uint8_t s[32]) {
    for (int i = 31; i >= 0; --i) {
        if ((uint64_t)s[i] < ED_L[i]) return 1;
        if ((uint64_t)s[i] > ED_L[i]) return 0;
    }
    return 0; /* s == L is non-canonical */
}

/* --------------------------------------------------------------------------
 * Public & Internal Ed25519 API (RFC 8032)
 * -------------------------------------------------------------------------- */

void esp_ike_ed25519_derive_pk(const uint8_t seed[32], uint8_t out_pk[32]) {
    ed_sha512_ctx_t sh;
    uint8_t az[64];
    ed_pt_t p;

    sha512_init(&sh);
    sha512_update(&sh, seed, 32u);
    sha512_final(&sh, az);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    ed_scalarmult_base(&p, az);
    ed_pack(out_pk, &p);

    esp_secure_zero(&sh, sizeof(sh));
    esp_secure_zero(az, sizeof(az));
    esp_secure_zero(&p, sizeof(p));
}

void ikev2_ed25519_sign_parts(uint8_t sig[64], const uint8_t seed[32], const uint8_t pk[32],
                              const uint8_t *const *parts, const size_t *lens, size_t nparts) {
    ed_sha512_ctx_t sh;
    uint8_t az[64], r_hash[64], k_hash[64], r_sc[32], k_sc[32];
    ed_pt_t r_pt;

    sha512_init(&sh);
    sha512_update(&sh, seed, 32u);
    sha512_final(&sh, az);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    /* r = SHA-512(prefix || M) mod L */
    sha512_init(&sh);
    sha512_update(&sh, az + 32u, 32u);
    for (size_t i = 0u; i < nparts; ++i) {
        if (parts[i] != NULL && lens[i] > 0u) {
            sha512_update(&sh, parts[i], lens[i]);
        }
    }
    sha512_final(&sh, r_hash);
    sc_reduce64(r_sc, r_hash);

    ed_scalarmult_base(&r_pt, r_sc);
    ed_pack(sig, &r_pt);

    /* k = SHA-512(R || pk || M) mod L */
    sha512_init(&sh);
    sha512_update(&sh, sig, 32u);
    sha512_update(&sh, pk, 32u);
    for (size_t i = 0u; i < nparts; ++i) {
        if (parts[i] != NULL && lens[i] > 0u) {
            sha512_update(&sh, parts[i], lens[i]);
        }
    }
    sha512_final(&sh, k_hash);
    sc_reduce64(k_sc, k_hash);

    /* S = (r + k * a) mod L */
    sc_muladd(sig + 32u, k_sc, az, r_sc);

    esp_secure_zero(&sh, sizeof(sh));
    esp_secure_zero(az, sizeof(az));
    esp_secure_zero(r_hash, sizeof(r_hash));
    esp_secure_zero(k_hash, sizeof(k_hash));
    esp_secure_zero(r_sc, sizeof(r_sc));
    esp_secure_zero(k_sc, sizeof(k_sc));
    esp_secure_zero(&r_pt, sizeof(r_pt));
}

int ikev2_ed25519_verify_parts(const uint8_t sig[64], const uint8_t pk[32],
                               const uint8_t *const *parts, const size_t *lens, size_t nparts) {
    ed_sha512_ctx_t sh;
    uint8_t k_hash[64], k_sc[32], r_check[32];
    ed_pt_t a_pt, sb_pt, ka_pt;

    if (!sc_is_canonical(sig + 32u)) {
        return 0;
    }
    if (ed_unpack(&a_pt, pk) != 0) {
        return 0;
    }

    sha512_init(&sh);
    sha512_update(&sh, sig, 32u);
    sha512_update(&sh, pk, 32u);
    for (size_t i = 0u; i < nparts; ++i) {
        if (parts[i] != NULL && lens[i] > 0u) {
            sha512_update(&sh, parts[i], lens[i]);
        }
    }
    sha512_final(&sh, k_hash);
    sc_reduce64(k_sc, k_hash);

    /* Negate A -> (-X, Y, Z, -T) so [S]B + [k](-A) == R */
    gf_sub(a_pt.x, GF_0, a_pt.x);
    gf_sub(a_pt.t, GF_0, a_pt.t);

    ed_scalarmult_base(&sb_pt, sig + 32u);
    ed_scalarmult(&ka_pt, &a_pt, k_sc);
    ed_add(&sb_pt, &ka_pt);
    ed_pack(r_check, &sb_pt);

    return esp_ct_memeq(r_check, sig, 32u);
}
