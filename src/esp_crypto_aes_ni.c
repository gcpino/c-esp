/**
 * @file esp_crypto_aes_ni.c
 * @brief Optional hardware-accelerated RFC 4106 / NIST SP 800-38D AES-256-GCM backend
 *        using x86_64 AES-NI + PCLMULQDQ with automatic runtime CPUID detection and
 *        fallback to the portable table-free C11 implementation.
 */
#include "esp/esp_crypto.h"
#include "esp_endian.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <tmmintrin.h>
#include <wmmintrin.h>

#define ESP_AESNI_TARGET __attribute__((target("aes,pclmul,ssse3")))

int esp_crypto_has_aes_ni(void)
{
    uint32_t eax = 1u;
    uint32_t ebx = 0u;
    uint32_t ecx = 0u;
    uint32_t edx = 0u;
    __asm__ __volatile__("cpuid"
                         : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    /* ECX bit 1 = PCLMULQDQ, bit 9 = SSSE3, bit 25 = AES-NI */
    const uint32_t req = (1u << 1u) | (1u << 9u) | (1u << 25u);
    return ((ecx & req) == req) ? 1 : 0;
}

ESP_AESNI_TARGET
static inline void aesni_keygen_assist1(__m128i *t1, __m128i *t2)
{
    __m128i t4;
    *t2 = _mm_shuffle_epi32(*t2, 0xFF);
    t4  = _mm_slli_si128(*t1, 0x04);
    *t1 = _mm_xor_si128(*t1, t4);
    t4  = _mm_slli_si128(t4, 0x04);
    *t1 = _mm_xor_si128(*t1, t4);
    t4  = _mm_slli_si128(t4, 0x04);
    *t1 = _mm_xor_si128(*t1, t4);
    *t1 = _mm_xor_si128(*t1, *t2);
}

ESP_AESNI_TARGET
static inline void aesni_keygen_assist2(__m128i *t1, __m128i *t3)
{
    __m128i t2, t4;
    t4  = _mm_aeskeygenassist_si128(*t1, 0x00);
    t2  = _mm_shuffle_epi32(t4, 0xAA);
    t4  = _mm_slli_si128(*t3, 0x04);
    *t3 = _mm_xor_si128(*t3, t4);
    t4  = _mm_slli_si128(t4, 0x04);
    *t3 = _mm_xor_si128(*t3, t4);
    t4  = _mm_slli_si128(t4, 0x04);
    *t3 = _mm_xor_si128(*t3, t4);
    *t3 = _mm_xor_si128(*t3, t2);
}

ESP_AESNI_TARGET
static void aesni_expand_key_256(const uint8_t key[32], __m128i rk[15])
{
    __m128i t1 = _mm_loadu_si128((const __m128i *)(const void *)(key + 0u));
    __m128i t3 = _mm_loadu_si128((const __m128i *)(const void *)(key + 16u));
    __m128i t2;

    rk[0] = t1;
    rk[1] = t3;

    t2 = _mm_aeskeygenassist_si128(t3, 0x01); aesni_keygen_assist1(&t1, &t2); rk[2]  = t1;
    aesni_keygen_assist2(&t1, &t3);           rk[3]  = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x02); aesni_keygen_assist1(&t1, &t2); rk[4]  = t1;
    aesni_keygen_assist2(&t1, &t3);           rk[5]  = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x04); aesni_keygen_assist1(&t1, &t2); rk[6]  = t1;
    aesni_keygen_assist2(&t1, &t3);           rk[7]  = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x08); aesni_keygen_assist1(&t1, &t2); rk[8]  = t1;
    aesni_keygen_assist2(&t1, &t3);           rk[9]  = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x10); aesni_keygen_assist1(&t1, &t2); rk[10] = t1;
    aesni_keygen_assist2(&t1, &t3);           rk[11] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x20); aesni_keygen_assist1(&t1, &t2); rk[12] = t1;
    aesni_keygen_assist2(&t1, &t3);           rk[13] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x40); aesni_keygen_assist1(&t1, &t2); rk[14] = t1;
}

ESP_AESNI_TARGET
static inline __m128i aesni_encrypt_block(const __m128i rk[15], __m128i m)
{
    m = _mm_xor_si128(m, rk[0]);
    for (int r = 1; r < 14; ++r) {
        m = _mm_aesenc_si128(m, rk[r]);
    }
    return _mm_aesenclast_si128(m, rk[14]);
}

/* Intel White Paper GHASH multiplication in reflected GF(2^128) modulo x^128 + x^7 + x^2 + x + 1 */
ESP_AESNI_TARGET
static inline __m128i aesni_gfmul(__m128i a, __m128i b)
{
    __m128i tmp3 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i tmp4 = _mm_clmulepi64_si128(a, b, 0x10);
    __m128i tmp5 = _mm_clmulepi64_si128(a, b, 0x01);
    __m128i tmp6 = _mm_clmulepi64_si128(a, b, 0x11);

    tmp4 = _mm_xor_si128(tmp4, tmp5);
    tmp5 = _mm_slli_si128(tmp4, 8);
    tmp4 = _mm_srli_si128(tmp4, 8);
    tmp3 = _mm_xor_si128(tmp3, tmp5);
    tmp6 = _mm_xor_si128(tmp6, tmp4);

    /* Shift 256-bit product left by 1 bit to compensate for bit reflection */
    __m128i tmp7 = _mm_srli_epi32(tmp3, 31);
    __m128i tmp8 = _mm_srli_epi32(tmp6, 31);
    tmp3 = _mm_slli_epi32(tmp3, 1);
    tmp6 = _mm_slli_epi32(tmp6, 1);

    __m128i tmp9 = _mm_srli_si128(tmp7, 12);
    tmp8 = _mm_slli_si128(tmp8, 4);
    tmp7 = _mm_slli_si128(tmp7, 4);
    tmp3 = _mm_or_si128(tmp3, tmp7);
    tmp6 = _mm_or_si128(tmp6, tmp8);
    tmp6 = _mm_or_si128(tmp6, tmp9);

    /* Two-step NIST polynomial reduction */
    tmp7 = _mm_slli_epi32(tmp3, 31);
    tmp8 = _mm_slli_epi32(tmp3, 30);
    tmp9 = _mm_slli_epi32(tmp3, 25);
    tmp7 = _mm_xor_si128(tmp7, tmp8);
    tmp7 = _mm_xor_si128(tmp7, tmp9);
    tmp8 = _mm_srli_si128(tmp7, 4);
    tmp7 = _mm_slli_si128(tmp7, 12);
    tmp3 = _mm_xor_si128(tmp3, tmp7);

    __m128i tmp2 = _mm_srli_epi32(tmp3, 1);
    tmp4 = _mm_srli_epi32(tmp3, 2);
    tmp5 = _mm_srli_epi32(tmp3, 7);
    tmp2 = _mm_xor_si128(tmp2, tmp4);
    tmp2 = _mm_xor_si128(tmp2, tmp5);
    tmp2 = _mm_xor_si128(tmp2, tmp8);
    tmp3 = _mm_xor_si128(tmp3, tmp2);
    return _mm_xor_si128(tmp6, tmp3);
}

ESP_AESNI_TARGET
static __m128i aesni_ghash_update(__m128i y, __m128i h, __m128i bswap,
                                  const uint8_t *data, size_t len)
{
    size_t off = 0u;
    while (off + 16u <= len) {
        __m128i blk = _mm_loadu_si128((const __m128i *)(const void *)(data + off));
        blk = _mm_shuffle_epi8(blk, bswap);
        y   = aesni_gfmul(_mm_xor_si128(y, blk), h);
        off += 16u;
    }
    size_t rem = len - off;
    if (rem > 0u) {
        uint8_t tail[16] = {0};
        for (size_t i = 0u; i < rem; ++i) {
            tail[i] = data[off + i];
        }
        __m128i blk = _mm_loadu_si128((const __m128i *)(const void *)tail);
        blk = _mm_shuffle_epi8(blk, bswap);
        y   = aesni_gfmul(_mm_xor_si128(y, blk), h);
        esp_secure_zero(tail, sizeof(tail));
    }
    return y;
}

ESP_AESNI_TARGET
static void aesni_ctr_xor_256(const __m128i rk[15], const uint8_t nonce[12],
                              uint32_t initial_counter, uint8_t *buf, size_t len)
{
    uint8_t cb[16];
    for (size_t i = 0u; i < 12u; ++i) {
        cb[i] = nonce[i];
    }
    uint32_t ctr = initial_counter;
    size_t off = 0u;

    /* 4-block pipelined AES-NI CTR loop */
    while (off + 64u <= len) {
        esp_store32_be(cb + 12u, ctr + 0u);
        __m128i b0 = _mm_loadu_si128((const __m128i *)(const void *)cb);
        esp_store32_be(cb + 12u, ctr + 1u);
        __m128i b1 = _mm_loadu_si128((const __m128i *)(const void *)cb);
        esp_store32_be(cb + 12u, ctr + 2u);
        __m128i b2 = _mm_loadu_si128((const __m128i *)(const void *)cb);
        esp_store32_be(cb + 12u, ctr + 3u);
        __m128i b3 = _mm_loadu_si128((const __m128i *)(const void *)cb);

        b0 = _mm_xor_si128(b0, rk[0]);
        b1 = _mm_xor_si128(b1, rk[0]);
        b2 = _mm_xor_si128(b2, rk[0]);
        b3 = _mm_xor_si128(b3, rk[0]);
        for (int r = 1; r < 14; ++r) {
            b0 = _mm_aesenc_si128(b0, rk[r]);
            b1 = _mm_aesenc_si128(b1, rk[r]);
            b2 = _mm_aesenc_si128(b2, rk[r]);
            b3 = _mm_aesenc_si128(b3, rk[r]);
        }
        b0 = _mm_aesenclast_si128(b0, rk[14]);
        b1 = _mm_aesenclast_si128(b1, rk[14]);
        b2 = _mm_aesenclast_si128(b2, rk[14]);
        b3 = _mm_aesenclast_si128(b3, rk[14]);

        __m128i d0 = _mm_loadu_si128((const __m128i *)(const void *)(buf + off +  0u));
        __m128i d1 = _mm_loadu_si128((const __m128i *)(const void *)(buf + off + 16u));
        __m128i d2 = _mm_loadu_si128((const __m128i *)(const void *)(buf + off + 32u));
        __m128i d3 = _mm_loadu_si128((const __m128i *)(const void *)(buf + off + 48u));

        _mm_storeu_si128((__m128i *)(void *)(buf + off +  0u), _mm_xor_si128(d0, b0));
        _mm_storeu_si128((__m128i *)(void *)(buf + off + 16u), _mm_xor_si128(d1, b1));
        _mm_storeu_si128((__m128i *)(void *)(buf + off + 32u), _mm_xor_si128(d2, b2));
        _mm_storeu_si128((__m128i *)(void *)(buf + off + 48u), _mm_xor_si128(d3, b3));

        off += 64u;
        ctr += 4u;
    }

    while (off < len) {
        uint8_t ks[16];
        esp_store32_be(cb + 12u, ctr);
        __m128i blk = aesni_encrypt_block(rk, _mm_loadu_si128((const __m128i *)(const void *)cb));
        _mm_storeu_si128((__m128i *)(void *)ks, blk);
        size_t chunk = len - off;
        if (chunk > 16u) {
            chunk = 16u;
        }
        for (size_t i = 0u; i < chunk; ++i) {
            buf[off + i] ^= ks[i];
        }
        esp_secure_zero(ks, sizeof(ks));
        off += chunk;
        ctr += 1u;
    }

    esp_secure_zero(cb, sizeof(cb));
}

ESP_AESNI_TARGET
static void aesni_gcm_compute_tag(const __m128i rk[15], const uint8_t nonce[12],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ct, size_t ct_len,
                                  uint8_t out_tag[16])
{
    const __m128i bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    __m128i h = aesni_encrypt_block(rk, _mm_setzero_si128());
    h = _mm_shuffle_epi8(h, bswap);

    __m128i y = _mm_setzero_si128();
    if (aad != NULL && aad_len > 0u) {
        y = aesni_ghash_update(y, h, bswap, aad, aad_len);
    }
    if (ct != NULL && ct_len > 0u) {
        y = aesni_ghash_update(y, h, bswap, ct, ct_len);
    }

    uint8_t len_b[16];
    esp_store64_be(len_b + 0u, (uint64_t)aad_len * 8ULL);
    esp_store64_be(len_b + 8u, (uint64_t)ct_len * 8ULL);
    __m128i lvec = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)len_b), bswap);
    y = aesni_gfmul(_mm_xor_si128(y, lvec), h);
    y = _mm_shuffle_epi8(y, bswap);

    uint8_t j0[16];
    for (size_t i = 0u; i < 12u; ++i) {
        j0[i] = nonce[i];
    }
    esp_store32_be(j0 + 12u, 1u);
    __m128i ej0 = aesni_encrypt_block(rk, _mm_loadu_si128((const __m128i *)(const void *)j0));
    _mm_storeu_si128((__m128i *)(void *)out_tag, _mm_xor_si128(y, ej0));

    esp_secure_zero(j0, sizeof(j0));
    esp_secure_zero(len_b, sizeof(len_b));
}

ESP_AESNI_TARGET
static esp_err_t aesni_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                                   const uint8_t *aad, size_t aad_len,
                                   uint8_t *buf, size_t len, uint8_t tag[16])
{
    if (key == NULL || nonce == NULL || tag == NULL ||
        (len > 0u && buf == NULL) || (aad_len > 0u && aad == NULL)) {
        return ESP_ERR_INVALID_ARG;
    }

    __m128i rk[15];
    aesni_expand_key_256(key, rk);

    if (len > 0u) {
        aesni_ctr_xor_256(rk, nonce, 2u, buf, len);
    }
    aesni_gcm_compute_tag(rk, nonce, aad, aad_len, buf, len, tag);

    esp_secure_zero(rk, sizeof(rk));
    return ESP_OK;
}

ESP_AESNI_TARGET
static esp_err_t aesni_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                                   const uint8_t *aad, size_t aad_len,
                                   uint8_t *buf, size_t len, const uint8_t tag[16])
{
    if (key == NULL || nonce == NULL || tag == NULL ||
        (len > 0u && buf == NULL) || (aad_len > 0u && aad == NULL)) {
        return ESP_ERR_INVALID_ARG;
    }

    __m128i rk[15];
    uint8_t expected[16];
    aesni_expand_key_256(key, rk);

    /* Verify-then-decrypt */
    aesni_gcm_compute_tag(rk, nonce, aad, aad_len, buf, len, expected);
    int valid = esp_ct_memeq(expected, tag, 16u);
    esp_secure_zero(expected, sizeof(expected));

    if (valid == 0) {
        esp_secure_zero(rk, sizeof(rk));
        return ESP_ERR_AUTH_FAILED;
    }

    if (len > 0u) {
        aesni_ctr_xor_256(rk, nonce, 2u, buf, len);
    }

    esp_secure_zero(rk, sizeof(rk));
    return ESP_OK;
}

static const esp_crypto_vtable_t g_aes256_gcm_ni_vtable = {
    aesni_gcm_encrypt,
    aesni_gcm_decrypt
};

const esp_crypto_vtable_t *esp_crypto_aes256_gcm_hw_vtable(void)
{
    return esp_crypto_has_aes_ni() ? &g_aes256_gcm_ni_vtable : esp_crypto_aes256_gcm_vtable();
}

#else

int esp_crypto_has_aes_ni(void)
{
    return 0;
}

const esp_crypto_vtable_t *esp_crypto_aes256_gcm_hw_vtable(void)
{
    return esp_crypto_aes256_gcm_vtable();
}

#endif
