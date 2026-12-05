/**
 * @file esp_endian.h
 * @brief Shared strict-aliasing-safe endianness helpers for libcesp.
 */
#ifndef ESP_ENDIAN_H
#define ESP_ENDIAN_H

#include <stddef.h>
#include <stdint.h>

static inline uint16_t esp_load16_be(const uint8_t s[2])
{
    return (uint16_t)(((uint16_t)s[0] << 8u) | (uint16_t)s[1]);
}

static inline uint32_t esp_load32_be(const uint8_t s[4])
{
    return ((uint32_t)s[0] << 24u) |
           ((uint32_t)s[1] << 16u) |
           ((uint32_t)s[2] << 8u)  |
           ((uint32_t)s[3]);
}

static inline void esp_store32_be(uint8_t d[4], uint32_t v)
{
    d[0] = (uint8_t)((v >> 24u) & 0xFFu);
    d[1] = (uint8_t)((v >> 16u) & 0xFFu);
    d[2] = (uint8_t)((v >> 8u) & 0xFFu);
    d[3] = (uint8_t)(v & 0xFFu);
}

static inline uint64_t esp_load64_be(const uint8_t s[8])
{
    return ((uint64_t)esp_load32_be(s) << 32u) | (uint64_t)esp_load32_be(s + 4u);
}

static inline void esp_store64_be(uint8_t d[8], uint64_t v)
{
    esp_store32_be(d, (uint32_t)(v >> 32u));
    esp_store32_be(d + 4u, (uint32_t)(v & 0xFFFFFFFFULL));
}

static inline void esp_store64_le(uint8_t d[8], uint64_t v)
{
    for (size_t i = 0u; i < 8u; ++i) {
        d[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

#endif /* ESP_ENDIAN_H */
