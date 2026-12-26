#ifndef XXHASH64_H
#define XXHASH64_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XXH_PRIME64_1 11400714785074694791ULL
#define XXH_PRIME64_2 14029467366897019727ULL
#define XXH_PRIME64_3 1609587929392839161ULL
#define XXH_PRIME64_4 9650029242287828579ULL
#define XXH_PRIME64_5 2870177450012600261ULL

static inline uint64_t xxh_rotl64(uint64_t x, int r)
{
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t xxh_read64_le(const uint8_t *p)
{
    return ((uint64_t)p[0])       |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static inline uint32_t xxh_read32_le(const uint8_t *p)
{
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint8_t xxh_ascii_lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static inline uint64_t xxh_read64_le_lower(const uint8_t *p)
{
    return ((uint64_t)xxh_ascii_lower(p[0]))       |
           ((uint64_t)xxh_ascii_lower(p[1]) << 8)  |
           ((uint64_t)xxh_ascii_lower(p[2]) << 16) |
           ((uint64_t)xxh_ascii_lower(p[3]) << 24) |
           ((uint64_t)xxh_ascii_lower(p[4]) << 32) |
           ((uint64_t)xxh_ascii_lower(p[5]) << 40) |
           ((uint64_t)xxh_ascii_lower(p[6]) << 48) |
           ((uint64_t)xxh_ascii_lower(p[7]) << 56);
}

static inline uint32_t xxh_read32_le_lower(const uint8_t *p)
{
    return ((uint32_t)xxh_ascii_lower(p[0]))       |
           ((uint32_t)xxh_ascii_lower(p[1]) << 8)  |
           ((uint32_t)xxh_ascii_lower(p[2]) << 16) |
           ((uint32_t)xxh_ascii_lower(p[3]) << 24);
}

static inline uint64_t xxh_round64(uint64_t acc, uint64_t input)
{
    acc += input * XXH_PRIME64_2;
    acc  = xxh_rotl64(acc, 31);
    acc *= XXH_PRIME64_1;
    return acc;
}

static inline uint64_t xxh_merge_round64(uint64_t acc, uint64_t val)
{
    val  = xxh_round64(0, val);
    acc ^= val;
    acc  = acc * XXH_PRIME64_1 + XXH_PRIME64_4;
    return acc;
}

static inline uint64_t xxh_avalanche64(uint64_t h)
{
    h ^= h >> 33;
    h *= XXH_PRIME64_2;
    h ^= h >> 29;
    h *= XXH_PRIME64_3;
    h ^= h >> 32;
    return h;
}

static inline uint64_t xxhash64(const void *data, size_t len, uint64_t seed)
{
    const uint8_t *p = (const uint8_t *)data;
    const uint8_t *end = p + len;
    uint64_t h;

    if (len >= 32) {
        const uint8_t *limit = end - 32;
        uint64_t v1 = seed + XXH_PRIME64_1 + XXH_PRIME64_2;
        uint64_t v2 = seed + XXH_PRIME64_2;
        uint64_t v3 = seed;
        uint64_t v4 = seed - XXH_PRIME64_1;

        do {
            v1 = xxh_round64(v1, xxh_read64_le(p));      p += 8;
            v2 = xxh_round64(v2, xxh_read64_le(p));      p += 8;
            v3 = xxh_round64(v3, xxh_read64_le(p));      p += 8;
            v4 = xxh_round64(v4, xxh_read64_le(p));      p += 8;
        } while (p <= limit);

        h = xxh_rotl64(v1, 1) + xxh_rotl64(v2, 7) +
            xxh_rotl64(v3, 12) + xxh_rotl64(v4, 18);
        h = xxh_merge_round64(h, v1);
        h = xxh_merge_round64(h, v2);
        h = xxh_merge_round64(h, v3);
        h = xxh_merge_round64(h, v4);
    } else {
        h = seed + XXH_PRIME64_5;
    }

    h += (uint64_t)len;

    while (p + 8 <= end) {
        uint64_t k1 = xxh_round64(0, xxh_read64_le(p));
        h ^= k1;
        h  = xxh_rotl64(h, 27) * XXH_PRIME64_1 + XXH_PRIME64_4;
        p += 8;
    }

    if (p + 4 <= end) {
        h ^= (uint64_t)xxh_read32_le(p) * XXH_PRIME64_1;
        h  = xxh_rotl64(h, 23) * XXH_PRIME64_2 + XXH_PRIME64_3;
        p += 4;
    }

    while (p < end) {
        h ^= (uint64_t)(*p) * XXH_PRIME64_5;
        h  = xxh_rotl64(h, 11) * XXH_PRIME64_1;
        p++;
    }

    return xxh_avalanche64(h);
}

/**
 * Canonical XXH64 hash of a domain name normalized to lowercase with trailing
 * dots stripped in a single zero-allocation pass.
 */
static inline uint64_t xxhash64_domain_lower(const char *domain, size_t len)
{
    while (len > 0 && domain[len - 1] == '.') {
        len--;
    }

    const uint8_t *p = (const uint8_t *)domain;
    const uint8_t *end = p + len;
    uint64_t h;

    if (len >= 32) {
        const uint8_t *limit = end - 32;
        uint64_t v1 = XXH_PRIME64_1 + XXH_PRIME64_2;
        uint64_t v2 = XXH_PRIME64_2;
        uint64_t v3 = 0;
        uint64_t v4 = 0ULL - XXH_PRIME64_1;

        do {
            v1 = xxh_round64(v1, xxh_read64_le_lower(p)); p += 8;
            v2 = xxh_round64(v2, xxh_read64_le_lower(p)); p += 8;
            v3 = xxh_round64(v3, xxh_read64_le_lower(p)); p += 8;
            v4 = xxh_round64(v4, xxh_read64_le_lower(p)); p += 8;
        } while (p <= limit);

        h = xxh_rotl64(v1, 1) + xxh_rotl64(v2, 7) +
            xxh_rotl64(v3, 12) + xxh_rotl64(v4, 18);
        h = xxh_merge_round64(h, v1);
        h = xxh_merge_round64(h, v2);
        h = xxh_merge_round64(h, v3);
        h = xxh_merge_round64(h, v4);
    } else {
        h = XXH_PRIME64_5;
    }

    h += (uint64_t)len;

    while (p + 8 <= end) {
        uint64_t k1 = xxh_round64(0, xxh_read64_le_lower(p));
        h ^= k1;
        h  = xxh_rotl64(h, 27) * XXH_PRIME64_1 + XXH_PRIME64_4;
        p += 8;
    }

    if (p + 4 <= end) {
        h ^= (uint64_t)xxh_read32_le_lower(p) * XXH_PRIME64_1;
        h  = xxh_rotl64(h, 23) * XXH_PRIME64_2 + XXH_PRIME64_3;
        p += 4;
    }

    while (p < end) {
        h ^= (uint64_t)xxh_ascii_lower(*p) * XXH_PRIME64_5;
        h  = xxh_rotl64(h, 11) * XXH_PRIME64_1;
        p++;
    }

    return xxh_avalanche64(h);
}

#ifdef __cplusplus
}
#endif

#endif /* XXHASH64_H */
