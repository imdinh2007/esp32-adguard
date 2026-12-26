#ifndef UPSTREAM_DNS_H
#define UPSTREAM_DNS_H

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    UPSTREAM_TIER_DOT = 0,
    UPSTREAM_TIER_DOH,
    UPSTREAM_TIER_UDP_FALLBACK,
    UPSTREAM_TIER_UDP_BOOTSTRAP,
} upstream_tier_t;

esp_err_t upstream_dns_init(void);

/**
 * Resolve a DNS wire query via the 3-tier encrypted hierarchy:
 *   1. Persistent DoT (TCP/TLS port 853)
 *   2. DoH fallback (HTTPS POST port 443, RFC 8484)
 *   3. Dorm DHCP UDP/53 fallback (also used pre-SNTP boot before year >= 2024)
 */
esp_err_t upstream_dns_query(const uint8_t *query, size_t query_len,
                             uint8_t *resp, size_t resp_cap, size_t *resp_len);

upstream_tier_t upstream_dns_get_active_tier(void);
const char     *upstream_dns_tier_str(upstream_tier_t tier);

#ifdef __cplusplus
}
#endif

#endif /* UPSTREAM_DNS_H */
