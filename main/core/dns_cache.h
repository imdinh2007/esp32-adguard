#ifndef DNS_CACHE_H
#define DNS_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNS_CACHE_CAPACITY   1024
#define DNS_CACHE_MAX_RDATA  512

/** Allocate PSRAM LRU + open-addressed hash table cache. */
esp_err_t dns_cache_init(void);

/** Look up a cached DNS response. Copies payload to out_pkt and patches txid. */
bool dns_cache_get(const char *qname, size_t qname_len, uint16_t qtype,
                   uint16_t txid, uint8_t *out_pkt, size_t out_cap, size_t *out_len);

/** Insert or replace a DNS response in cache (skipped if pkt_len > DNS_CACHE_MAX_RDATA). */
void dns_cache_put(const char *qname, size_t qname_len, uint16_t qtype,
                   const uint8_t *pkt, size_t pkt_len, uint32_t ttl_sec);

/** Evict all cached entries (all qtypes) matching a domain name. */
void dns_cache_evict_domain(const char *domain, size_t domain_len);

/** Flush the entire cache (e.g., after blocklist update or toggle). */
void dns_cache_flush(void);

#ifdef __cplusplus
}
#endif

#endif /* DNS_CACHE_H */
