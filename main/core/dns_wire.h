#ifndef DNS_WIRE_H
#define DNS_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DNS_MAX_PACKET_SIZE  1232
#define DNS_MAX_NAME_LEN     255
#define DNS_HEADER_SIZE      12

/* Common DNS RR types */
#define DNS_TYPE_A     1
#define DNS_TYPE_CNAME 5
#define DNS_TYPE_AAAA  28
#define DNS_TYPE_SVCB  64
#define DNS_TYPE_HTTPS 65

/* DNS response codes */
#define DNS_RCODE_NOERROR  0
#define DNS_RCODE_FORMERR  1
#define DNS_RCODE_SERVFAIL 2
#define DNS_RCODE_NXDOMAIN 3

typedef enum {
    DNS_BLOCK_ZERO_IP = 0, /* 0.0.0.0 for A, :: for AAAA, NODATA for others */
    DNS_BLOCK_NXDOMAIN,
    DNS_BLOCK_NODATA,
} dns_block_mode_t;

typedef struct {
    uint16_t txid;
    uint16_t flags;
    uint16_t qtype;
    uint16_t qclass;
    char     qname[DNS_MAX_NAME_LEN + 1];
    size_t   qname_len;
    size_t   question_end_offset;
} dns_query_info_t;

typedef bool (*dns_cname_cb_t)(const char *cname, size_t len, void *ctx);

/** Parse a DNS query packet safely (RFC 1035, bounds checked, pointer-loop guarded). */
bool dns_parse_query(const uint8_t *pkt, size_t len, dns_query_info_t *out);

/** Build a blocked/canary DNS reply directly from the client query packet. */
size_t dns_build_blocked_reply(const uint8_t *query_pkt, size_t query_len,
                               const dns_query_info_t *info,
                               dns_block_mode_t mode, uint32_t ttl,
                               uint8_t *out_pkt, size_t out_cap);

/**
 * Build a stealth sinkhole DNS reply:
 * - A queries receive `sinkhole_ip_nbo` (e.g. 10.53.0.1)
 * - AAAA / HTTPS / SVCB / other queries receive NOERROR NODATA so browsers use IPv4 HTTPS sinkhole
 */
size_t dns_build_sinkhole_reply(const uint8_t *query_pkt, size_t query_len,
                                const dns_query_info_t *info,
                                uint32_t sinkhole_ip_nbo, uint32_t ttl,
                                uint8_t *out_pkt, size_t out_cap);

/** Build a minimal SERVFAIL reply for upstream errors. */
size_t dns_build_servfail_reply(const uint8_t *query_pkt, size_t query_len,
                                uint8_t *out_pkt, size_t out_cap);

/**
 * Walk Answer RRs in an upstream DNS response:
 * - Extracts minimum TTL (clamped to [30, 3600] seconds)
 * - Calls cname_cb() for every CNAME (type == 5) target FQDN
 * Returns true if any callback returned true (indicating a CNAME block match).
 */
bool dns_inspect_response(const uint8_t *resp, size_t resp_len,
                          uint32_t *out_min_ttl,
                          dns_cname_cb_t cname_cb, void *ctx);

/** Return a short static label for a DNS query type (e.g., "A", "AAAA", "HTTPS"). */
const char *dns_qtype_str(uint16_t qtype);

#ifdef __cplusplus
}
#endif

#endif /* DNS_WIRE_H */
