#include "dns_wire.h"

#include <string.h>

#define DNS_MAX_PTR_JUMPS 16

static inline uint16_t read_u16_be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t read_u32_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void write_u16_be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void write_u32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/**
 * Decode an RFC 1035 domain name starting at `offset` with compression pointer
 * loop protection. Writes decoded lowercase name to `out` (if non-NULL) and
 * returns the offset immediately after the name in the packet (or 0 on error).
 */
static size_t decode_name(const uint8_t *pkt, size_t pkt_len, size_t offset,
                          char *out, size_t out_cap, size_t *out_len)
{
    size_t pos = offset;
    size_t next_offset = 0;
    size_t written = 0;
    bool jumped = false;
    int jumps = 0;

    while (pos < pkt_len) {
        uint8_t label_len = pkt[pos];
        if (label_len == 0) {
            if (!jumped) {
                next_offset = pos + 1;
            }
            if (out && out_cap > 0) {
                out[written] = '\0';
            }
            if (out_len) {
                *out_len = written;
            }
            return next_offset;
        }

        if ((label_len & 0xC0U) == 0xC0U) {
            if (pos + 1 >= pkt_len || ++jumps > DNS_MAX_PTR_JUMPS) {
                return 0;
            }
            uint16_t ptr = (uint16_t)(((label_len & 0x3FU) << 8) | pkt[pos + 1]);
            if (ptr >= pkt_len) {
                return 0;
            }
            if (!jumped) {
                next_offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }

        if ((label_len & 0xC0U) != 0 || pos + 1 + label_len > pkt_len) {
            return 0;
        }

        if (out) {
            if (written > 0) {
                if (written + 1 >= out_cap) {
                    return 0;
                }
                out[written++] = '.';
            }
            if (written + label_len >= out_cap) {
                return 0;
            }
            for (uint8_t i = 0; i < label_len; i++) {
                uint8_t c = pkt[pos + 1 + i];
                if (c >= 'A' && c <= 'Z') {
                    c = (uint8_t)(c + ('a' - 'A'));
                }
                out[written++] = (char)c;
            }
        } else {
            if (written > 0) {
                written++;
            }
            written += label_len;
            if (written > DNS_MAX_NAME_LEN) {
                return 0;
            }
        }

        pos += 1 + label_len;
    }

    return 0;
}

bool dns_parse_query(const uint8_t *pkt, size_t len, dns_query_info_t *out)
{
    if (!pkt || !out || len < DNS_HEADER_SIZE + 5) {
        return false;
    }

    uint16_t flags = read_u16_be(pkt + 2);
    /* Must be a query (QR == 0) */
    if (flags & 0x8000U) {
        return false;
    }
    uint16_t qdcount = read_u16_be(pkt + 4);
    if (qdcount != 1) {
        return false;
    }

    size_t qend = decode_name(pkt, len, DNS_HEADER_SIZE,
                              out->qname, sizeof(out->qname), &out->qname_len);
    if (qend == 0 || qend + 4 > len) {
        return false;
    }

    out->txid                = read_u16_be(pkt);
    out->flags               = flags;
    out->qtype               = read_u16_be(pkt + qend);
    out->qclass              = read_u16_be(pkt + qend + 2);
    out->question_end_offset = qend + 4;
    return true;
}

size_t dns_build_blocked_reply(const uint8_t *query_pkt, size_t query_len,
                               const dns_query_info_t *info,
                               dns_block_mode_t mode, uint32_t ttl,
                               uint8_t *out_pkt, size_t out_cap)
{
    if (!query_pkt || !info || !out_pkt) {
        return 0;
    }
    size_t base_len = info->question_end_offset;
    if (base_len < DNS_HEADER_SIZE + 5 || base_len > query_len || base_len > out_cap) {
        return 0;
    }

    memcpy(out_pkt, query_pkt, base_len);

    /* Preserve RD flag, set QR=1, RA=1 */
    uint16_t rd = info->flags & 0x0100U;
    uint16_t rcode = (mode == DNS_BLOCK_NXDOMAIN) ? DNS_RCODE_NXDOMAIN : DNS_RCODE_NOERROR;
    write_u16_be(out_pkt + 2, (uint16_t)(0x8080U | rd | rcode));
    write_u16_be(out_pkt + 4, 1); /* QDCOUNT */
    write_u16_be(out_pkt + 6, 0); /* ANCOUNT */
    write_u16_be(out_pkt + 8, 0); /* NSCOUNT */
    write_u16_be(out_pkt + 10, 0); /* ARCOUNT */

    if (mode != DNS_BLOCK_ZERO_IP) {
        return base_len;
    }

    if (info->qtype == DNS_TYPE_A) {
        /* 2B name ptr + 2B type + 2B class + 4B TTL + 2B rdlen + 4B 0.0.0.0 = 16B */
        if (base_len + 16 > out_cap) {
            return 0;
        }
        uint8_t *ans = out_pkt + base_len;
        write_u16_be(ans, 0xC00CU);          /* pointer to QNAME at offset 12 */
        write_u16_be(ans + 2, DNS_TYPE_A);
        write_u16_be(ans + 4, 1);            /* IN */
        write_u32_be(ans + 6, ttl);
        write_u16_be(ans + 10, 4);
        memset(ans + 12, 0, 4);              /* 0.0.0.0 */
        write_u16_be(out_pkt + 6, 1);        /* ANCOUNT = 1 */
        return base_len + 16;
    }

    if (info->qtype == DNS_TYPE_AAAA) {
        /* 2B name ptr + 2B type + 2B class + 4B TTL + 2B rdlen + 16B :: = 28B */
        if (base_len + 28 > out_cap) {
            return 0;
        }
        uint8_t *ans = out_pkt + base_len;
        write_u16_be(ans, 0xC00CU);
        write_u16_be(ans + 2, DNS_TYPE_AAAA);
        write_u16_be(ans + 4, 1);
        write_u32_be(ans + 6, ttl);
        write_u16_be(ans + 10, 16);
        memset(ans + 12, 0, 16);             /* :: */
        write_u16_be(out_pkt + 6, 1);
        return base_len + 28;
    }

    /* HTTPS / SVCB / other types -> NOERROR with ANCOUNT=0 (NODATA) */
    return base_len;
}

size_t dns_build_sinkhole_reply(const uint8_t *query_pkt, size_t query_len,
                                const dns_query_info_t *info,
                                uint32_t sinkhole_ip_nbo, uint32_t ttl,
                                uint8_t *out_pkt, size_t out_cap)
{
    if (!query_pkt || !info || !out_pkt || sinkhole_ip_nbo == 0) {
        return 0;
    }
    size_t base_len = info->question_end_offset;
    if (base_len < DNS_HEADER_SIZE + 5 || base_len > query_len || base_len > out_cap) {
        return 0;
    }

    memcpy(out_pkt, query_pkt, base_len);

    uint16_t rd = info->flags & 0x0100U;
    write_u16_be(out_pkt + 2, (uint16_t)(0x8080U | rd | DNS_RCODE_NOERROR));
    write_u16_be(out_pkt + 4, 1); /* QDCOUNT */
    write_u16_be(out_pkt + 6, 0); /* ANCOUNT */
    write_u16_be(out_pkt + 8, 0); /* NSCOUNT */
    write_u16_be(out_pkt + 10, 0); /* ARCOUNT */

    if (info->qtype == DNS_TYPE_A) {
        if (base_len + 16 > out_cap) {
            return 0;
        }
        uint8_t *ans = out_pkt + base_len;
        write_u16_be(ans, 0xC00CU);
        write_u16_be(ans + 2, DNS_TYPE_A);
        write_u16_be(ans + 4, 1);
        write_u32_be(ans + 6, ttl);
        write_u16_be(ans + 10, 4);
        memcpy(ans + 12, &sinkhole_ip_nbo, 4);
        write_u16_be(out_pkt + 6, 1);
        return base_len + 16;
    }

    /* AAAA / HTTPS / SVCB / other types -> NOERROR NODATA so browsers use IPv4 sinkhole */
    return base_len;
}

size_t dns_build_servfail_reply(const uint8_t *query_pkt, size_t query_len,
                                uint8_t *out_pkt, size_t out_cap)
{
    if (!query_pkt || !out_pkt || query_len < DNS_HEADER_SIZE || out_cap < DNS_HEADER_SIZE) {
        return 0;
    }
    dns_query_info_t info;
    size_t base_len = DNS_HEADER_SIZE;
    if (dns_parse_query(query_pkt, query_len, &info) &&
        info.question_end_offset >= DNS_HEADER_SIZE + 5 &&
        info.question_end_offset <= query_len &&
        info.question_end_offset <= out_cap) {
        base_len = info.question_end_offset;
    }
    memcpy(out_pkt, query_pkt, base_len);
    uint16_t rd = read_u16_be(query_pkt + 2) & 0x0100U;
    write_u16_be(out_pkt + 2, (uint16_t)(0x8080U | rd | DNS_RCODE_SERVFAIL));
    write_u16_be(out_pkt + 4, (base_len > DNS_HEADER_SIZE) ? 1 : 0);
    write_u16_be(out_pkt + 6, 0);
    write_u16_be(out_pkt + 8, 0);
    write_u16_be(out_pkt + 10, 0);
    return base_len;
}

bool dns_inspect_response(const uint8_t *resp, size_t resp_len,
                          uint32_t *out_min_ttl,
                          dns_cname_cb_t cname_cb, void *ctx)
{
    uint32_t min_ttl = 300;
    bool have_ttl = false;
    bool blocked = false;

    if (!resp || resp_len < DNS_HEADER_SIZE) {
        if (out_min_ttl) {
            *out_min_ttl = 30;
        }
        return false;
    }

    uint16_t qdcount = read_u16_be(resp + 4);
    uint16_t ancount = read_u16_be(resp + 6);
    size_t pos = DNS_HEADER_SIZE;

    for (uint16_t i = 0; i < qdcount; i++) {
        pos = decode_name(resp, resp_len, pos, NULL, 0, NULL);
        if (pos == 0 || pos + 4 > resp_len) {
            goto done;
        }
        pos += 4;
    }

    char cname_buf[DNS_MAX_NAME_LEN + 1];
    for (uint16_t i = 0; i < ancount; i++) {
        pos = decode_name(resp, resp_len, pos, NULL, 0, NULL);
        if (pos == 0 || pos + 10 > resp_len) {
            goto done;
        }
        uint16_t rtype  = read_u16_be(resp + pos);
        uint32_t ttl    = read_u32_be(resp + pos + 4);
        uint16_t rdlen  = read_u16_be(resp + pos + 8);
        pos += 10;

        if (pos + rdlen > resp_len) {
            goto done;
        }

        if (!have_ttl || ttl < min_ttl) {
            min_ttl = ttl;
            have_ttl = true;
        }

        if (rtype == DNS_TYPE_CNAME && cname_cb) {
            size_t cname_len = 0;
            size_t next = decode_name(resp, resp_len, pos, cname_buf, sizeof(cname_buf), &cname_len);
            if (next != 0 && cname_len > 0) {
                if (cname_cb(cname_buf, cname_len, ctx)) {
                    blocked = true;
                    break;
                }
            }
        }

        pos += rdlen;
    }

done:
    if (out_min_ttl) {
        if (!have_ttl) {
            min_ttl = 60;
        } else if (min_ttl < 30) {
            min_ttl = 30;
        } else if (min_ttl > 3600) {
            min_ttl = 3600;
        }
        *out_min_ttl = min_ttl;
    }
    return blocked;
}

const char *dns_qtype_str(uint16_t qtype)
{
    switch (qtype) {
    case 1:   return "A";
    case 2:   return "NS";
    case 5:   return "CNAME";
    case 6:   return "SOA";
    case 12:  return "PTR";
    case 15:  return "MX";
    case 16:  return "TXT";
    case 28:  return "AAAA";
    case 33:  return "SRV";
    case 64:  return "SVCB";
    case 65:  return "HTTPS";
    case 255: return "ANY";
    default:  return "OTHER";
    }
}
