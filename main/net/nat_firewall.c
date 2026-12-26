#include "nat_firewall.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

#include "core/query_log.h"
#include "esp_log.h"
#include "esp_netif_net_stack.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "lwip/err.h"
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"

static const char *TAG = "nat_firewall";

#define ETH_HDR_LEN     14
#define ETH_TYPE_IPV4   0x0800U
#define IP_PROTO_TCP    6U
#define IP_PROTO_UDP    17U
#define HIJACK_SLOTS    32
#define HIJACK_TTL_US   (5LL * 1000000LL)

typedef struct {
    bool     used;
    uint32_t client_ip;   /* network byte order */
    uint16_t client_port; /* network byte order */
    uint16_t txid;        /* network byte order */
    uint32_t orig_dst_ip; /* network byte order */
    int64_t  ts_us;
} hijack_entry_t;

static portMUX_TYPE      s_mux          = portMUX_INITIALIZER_UNLOCKED;
static hijack_entry_t    s_table[HIJACK_SLOTS];
static struct netif     *s_ap_lwip      = NULL;
static netif_input_fn    s_orig_input   = NULL;
static netif_output_fn   s_orig_output  = NULL;
static uint32_t          s_ap_ip_nbo    = 0;
static volatile bool     s_hijack_53    = true;
static volatile bool     s_block_853    = true;

static inline uint16_t rd_u16_be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t rd_u32_raw(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void wr_u32_raw(uint8_t *p, uint32_t v)
{
    memcpy(p, &v, sizeof(v));
}

/** Standard RFC 1071 IPv4 header checksum (returns checksum in network byte order bytes). */
static void recompute_ip4_checksum(uint8_t *ip_hdr, size_t ihl)
{
    ip_hdr[10] = 0;
    ip_hdr[11] = 0;
    uint32_t sum = 0;
    for (size_t i = 0; i < ihl; i += 2) {
        sum += ((uint32_t)ip_hdr[i] << 8) | ip_hdr[i + 1];
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    uint16_t chksum = (uint16_t)(~sum);
    ip_hdr[10] = (uint8_t)(chksum >> 8);
    ip_hdr[11] = (uint8_t)(chksum & 0xFFU);
}

static void record_hijack(uint32_t client_ip, uint16_t client_port,
                          uint16_t txid, uint32_t orig_dst_ip, int64_t now_us)
{
    int slot = -1;
    int oldest = 0;
    int64_t oldest_ts = INT64_MAX;

    portENTER_CRITICAL(&s_mux);
    for (int i = 0; i < HIJACK_SLOTS; i++) {
        if (s_table[i].used &&
            s_table[i].client_ip == client_ip &&
            s_table[i].client_port == client_port &&
            s_table[i].txid == txid) {
            slot = i;
            break;
        }
        if (!s_table[i].used || (now_us - s_table[i].ts_us) > HIJACK_TTL_US) {
            slot = i;
            break;
        }
        if (s_table[i].ts_us < oldest_ts) {
            oldest_ts = s_table[i].ts_us;
            oldest = i;
        }
    }
    if (slot < 0) {
        slot = oldest;
    }
    s_table[slot].used        = true;
    s_table[slot].client_ip   = client_ip;
    s_table[slot].client_port = client_port;
    s_table[slot].txid        = txid;
    s_table[slot].orig_dst_ip = orig_dst_ip;
    s_table[slot].ts_us       = now_us;
    portEXIT_CRITICAL(&s_mux);
}

static bool pop_hijack(uint32_t client_ip, uint16_t client_port,
                       uint16_t txid, uint32_t *out_orig_dst_ip)
{
    bool found = false;
    int64_t now_us = esp_timer_get_time();

    portENTER_CRITICAL(&s_mux);
    for (int i = 0; i < HIJACK_SLOTS; i++) {
        if (s_table[i].used &&
            s_table[i].client_ip == client_ip &&
            s_table[i].client_port == client_port &&
            s_table[i].txid == txid) {
            if ((now_us - s_table[i].ts_us) <= HIJACK_TTL_US) {
                *out_orig_dst_ip = s_table[i].orig_dst_ip;
                found = true;
            }
            s_table[i].used = false;
            break;
        }
    }
    portEXIT_CRITICAL(&s_mux);
    return found;
}

/**
 * Wrapper around SoftAP lwIP `netif->input`.
 * Receives raw Ethernet frames (14-byte eth_hdr + IPv4 payload).
 */
static err_t fw_input_wrapper(struct pbuf *p, struct netif *inp)
{
    if (!p || !p->payload || (!s_hijack_53 && !s_block_853)) {
        return s_orig_input(p, inp);
    }

    if (p->len >= ETH_HDR_LEN + 20) {
        uint8_t *eth = (uint8_t *)p->payload;
        uint16_t eth_type = rd_u16_be(eth + 12);
        if (eth_type == ETH_TYPE_IPV4) {
            uint8_t *ip = eth + ETH_HDR_LEN;
            uint8_t ver = ip[0] >> 4;
            size_t ihl = (size_t)(ip[0] & 0x0FU) * 4U;
            if (ver == 4 && ihl >= 20 && p->len >= ETH_HDR_LEN + ihl + 8) {
                uint8_t proto = ip[9];
                uint32_t src_ip = rd_u32_raw(ip + 12);
                uint32_t dst_ip = rd_u32_raw(ip + 16);
                uint32_t ap_ip = s_ap_ip_nbo;

                /* Ignore local AP traffic, broadcasts, and IPv4 multicast (224.0.0.0/4) */
                uint8_t first_octet = ip[16];
                bool is_external = (dst_ip != ap_ip) &&
                                   (dst_ip != 0xFFFFFFFFU) &&
                                   ((first_octet & 0xF0U) != 0xE0U);

                if (is_external) {
                    uint8_t *l4 = ip + ihl;
                    uint16_t dst_port = rd_u16_be(l4 + 2);

                    /* 1) Block DoT (TCP/853) and DoQ (UDP/853) */
                    if (s_block_853 && dst_port == 853 &&
                        (proto == IP_PROTO_TCP || proto == IP_PROTO_UDP)) {
                        query_log_inc_bypass_drop();
                        pbuf_free(p);
                        return ERR_OK;
                    }

                    /* 2) Transparently hijack hardcoded DNS (UDP/53) to AP's DNS server */
                    if (s_hijack_53 && proto == IP_PROTO_UDP && dst_port == 53 &&
                        p->len >= ETH_HDR_LEN + ihl + 10) {
                        uint16_t src_port_nbo;
                        uint16_t txid_nbo;
                        memcpy(&src_port_nbo, l4, 2);
                        memcpy(&txid_nbo, l4 + 8, 2);

                        record_hijack(src_ip, src_port_nbo, txid_nbo, dst_ip, esp_timer_get_time());

                        /* Rewrite destination IP -> AP IP, update IPv4 checksum, clear UDP checksum */
                        wr_u32_raw(ip + 16, ap_ip);
                        recompute_ip4_checksum(ip, ihl);
                        l4[6] = 0;
                        l4[7] = 0;
                    }
                }
            }
        }
    }

    return s_orig_input(p, inp);
}

/**
 * Wrapper around SoftAP lwIP `netif->output`.
 * Receives IPv4 packets directly (no Ethernet header).
 * Restores spoofed source IP so clients accept hijacked DNS replies seamlessly.
 */
static err_t fw_output_wrapper(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    if (p && p->payload && s_hijack_53 && p->len >= 20) {
        uint8_t *ip = (uint8_t *)p->payload;
        uint8_t ver = ip[0] >> 4;
        size_t ihl = (size_t)(ip[0] & 0x0FU) * 4U;
        if (ver == 4 && ihl >= 20 && ip[9] == IP_PROTO_UDP && p->len >= ihl + 10) {
            uint32_t src_ip = rd_u32_raw(ip + 12);
            if (src_ip == s_ap_ip_nbo) {
                uint8_t *udp = ip + ihl;
                uint16_t src_port = rd_u16_be(udp);
                if (src_port == 53) {
                    uint32_t dst_ip = rd_u32_raw(ip + 16);
                    uint16_t dst_port_nbo;
                    uint16_t txid_nbo;
                    memcpy(&dst_port_nbo, udp + 2, 2);
                    memcpy(&txid_nbo, udp + 8, 2);

                    uint32_t orig_dst_ip = 0;
                    if (pop_hijack(dst_ip, dst_port_nbo, txid_nbo, &orig_dst_ip)) {
                        wr_u32_raw(ip + 12, orig_dst_ip);
                        recompute_ip4_checksum(ip, ihl);
                        udp[6] = 0;
                        udp[7] = 0;
                    }
                }
            }
        }
    }

    return s_orig_output(netif, p, ipaddr);
}

esp_err_t nat_firewall_attach(esp_netif_t *ap_netif)
{
    if (!ap_netif) {
        return ESP_ERR_INVALID_ARG;
    }

    struct netif *lwip_if = (struct netif *)esp_netif_get_netif_impl(ap_netif);
    if (!lwip_if) {
        ESP_LOGE(TAG, "Failed to get lwIP netif for SoftAP");
        return ESP_FAIL;
    }

    esp_netif_ip_info_t ip_info;
    if (esp_netif_get_ip_info(ap_netif, &ip_info) != ESP_OK) {
        return ESP_FAIL;
    }

    portENTER_CRITICAL(&s_mux);
    if (s_ap_lwip == lwip_if && s_orig_input != NULL) {
        s_ap_ip_nbo = ip_info.ip.addr;
        portEXIT_CRITICAL(&s_mux);
        return ESP_OK;
    }
    memset(s_table, 0, sizeof(s_table));
    s_ap_ip_nbo   = ip_info.ip.addr;
    s_ap_lwip     = lwip_if;
    s_orig_input  = lwip_if->input;
    s_orig_output = lwip_if->output;
    lwip_if->input  = fw_input_wrapper;
    lwip_if->output = fw_output_wrapper;
    portEXIT_CRITICAL(&s_mux);

    ESP_LOGI(TAG, "Attached NAT firewall hooks to SoftAP netif (hijack53=%d, block853=%d)",
             s_hijack_53, s_block_853);
    return ESP_OK;
}

void nat_firewall_detach(void)
{
    portENTER_CRITICAL(&s_mux);
    if (s_ap_lwip && s_orig_input) {
        s_ap_lwip->input  = s_orig_input;
        s_ap_lwip->output = s_orig_output;
    }
    s_ap_lwip     = NULL;
    s_orig_input  = NULL;
    s_orig_output = NULL;
    memset(s_table, 0, sizeof(s_table));
    portEXIT_CRITICAL(&s_mux);
}

void nat_firewall_set_flags(bool hijack_port53, bool block_port853)
{
    s_hijack_53 = hijack_port53;
    s_block_853 = block_port853;
}
