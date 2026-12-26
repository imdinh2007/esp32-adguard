#include "dns_server.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "config_store.h"
#include "core/dns_cache.h"
#include "core/dns_wire.h"
#include "core/filter_engine.h"
#include "core/query_log.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "net/net_manager.h"
#include "net/upstream_dns.h"

static const char *TAG = "dns_server";

#define DNS_QUEUE_DEPTH   24
#define DNS_WORKER_COUNT  2

typedef struct {
    struct sockaddr_in client_addr;
    dns_query_info_t   info;
    size_t             query_len;
    int64_t            rx_time_us;
    uint8_t            query_pkt[DNS_MAX_PACKET_SIZE];
} dns_job_t;

static int           s_listen_sock = -1;
static QueueHandle_t s_job_queue   = NULL; /* holds dns_job_t * */
static QueueHandle_t s_free_queue  = NULL; /* PSRAM job pool */
static dns_job_t    *s_job_pool    = NULL;

static void send_udp_reply(const struct sockaddr_in *client, const uint8_t *buf, size_t len)
{
    if (s_listen_sock >= 0 && buf && len > 0) {
        sendto(s_listen_sock, buf, len, 0,
               (const struct sockaddr *)client, sizeof(*client));
    }
}

static bool cname_block_check_cb(const char *cname, size_t len, void *ctx)
{
    (void)ctx;
    filter_verdict_t v = filter_engine_check_cname(cname, len);
    return (v != FILTER_ALLOWED);
}

static void dns_worker_task(void *arg)
{
    (void)arg;
    static const size_t k_resp_cap = DNS_MAX_PACKET_SIZE;
    uint8_t *resp_buf = (uint8_t *)malloc(k_resp_cap);
    uint8_t *blk_buf  = (uint8_t *)malloc(DNS_MAX_PACKET_SIZE);

    if (!resp_buf || !blk_buf) {
        ESP_LOGE(TAG, "Worker OOM");
        free(resp_buf);
        free(blk_buf);
        vTaskDelete(NULL);
        return;
    }

    for (;;) {
        dns_job_t *job = NULL;
        if (xQueueReceive(s_job_queue, &job, portMAX_DELAY) != pdTRUE || !job) {
            continue;
        }

        size_t resp_len = 0;
        esp_err_t err = upstream_dns_query(job->query_pkt, job->query_len,
                                           resp_buf, k_resp_cap, &resp_len);

        uint16_t lat_ms = (uint16_t)((esp_timer_get_time() - job->rx_time_us) / 1000LL);
        if (err != ESP_OK || resp_len < DNS_HEADER_SIZE) {
            size_t sf_len = dns_build_servfail_reply(job->query_pkt, job->query_len,
                                                     blk_buf, DNS_MAX_PACKET_SIZE);
            send_udp_reply(&job->client_addr, blk_buf, sf_len);
            query_log_record(job->client_addr.sin_addr.s_addr,
                             job->info.qname, job->info.qtype,
                             LOG_STATUS_ERROR, lat_ms);
            xQueueSend(s_free_queue, &job, 0);
            continue;
        }

        uint8_t upstream_rcode = resp_buf[3] & 0x0FU;
        bool txid_ok = (resp_buf[0] == (uint8_t)(job->info.txid >> 8) &&
                        resp_buf[1] == (uint8_t)(job->info.txid & 0xFFU) &&
                        (resp_buf[2] & 0x80U) != 0);
        if (!txid_ok) {
            size_t sf_len = dns_build_servfail_reply(job->query_pkt, job->query_len,
                                                     blk_buf, DNS_MAX_PACKET_SIZE);
            send_udp_reply(&job->client_addr, blk_buf, sf_len);
            query_log_record(job->client_addr.sin_addr.s_addr,
                             job->info.qname, job->info.qtype,
                             LOG_STATUS_ERROR, lat_ms);
            xQueueSend(s_free_queue, &job, 0);
            continue;
        }

        /* CNAME uncloaking check on upstream Answer section (skip if origin is explicitly allowed) */
        uint32_t min_ttl = 60;
        bool cname_blocked = false;
        if (upstream_rcode == 0 &&
            !filter_engine_domain_is_allowed_explicit(job->info.qname, job->info.qname_len)) {
            cname_blocked = dns_inspect_response(resp_buf, resp_len, &min_ttl,
                                                 cname_block_check_cb, NULL);
        }

        if (cname_blocked) {
            size_t blen = 0;
            uint32_t sink_ip = config_store_get()->stealth_sinkhole
                                   ? net_manager_get_local_ip_addr()
                                   : 0;
            if (sink_ip != 0) {
                blen = dns_build_sinkhole_reply(job->query_pkt, job->query_len,
                                                &job->info, sink_ip, 60,
                                                blk_buf, DNS_MAX_PACKET_SIZE);
            } else {
                blen = dns_build_blocked_reply(job->query_pkt, job->query_len,
                                               &job->info, DNS_BLOCK_ZERO_IP, 60,
                                               blk_buf, DNS_MAX_PACKET_SIZE);
            }
            send_udp_reply(&job->client_addr, blk_buf, blen);
            if (blen > 0) {
                dns_cache_put(job->info.qname, job->info.qname_len,
                              job->info.qtype, blk_buf, blen, 60);
            }
            query_log_record(job->client_addr.sin_addr.s_addr,
                             job->info.qname, job->info.qtype,
                             LOG_STATUS_CNAME_BLOCKED, lat_ms);
        } else {
            /* Ensure TXID matches original client query */
            resp_buf[0] = (uint8_t)(job->info.txid >> 8);
            resp_buf[1] = (uint8_t)(job->info.txid & 0xFFU);
            send_udp_reply(&job->client_addr, resp_buf, resp_len);
            if (upstream_rcode == 0 || upstream_rcode == 3) {
                dns_cache_put(job->info.qname, job->info.qname_len,
                              job->info.qtype, resp_buf, resp_len, min_ttl);
            }
            query_log_record(job->client_addr.sin_addr.s_addr,
                             job->info.qname, job->info.qtype,
                             (upstream_rcode == 0 || upstream_rcode == 3)
                                 ? LOG_STATUS_ALLOWED : LOG_STATUS_ERROR,
                             lat_ms);
        }
        xQueueSend(s_free_queue, &job, 0);
    }
}

static void dns_rx_task(void *arg)
{
    (void)arg;
    uint8_t *rx_buf    = (uint8_t *)malloc(DNS_MAX_PACKET_SIZE);
    uint8_t *reply_buf = (uint8_t *)malloc(DNS_MAX_PACKET_SIZE);

    if (!rx_buf || !reply_buf) {
        ESP_LOGE(TAG, "RX task OOM");
        free(rx_buf);
        free(reply_buf);
        vTaskDelete(NULL);
        return;
    }

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(TAG, "Failed creating UDP/53 socket: errno=%d", errno);
        vTaskDelete(NULL);
        return;
    }

    int reuse = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in bind_addr = {
        .sin_family      = AF_INET,
        .sin_port        = htons(53),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };

    if (bind(sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        ESP_LOGE(TAG, "Failed binding UDP/53: errno=%d", errno);
        close(sock);
        vTaskDelete(NULL);
        return;
    }

    s_listen_sock = sock;
    ESP_LOGI(TAG, "DNS server listening on UDP port 53 (fast-path + %d workers)", DNS_WORKER_COUNT);

    for (;;) {
        struct sockaddr_in client;
        socklen_t clen = sizeof(client);
        ssize_t n = recvfrom(sock, rx_buf, DNS_MAX_PACKET_SIZE, 0,
                             (struct sockaddr *)&client, &clen);
        if (n <= 0) {
            continue;
        }

        int64_t t0 = esp_timer_get_time();
        dns_query_info_t info;
        if (!dns_parse_query(rx_buf, (size_t)n, &info)) {
            continue;
        }

        /* Fast path 1: Rule engine + Canary / DoH bypass defense */
        filter_verdict_t verdict = filter_engine_check_domain(info.qname, info.qname_len);
        if (verdict != FILTER_ALLOWED) {
            dns_block_mode_t bmode = DNS_BLOCK_ZERO_IP;
            query_log_status_t st = LOG_STATUS_BLOCKED;
            switch (verdict) {
            case FILTER_BLOCKED_USER:
                st = LOG_STATUS_BLOCKED_USER;
                break;
            case FILTER_BLOCKED_BYPASS:
                st = LOG_STATUS_BYPASS_BLOCKED;
                break;
            case FILTER_CANARY_NXDOMAIN:
                bmode = DNS_BLOCK_NXDOMAIN;
                st = LOG_STATUS_BYPASS_BLOCKED;
                break;
            case FILTER_CANARY_NODATA:
                bmode = DNS_BLOCK_NODATA;
                st = LOG_STATUS_BYPASS_BLOCKED;
                break;
            default:
                break;
            }
            size_t rlen = 0;
            bool allow_sinkhole = (verdict == FILTER_BLOCKED || verdict == FILTER_BLOCKED_USER) &&
                                  config_store_get()->stealth_sinkhole;
            uint32_t sink_ip = allow_sinkhole ? net_manager_get_local_ip_addr() : 0;
            if (sink_ip != 0) {
                rlen = dns_build_sinkhole_reply(rx_buf, (size_t)n, &info,
                                                sink_ip, 60, reply_buf, DNS_MAX_PACKET_SIZE);
            } else {
                rlen = dns_build_blocked_reply(rx_buf, (size_t)n, &info,
                                               bmode, 60, reply_buf, DNS_MAX_PACKET_SIZE);
            }
            send_udp_reply(&client, reply_buf, rlen);
            query_log_record(client.sin_addr.s_addr, info.qname, info.qtype, st, 0);
            continue;
        }

        /* Fast path 2: PSRAM LRU DNS Cache */
        size_t clen_out = 0;
        if (dns_cache_get(info.qname, info.qname_len, info.qtype, info.txid,
                          reply_buf, DNS_MAX_PACKET_SIZE, &clen_out)) {
            send_udp_reply(&client, reply_buf, clen_out);
            query_log_record(client.sin_addr.s_addr, info.qname, info.qtype,
                             LOG_STATUS_CACHED, 0);
            continue;
        }

        /* Slow path: enqueue allowed cache miss via PSRAM job pool */
        dns_job_t *job = NULL;
        if (xQueueReceive(s_free_queue, &job, 0) == pdTRUE && job) {
            job->client_addr = client;
            job->info        = info;
            job->query_len   = (size_t)n;
            job->rx_time_us  = t0;
            memcpy(job->query_pkt, rx_buf, (size_t)n);
            if (xQueueSend(s_job_queue, &job, 0) != pdTRUE) {
                xQueueSend(s_free_queue, &job, 0);
                size_t sf_len = dns_build_servfail_reply(rx_buf, (size_t)n, reply_buf,
                                                         DNS_MAX_PACKET_SIZE);
                send_udp_reply(&client, reply_buf, sf_len);
                query_log_record(client.sin_addr.s_addr, info.qname, info.qtype,
                                 LOG_STATUS_ERROR, 0);
            }
        } else {
            size_t sf_len = dns_build_servfail_reply(rx_buf, (size_t)n, reply_buf,
                                                     DNS_MAX_PACKET_SIZE);
            send_udp_reply(&client, reply_buf, sf_len);
            query_log_record(client.sin_addr.s_addr, info.qname, info.qtype,
                             LOG_STATUS_ERROR, 0);
        }
    }
}

esp_err_t dns_server_start(void)
{
    if (!s_job_queue) {
        s_job_pool = (dns_job_t *)heap_caps_malloc(
            DNS_QUEUE_DEPTH * sizeof(dns_job_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_job_pool) {
            s_job_pool = (dns_job_t *)malloc(DNS_QUEUE_DEPTH * sizeof(dns_job_t));
        }
        s_job_queue  = xQueueCreate(DNS_QUEUE_DEPTH, sizeof(dns_job_t *));
        s_free_queue = xQueueCreate(DNS_QUEUE_DEPTH, sizeof(dns_job_t *));
        if (!s_job_pool || !s_job_queue || !s_free_queue) {
            return ESP_ERR_NO_MEM;
        }
        for (int i = 0; i < DNS_QUEUE_DEPTH; i++) {
            dns_job_t *slot = &s_job_pool[i];
            xQueueSend(s_free_queue, &slot, 0);
        }
    }

    for (int i = 0; i < DNS_WORKER_COUNT; i++) {
        char name[16];
        snprintf(name, sizeof(name), "dns_wrk_%d", i);
        if (xTaskCreatePinnedToCore(dns_worker_task, name, 10240, NULL, 6, NULL, 1) != pdPASS) {
            return ESP_FAIL;
        }
    }

    if (xTaskCreatePinnedToCore(dns_rx_task, "dns_rx", 6144, NULL, 10, NULL, 1) != pdPASS) {
        return ESP_FAIL;
    }

    return ESP_OK;
}
