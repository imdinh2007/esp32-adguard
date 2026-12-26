#include "upstream_dns.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "config_store.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "net/net_manager.h"

static const char *TAG = "upstream_dns";

#define DOT_RETRY_COOLDOWN_US (60LL * 1000000LL)
#define DOH_RETRY_COOLDOWN_US (60LL * 1000000LL)

static SemaphoreHandle_t        s_dot_lock       = NULL;
static esp_tls_t               *s_dot_tls        = NULL;
static volatile int64_t         s_dot_backoff_us = 0;
static volatile int64_t         s_dot_last_ok_us = 0;
static volatile int64_t         s_doh_backoff_us = 0;
static volatile upstream_tier_t s_active_tier    = UPSTREAM_TIER_UDP_BOOTSTRAP;

static bool is_time_synced(void)
{
    time_t now = time(NULL);
    struct tm tm_info;
    gmtime_r(&now, &tm_info);
    return (tm_info.tm_year + 1900) >= 2024;
}

static void dot_close_locked(void)
{
    if (s_dot_tls) {
        esp_tls_conn_destroy(s_dot_tls);
        s_dot_tls = NULL;
    }
}

static esp_err_t dot_ensure_conn_locked(const app_config_t *cfg)
{
    if (s_dot_tls) {
        return ESP_OK;
    }
    esp_tls_t *tls = esp_tls_init();
    if (!tls) {
        return ESP_ERR_NO_MEM;
    }

    static const tls_keep_alive_cfg_t ka = {
        .keep_alive_enable   = true,
        .keep_alive_idle     = 20,
        .keep_alive_interval = 10,
        .keep_alive_count    = 3,
    };

    esp_tls_cfg_t tcfg = {
        .crt_bundle_attach = esp_crt_bundle_attach,
        .common_name       = cfg->dot_sni[0] ? cfg->dot_sni : cfg->dot_host,
        .timeout_ms        = 2500,
        .keep_alive_cfg    = (tls_keep_alive_cfg_t *)&ka,
    };

    int ret = esp_tls_conn_new_sync(cfg->dot_host, (int)strlen(cfg->dot_host),
                                    853, &tcfg, tls);
    if (ret != 1) {
        esp_tls_conn_destroy(tls);
        return ESP_FAIL;
    }
    s_dot_tls = tls;
    return ESP_OK;
}

static esp_err_t tls_write_all(esp_tls_t *tls, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = esp_tls_conn_write(tls, buf + sent, len - sent);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n == ESP_TLS_ERR_SSL_WANT_WRITE || n == ESP_TLS_ERR_SSL_WANT_READ) {
            vTaskDelay(pdMS_TO_TICKS(5));
        } else {
            return ESP_FAIL;
        }
    }
    return ESP_OK;
}

static esp_err_t tls_read_all(esp_tls_t *tls, uint8_t *buf, size_t len)
{
    size_t got = 0;
    int64_t deadline = esp_timer_get_time() + 2500000LL;
    while (got < len && esp_timer_get_time() < deadline) {
        ssize_t n = esp_tls_conn_read(tls, buf + got, len - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
            vTaskDelay(pdMS_TO_TICKS(5));
        } else {
            return ESP_FAIL;
        }
    }
    return (got == len) ? ESP_OK : ESP_ERR_TIMEOUT;
}

static esp_err_t query_dot(const app_config_t *cfg,
                           const uint8_t *query, size_t query_len,
                           uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    if (query_len > 1232) {
        return ESP_ERR_INVALID_SIZE;
    }

    uint8_t frame[2 + 1232];
    frame[0] = (uint8_t)(query_len >> 8);
    frame[1] = (uint8_t)(query_len & 0xFFU);
    memcpy(frame + 2, query, query_len);

    xSemaphoreTake(s_dot_lock, portMAX_DELAY);
    esp_err_t err = ESP_FAIL;

    /* Try once on existing socket; if stale, reconnect and retry once. */
    for (int attempt = 0; attempt < 2; attempt++) {
        err = dot_ensure_conn_locked(cfg);
        if (err != ESP_OK) {
            break;
        }
        err = tls_write_all(s_dot_tls, frame, 2 + query_len);
        if (err == ESP_OK) {
            uint8_t len_hdr[2];
            err = tls_read_all(s_dot_tls, len_hdr, 2);
            if (err == ESP_OK) {
                size_t msg_len = ((size_t)len_hdr[0] << 8) | len_hdr[1];
                if (msg_len >= 12 && msg_len <= resp_cap) {
                    err = tls_read_all(s_dot_tls, resp, msg_len);
                    if (err == ESP_OK) {
                        *resp_len = msg_len;
                        s_dot_last_ok_us = esp_timer_get_time();
                        break;
                    }
                } else {
                    err = ESP_ERR_INVALID_SIZE;
                }
            }
        }
        dot_close_locked();
    }

    xSemaphoreGive(s_dot_lock);
    return err;
}

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    bool     overflow;
} doh_rx_t;

static esp_err_t doh_event_handler(esp_http_client_event_t *evt)
{
    doh_rx_t *rx = (doh_rx_t *)evt->user_data;
    if (evt->event_id == HTTP_EVENT_ON_DATA && rx && evt->data && evt->data_len > 0) {
        size_t copy = (size_t)evt->data_len;
        if (rx->len + copy <= rx->cap) {
            memcpy(rx->buf + rx->len, evt->data, copy);
            rx->len += copy;
        } else {
            rx->overflow = true;
        }
    }
    return ESP_OK;
}

static esp_err_t query_doh(const app_config_t *cfg,
                           const uint8_t *query, size_t query_len,
                           uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    doh_rx_t rx = { .buf = resp, .cap = resp_cap, .len = 0 };
    esp_http_client_config_t hcfg = {
        .url               = cfg->doh_url,
        .method            = HTTP_METHOD_POST,
        .timeout_ms        = 4000,
        .event_handler     = doh_event_handler,
        .user_data         = &rx,
        .crt_bundle_attach = esp_crt_bundle_attach,
    };

    esp_http_client_handle_t client = esp_http_client_init(&hcfg);
    if (!client) {
        return ESP_ERR_NO_MEM;
    }

    esp_http_client_set_header(client, "Content-Type", "application/dns-message");
    esp_http_client_set_header(client, "Accept", "application/dns-message");
    esp_http_client_set_post_field(client, (const char *)query, (int)query_len);

    esp_err_t err = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);
    esp_http_client_cleanup(client);

    if (err == ESP_OK && status == 200 && !rx.overflow && rx.len >= 12) {
        *resp_len = rx.len;
        return ESP_OK;
    }
    return ESP_FAIL;
}

static esp_err_t query_udp_plain(const uint8_t *query, size_t query_len,
                                 uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    uint32_t dns_ip = net_manager_get_dorm_dns_ip();
    if (dns_ip == 0) {
        dns_ip = inet_addr("1.1.1.1");
    }

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        return ESP_FAIL;
    }

    struct timeval tv = { .tv_sec = 2, .tv_usec = 500000 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst = {
        .sin_family      = AF_INET,
        .sin_port        = htons(53),
        .sin_addr.s_addr = dns_ip,
    };

    ssize_t sent = sendto(sock, query, query_len, 0, (struct sockaddr *)&dst, sizeof(dst));
    if (sent != (ssize_t)query_len) {
        close(sock);
        return ESP_FAIL;
    }

    ssize_t n = recvfrom(sock, resp, resp_cap, 0, NULL, NULL);
    close(sock);
    if (n >= 12) {
        *resp_len = (size_t)n;
        return ESP_OK;
    }
    return ESP_FAIL;
}

static void dot_keepalive_task(void *arg)
{
    (void)arg;
    /* Minimal RFC 1035 DNS A query for one.one.one.one (33 bytes). */
    static const uint8_t probe_query[33] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x03, 'o', 'n', 'e',
        0x03, 'o', 'n', 'e',
        0x03, 'o', 'n', 'e',
        0x03, 'o', 'n', 'e',
        0x00, 0x00, 0x01, 0x00, 0x01
    };
    uint8_t resp[256];

    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(15000));
        const app_config_t *cfg = config_store_get();
        int64_t now = esp_timer_get_time();
        if (!is_time_synced() || !net_manager_has_uplink() ||
            cfg->dot_host[0] == '\0' || now < s_dot_backoff_us) {
            continue;
        }
        bool need_probe = false;
        xSemaphoreTake(s_dot_lock, portMAX_DELAY);
        if (!s_dot_tls || (now - s_dot_last_ok_us) >= 40LL * 1000000LL) {
            need_probe = true;
        }
        xSemaphoreGive(s_dot_lock);

        if (need_probe) {
            size_t rlen = 0;
            if (query_dot(cfg, probe_query, sizeof(probe_query), resp, sizeof(resp), &rlen) == ESP_OK) {
                s_active_tier = UPSTREAM_TIER_DOT;
                ESP_LOGD(TAG, "DoT keepalive warm (%u B)", (unsigned)rlen);
            } else {
                s_dot_backoff_us = esp_timer_get_time() + DOT_RETRY_COOLDOWN_US;
                ESP_LOGD(TAG, "DoT keepalive failed; backing off 60s");
            }
        }
    }
}

esp_err_t upstream_dns_init(void)
{
    if (!s_dot_lock) {
        s_dot_lock = xSemaphoreCreateMutex();
        if (!s_dot_lock) {
            return ESP_ERR_NO_MEM;
        }
    }
    xTaskCreatePinnedToCore(dot_keepalive_task, "dot_ka", 6144, NULL, 2, NULL, 0);
    ESP_LOGI(TAG, "Upstream resolver ready (DoT keepalive -> DoH -> UDP/53)");
    return ESP_OK;
}

esp_err_t upstream_dns_query(const uint8_t *query, size_t query_len,
                             uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    if (!query || !resp || !resp_len) {
        return ESP_ERR_INVALID_ARG;
    }

    const app_config_t *cfg = config_store_get();

    /* Pre-SNTP boot window: allow plain UDP/53 so NTP can sync system time for TLS */
    if (!is_time_synced()) {
        s_active_tier = UPSTREAM_TIER_UDP_BOOTSTRAP;
        return query_udp_plain(query, query_len, resp, resp_cap, resp_len);
    }

    int64_t now = esp_timer_get_time();

    /* Tier 1: Persistent DoT (port 853) */
    if (cfg->dot_host[0] != '\0' && now >= s_dot_backoff_us) {
        if (query_dot(cfg, query, query_len, resp, resp_cap, resp_len) == ESP_OK) {
            s_active_tier = UPSTREAM_TIER_DOT;
            return ESP_OK;
        }
        s_dot_backoff_us = now + DOT_RETRY_COOLDOWN_US;
        ESP_LOGW(TAG, "DoT failed, falling back to DoH (retry in 60s)");
    }

    /* Tier 2: DoH (port 443) */
    if (cfg->doh_url[0] != '\0' && now >= s_doh_backoff_us) {
        if (query_doh(cfg, query, query_len, resp, resp_cap, resp_len) == ESP_OK) {
            s_active_tier = UPSTREAM_TIER_DOH;
            return ESP_OK;
        }
        s_doh_backoff_us = now + DOH_RETRY_COOLDOWN_US;
        ESP_LOGW(TAG, "DoH failed, falling back to Dorm UDP/53 (retry in 60s)");
    }

    /* Tier 3: Dorm DHCP UDP/53 */
    s_active_tier = UPSTREAM_TIER_UDP_FALLBACK;
    return query_udp_plain(query, query_len, resp, resp_cap, resp_len);
}

upstream_tier_t upstream_dns_get_active_tier(void)
{
    return s_active_tier;
}

const char *upstream_dns_tier_str(upstream_tier_t tier)
{
    switch (tier) {
    case UPSTREAM_TIER_DOT:           return "DoT (853)";
    case UPSTREAM_TIER_DOH:           return "DoH (443)";
    case UPSTREAM_TIER_UDP_FALLBACK:  return "Dorm UDP/53 (fallback)";
    case UPSTREAM_TIER_UDP_BOOTSTRAP: return "UDP/53 (awaiting SNTP)";
    default:                          return "Unknown";
    }
}
