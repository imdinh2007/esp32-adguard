#include "query_log.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static const char *TAG = "query_log";

static SemaphoreHandle_t  s_lock     = NULL;
static query_log_entry_t *s_ring     = NULL;
static uint32_t           s_write    = 0;
static uint32_t           s_count    = 0;
static uint32_t           s_next_id  = 1;
static query_counters_t   s_counters = {0};
static query_log_cb_t     s_cb       = NULL;

esp_err_t query_log_init(void)
{
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
        if (!s_lock) {
            return ESP_ERR_NO_MEM;
        }
    }
    s_ring = (query_log_entry_t *)heap_caps_calloc(
        QUERY_LOG_CAPACITY, sizeof(query_log_entry_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_ring) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "Query log ready: %u entries (%u KB PSRAM)",
             (unsigned)QUERY_LOG_CAPACITY,
             (unsigned)((QUERY_LOG_CAPACITY * sizeof(query_log_entry_t)) / 1024));
    return ESP_OK;
}

void query_log_set_callback(query_log_cb_t cb)
{
    s_cb = cb;
}

void query_log_record(uint32_t client_ip, const char *domain, uint16_t qtype,
                      query_log_status_t status, uint16_t latency_ms)
{
    if (!s_ring || !domain) {
        return;
    }

    query_log_entry_t entry;
    entry.ts_epoch   = (int64_t)time(NULL);
    entry.client_ip  = client_ip;
    entry.qtype      = qtype;
    entry.latency_ms = latency_ms;
    entry.status     = status;
    strlcpy(entry.domain, domain, sizeof(entry.domain));

    xSemaphoreTake(s_lock, portMAX_DELAY);
    entry.id = s_next_id++;
    s_ring[s_write] = entry;
    s_write = (s_write + 1U) % QUERY_LOG_CAPACITY;
    if (s_count < QUERY_LOG_CAPACITY) {
        s_count++;
    }

    s_counters.total++;
    switch (status) {
    case LOG_STATUS_CACHED:
        s_counters.cached++;
        break;
    case LOG_STATUS_BLOCKED:
    case LOG_STATUS_BLOCKED_USER:
        s_counters.blocked++;
        break;
    case LOG_STATUS_CNAME_BLOCKED:
        s_counters.blocked++;
        s_counters.cname_blocked++;
        break;
    case LOG_STATUS_BYPASS_BLOCKED:
        s_counters.blocked++;
        s_counters.bypass_blocked++;
        break;
    default:
        break;
    }
    xSemaphoreGive(s_lock);

    query_log_cb_t cb = s_cb;
    if (cb) {
        cb(&entry);
    }
}

void query_log_inc_bypass_drop(void)
{
    if (!s_lock) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_counters.bypass_blocked++;
    xSemaphoreGive(s_lock);
}

size_t query_log_get_recent(query_log_entry_t *out, size_t max_entries)
{
    if (!s_ring || !out || max_entries == 0) {
        return 0;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    size_t n = (s_count < max_entries) ? s_count : max_entries;
    for (size_t i = 0; i < n; i++) {
        uint32_t idx = (s_write + QUERY_LOG_CAPACITY - 1U - (uint32_t)i) % QUERY_LOG_CAPACITY;
        out[i] = s_ring[idx];
    }
    xSemaphoreGive(s_lock);
    return n;
}

void query_log_get_counters(query_counters_t *out)
{
    if (!out || !s_lock) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *out = s_counters;
    xSemaphoreGive(s_lock);
}

const char *query_log_status_str(query_log_status_t status)
{
    switch (status) {
    case LOG_STATUS_ALLOWED:        return "ALLOWED";
    case LOG_STATUS_CACHED:         return "CACHED";
    case LOG_STATUS_BLOCKED:        return "BLOCKED";
    case LOG_STATUS_BLOCKED_USER:   return "USER-BLOCK";
    case LOG_STATUS_CNAME_BLOCKED:  return "CNAME-BLOCK";
    case LOG_STATUS_BYPASS_BLOCKED: return "BYPASS-BLOCK";
    case LOG_STATUS_ERROR:          return "ERROR";
    default:                        return "UNKNOWN";
    }
}
