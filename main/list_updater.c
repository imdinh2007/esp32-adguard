#include "list_updater.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config_store.h"
#include "core/dns_cache.h"
#include "core/filter_engine.h"
#include "core/xxhash64.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "net/net_manager.h"

static const char *TAG = "list_updater";

#define MAX_LIST_URLS     16
#define LINE_BUF_SIZE     512
#define READ_CHUNK_SIZE   4096
#define BADFILTER_CAP     256

static SemaphoreHandle_t s_status_lock = NULL;
static SemaphoreHandle_t s_trigger_sem = NULL;
static updater_status_t  s_status      = {0};

static void set_status(bool running, uint32_t total, uint32_t done,
                       uint32_t parsed, uint32_t err_code, const char *msg)
{
    xSemaphoreTake(s_status_lock, portMAX_DELAY);
    s_status.running      = running;
    s_status.lists_total  = total;
    s_status.lists_done   = done;
    s_status.rules_parsed = parsed;
    s_status.last_error   = err_code;
    if (msg) {
        strlcpy(s_status.status_msg, msg, sizeof(s_status.status_msg));
    }
    xSemaphoreGive(s_status_lock);
}

static size_t extract_urls(char *text, char *urls[], size_t max_urls)
{
    size_t count = 0;
    char *p = text;
    while (p && *p && count < max_urls) {
        char *nl = strchr(p, '\n');
        if (nl) {
            *nl = '\0';
        }
        while (*p == ' ' || *p == '\t' || *p == '\r') {
            p++;
        }
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r')) {
            p[--len] = '\0';
        }
        if (len > 8 && (strncmp(p, "https://", 8) == 0 || strncmp(p, "http://", 7) == 0)) {
            urls[count++] = p;
        }
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    return count;
}

typedef struct {
    uint64_t *deny_buf;
    size_t    deny_len;
    size_t    deny_cap;
    uint64_t *allow_buf;
    size_t    allow_len;
    size_t    allow_cap;
    uint64_t *bad_deny;
    size_t    bad_deny_len;
    uint64_t *bad_allow;
    size_t    bad_allow_len;
    uint32_t  total_parsed;
    bool      deny_full;
    bool      allow_full;
} staging_ctx_t;

static void staging_free(staging_ctx_t *st)
{
    if (!st) {
        return;
    }
    free(st->deny_buf);
    free(st->allow_buf);
    free(st->bad_deny);
    free(st->bad_allow);
    st->deny_buf = NULL;
    st->allow_buf = NULL;
    st->bad_deny = NULL;
    st->bad_allow = NULL;
}

static int cmp_u64_staging(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void staging_record_badfilter(staging_ctx_t *st, uint64_t h, bool is_allow)
{
    uint64_t *buf = is_allow ? st->bad_allow : st->bad_deny;
    size_t *len = is_allow ? &st->bad_allow_len : &st->bad_deny_len;
    if (*len >= BADFILTER_CAP) {
        ESP_LOGW(TAG, "$badfilter table full (%u); ignoring extra", (unsigned)BADFILTER_CAP);
        return;
    }
    buf[(*len)++] = h;
}

/* Remove hashes listed in sorted bad[] from sorted arr[] in place. */
static size_t staging_filter_out_hashes(uint64_t *arr, size_t len,
                                        const uint64_t *bad, size_t bad_len)
{
    if (!arr || len == 0 || !bad || bad_len == 0) {
        return len;
    }
    size_t w = 0;
    for (size_t i = 0; i < len; i++) {
        if (!bsearch(&arr[i], bad, bad_len, sizeof(uint64_t), cmp_u64_staging)) {
            arr[w++] = arr[i];
        }
    }
    return w;
}

static void staging_add_hash(staging_ctx_t *st, uint64_t h, bool is_allow);

static void staging_process_line(staging_ctx_t *st, const char *line, char *dom)
{
    bool bad_allow = false;
    if (filter_parse_badfilter(line, dom, 256, &bad_allow)) {
        staging_record_badfilter(st, xxhash64_domain_lower(dom, strlen(dom)), bad_allow);
        return;
    }
    filter_rule_type_t rt = filter_parse_line(line, dom, 256);
    if (rt == FILTER_RULE_DENY) {
        staging_add_hash(st, xxhash64_domain_lower(dom, strlen(dom)), false);
    } else if (rt == FILTER_RULE_ALLOW) {
        staging_add_hash(st, xxhash64_domain_lower(dom, strlen(dom)), true);
    }
}

/* Add one hash, compacting in-place only when the staging buffer is full.
 * This lets overlapping lists exceed the raw capacity without truncating
 * later entries (previously the second list's tail was dropped). */
static void staging_add_hash(staging_ctx_t *st, uint64_t h, bool is_allow)
{
    uint64_t **buf    = is_allow ? &st->allow_buf : &st->deny_buf;
    size_t    *len    = is_allow ? &st->allow_len : &st->deny_len;
    size_t     cap    = is_allow ? st->allow_cap : st->deny_cap;
    bool      *is_full = is_allow ? &st->allow_full : &st->deny_full;

    if (*is_full) {
        return;
    }
    if (*len >= cap) {
        *len = filter_engine_sort_dedup_u64(*buf, *len);
        if (*len >= cap) {
            *is_full = true;
            ESP_LOGW(TAG, "%s staging cap reached (%u unique); remaining rules skipped",
                     is_allow ? "Allow" : "Deny", (unsigned)cap);
            return;
        }
    }
    (*buf)[(*len)++] = h;
    st->total_parsed++;
}

static esp_err_t stream_download_list(const char *url, staging_ctx_t *st)
{
    esp_http_client_config_t cfg = {
        .url                   = url,
        .timeout_ms            = 15000,
        .buffer_size           = 4096,
        .buffer_size_tx        = 1024,
        .max_redirection_count = 5,
        .crt_bundle_attach     = esp_crt_bundle_attach,
    };

    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (!client) {
        return ESP_ERR_NO_MEM;
    }

    /* Request uncompressed text so we never need a streaming gzip decompressor. */
    esp_http_client_set_header(client, "Accept-Encoding", "identity");
    esp_http_client_set_header(client, "User-Agent", "ESP32-AdGuard/1.0");

    esp_err_t err = esp_http_client_open(client, 0);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Open failed (%s): %s", url, esp_err_to_name(err));
        esp_http_client_cleanup(client);
        return err;
    }

    int64_t clen = esp_http_client_fetch_headers(client);
    int status = esp_http_client_get_status_code(client);
    if (status < 200 || status >= 300) {
        ESP_LOGW(TAG, "HTTP %d for %s", status, url);
        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Streaming %s (HTTP %d, content_length=%lld)", url, status, (long long)clen);

    char *chunk = (char *)malloc(READ_CHUNK_SIZE);
    char *line  = (char *)malloc(LINE_BUF_SIZE);
    char *dom   = (char *)malloc(256);
    if (!chunk || !line || !dom) {
        free(chunk);
        free(line);
        free(dom);
        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return ESP_ERR_NO_MEM;
    }

    size_t line_pos = 0;
    bool line_overflow = false;
    int read_len;

    while ((read_len = esp_http_client_read(client, chunk, READ_CHUNK_SIZE)) > 0) {
        for (int i = 0; i < read_len; i++) {
            char c = chunk[i];
            if (c == '\n') {
                if (!line_overflow && line_pos > 0) {
                    line[line_pos] = '\0';
                    staging_process_line(st, line, dom);
                }
                line_pos = 0;
                line_overflow = false;
            } else if (c != '\r') {
                if (line_pos < LINE_BUF_SIZE - 1) {
                    line[line_pos++] = c;
                } else {
                    line_overflow = true;
                }
            }
        }
        /* Yield briefly so DNS server stays responsive during multi-MB downloads */
        taskYIELD();
    }

    /* Flush final line without trailing newline */
    if (!line_overflow && line_pos > 0) {
        line[line_pos] = '\0';
        staging_process_line(st, line, dom);
    }

    free(chunk);
    free(line);
    free(dom);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);

    return (read_len < 0) ? ESP_FAIL : ESP_OK;
}

static bool wait_for_network_and_time(uint32_t max_wait_ms)
{
    uint32_t waited = 0;
    while (waited < max_wait_ms) {
        time_t now = time(NULL);
        struct tm tm_info;
        gmtime_r(&now, &tm_info);
        if (net_manager_has_uplink() && (tm_info.tm_year + 1900) >= 2024) {
            return true;
        }
        vTaskDelay(pdMS_TO_TICKS(500));
        waited += 500;
    }
    return net_manager_has_uplink();
}

static void run_update_cycle(void)
{
    if (!wait_for_network_and_time(20000)) {
        set_status(false, 0, 0, 0, ESP_ERR_INVALID_STATE, "No network uplink");
        return;
    }

    char *lists_text = config_store_read_text(FILE_LISTS_PATH, 16384);
    if (!lists_text) {
        set_status(false, 0, 0, 0, ESP_ERR_NO_MEM, "Out of memory reading lists.txt");
        return;
    }

    char *urls[MAX_LIST_URLS];
    size_t url_cnt = extract_urls(lists_text, urls, MAX_LIST_URLS);
    if (url_cnt == 0) {
        free(lists_text);
        set_status(false, 0, 0, 0, ESP_ERR_NOT_FOUND, "No blocklist URLs configured");
        return;
    }

    set_status(true, (uint32_t)url_cnt, 0, 0, 0, "Allocating PSRAM staging buffers...");

    /* Dynamically size staging cap so >= 512 KB PSRAM always remains free for TLS/runtime. */
    size_t largest_psram = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    size_t reserve_bytes = (FILTER_MAX_ALLOW_HASHES * sizeof(uint64_t)) + (512U * 1024U);
    size_t deny_cap = FILTER_MAX_DENY_HASHES;
    if (largest_psram > reserve_bytes) {
        size_t fit_cap = (largest_psram - reserve_bytes) / sizeof(uint64_t);
        if (fit_cap < deny_cap) {
            deny_cap = fit_cap;
        }
    } else {
        deny_cap = 32768;
    }
    ESP_LOGI(TAG, "Staging deny_cap=%u (largest free PSRAM block=%u KB)",
             (unsigned)deny_cap, (unsigned)(largest_psram / 1024));

    staging_ctx_t st = {
        .deny_buf  = (uint64_t *)heap_caps_malloc(
            deny_cap * sizeof(uint64_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT),
        .deny_cap  = deny_cap,
        .allow_buf = (uint64_t *)heap_caps_malloc(
            FILTER_MAX_ALLOW_HASHES * sizeof(uint64_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT),
        .allow_cap = FILTER_MAX_ALLOW_HASHES,
        .bad_deny  = (uint64_t *)heap_caps_malloc(
            BADFILTER_CAP * sizeof(uint64_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT),
        .bad_allow = (uint64_t *)heap_caps_malloc(
            BADFILTER_CAP * sizeof(uint64_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT),
    };
    if (!st.deny_buf || !st.allow_buf || !st.bad_deny || !st.bad_allow) {
        staging_free(&st);
        free(lists_text);
        set_status(false, (uint32_t)url_cnt, 0, 0, ESP_ERR_NO_MEM, "PSRAM staging allocation failed");
        return;
    }

    uint32_t ok_lists = 0;
    esp_err_t last_err = ESP_OK;

    for (size_t i = 0; i < url_cnt; i++) {
        char msg[96];
        snprintf(msg, sizeof(msg), "Downloading list %u/%u...", (unsigned)(i + 1), (unsigned)url_cnt);
        set_status(true, (uint32_t)url_cnt, (uint32_t)i, st.total_parsed, 0, msg);

        esp_err_t err = stream_download_list(urls[i], &st);
        if (err == ESP_OK) {
            ok_lists++;
            /* Incremental dedup keeps overlapping lists comfortably inside staging cap. */
            st.deny_len  = filter_engine_sort_dedup_u64(st.deny_buf, st.deny_len);
            st.allow_len = filter_engine_sort_dedup_u64(st.allow_buf, st.allow_len);
        } else {
            last_err = err;
        }
    }
    free(lists_text);

    if (ok_lists == 0) {
        staging_free(&st);
        set_status(false, (uint32_t)url_cnt, 0, 0, (uint32_t)last_err, "All list downloads failed");
        return;
    }

    if (st.deny_full || st.allow_full) {
        staging_free(&st);
        set_status(false, (uint32_t)url_cnt, ok_lists, st.total_parsed,
                   ESP_ERR_NO_MEM, "Blocklist exceeds capacity; keeping existing");
        return;
    }

    /* Apply $badfilter suppressions from all downloaded lists. */
    if (st.bad_deny_len > 1) {
        st.bad_deny_len = filter_engine_sort_dedup_u64(st.bad_deny, st.bad_deny_len);
    }
    if (st.bad_allow_len > 1) {
        st.bad_allow_len = filter_engine_sort_dedup_u64(st.bad_allow, st.bad_allow_len);
    }
    st.deny_len  = staging_filter_out_hashes(st.deny_buf, st.deny_len, st.bad_deny, st.bad_deny_len);
    st.allow_len = staging_filter_out_hashes(st.allow_buf, st.allow_len, st.bad_allow, st.bad_allow_len);

    set_status(true, (uint32_t)url_cnt, ok_lists, st.total_parsed, 0, "Sorting & saving to Flash...");

    esp_err_t cerr = filter_engine_commit_staging(
        &st.deny_buf, st.deny_len, &st.allow_buf, st.allow_len, (int64_t)time(NULL));

    staging_free(&st);

    if (cerr == ESP_OK) {
        dns_cache_flush();
        char msg[96];
        filter_stats_t fs;
        filter_engine_get_stats(&fs);
        snprintf(msg, sizeof(msg), "Updated: %u deny, %u allow",
                 (unsigned)fs.deny_count, (unsigned)fs.allow_count);
        set_status(false, (uint32_t)url_cnt, ok_lists, st.total_parsed, 0, msg);
    } else {
        char msg[96];
        snprintf(msg, sizeof(msg), "Commit/Flash failed: %s", esp_err_to_name(cerr));
        set_status(false, (uint32_t)url_cnt, ok_lists, st.total_parsed, (uint32_t)cerr, msg);
    }
}

static void list_updater_task(void *arg)
{
    (void)arg;
    int64_t last_auto_us = esp_timer_get_time();

    for (;;) {
        const app_config_t *cfg = config_store_get();
        uint32_t interval_ms = (cfg->auto_update_hours > 0)
                                   ? (uint32_t)cfg->auto_update_hours * 3600000U
                                   : 3600000U;
        uint32_t wait_ms = (interval_ms > 60000U) ? 60000U : interval_ms;

        if (xSemaphoreTake(s_trigger_sem, pdMS_TO_TICKS(wait_ms)) == pdTRUE) {
            run_update_cycle();
            last_auto_us = esp_timer_get_time();
        } else if (cfg->auto_update_hours > 0) {
            int64_t elapsed_us = esp_timer_get_time() - last_auto_us;
            int64_t target_us  = (int64_t)cfg->auto_update_hours * 3600LL * 1000000LL;
            if (elapsed_us >= target_us && net_manager_has_uplink()) {
                run_update_cycle();
                last_auto_us = esp_timer_get_time();
            }
        }
    }
}

esp_err_t list_updater_init(void)
{
    if (!s_status_lock) {
        s_status_lock = xSemaphoreCreateMutex();
    }
    if (!s_trigger_sem) {
        s_trigger_sem = xSemaphoreCreateBinary();
    }
    if (!s_status_lock || !s_trigger_sem) {
        return ESP_ERR_NO_MEM;
    }

    set_status(false, 0, 0, 0, 0, "Idle");

    BaseType_t ok = xTaskCreatePinnedToCore(
        list_updater_task, "list_updater", 8192, NULL, 2, NULL, 1);
    return (ok == pdPASS) ? ESP_OK : ESP_FAIL;
}

void list_updater_trigger_now(void)
{
    if (s_trigger_sem) {
        xSemaphoreGive(s_trigger_sem);
    }
}

void list_updater_get_status(updater_status_t *out)
{
    if (!out || !s_status_lock) {
        return;
    }
    xSemaphoreTake(s_status_lock, portMAX_DELAY);
    *out = s_status;
    xSemaphoreGive(s_status_lock);
}
