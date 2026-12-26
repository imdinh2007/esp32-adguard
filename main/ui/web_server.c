#include "web_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "cJSON.h"
#include "config_store.h"
#include "core/dns_cache.h"
#include "core/dns_wire.h"
#include "core/filter_engine.h"
#include "core/query_log.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "list_updater.h"
#include "lwip/ip4_addr.h"
#include "net/nat_firewall.h"
#include "net/net_manager.h"
#include "net/pixelserv_tls.h"
#include "net/upstream_dns.h"

static const char *TAG = "web_server";

extern const uint8_t index_html_gz_start[] asm("_binary_index_html_gz_start");
extern const uint8_t index_html_gz_end[]   asm("_binary_index_html_gz_end");

#define MAX_WS_CLIENTS 4

static httpd_handle_t    s_server = NULL;
static int               s_ws_fds[MAX_WS_CLIENTS] = { -1, -1, -1, -1 };
static SemaphoreHandle_t s_ws_lock = NULL;

/* ---- JSON helpers ---- */

static esp_err_t send_json(httpd_req_t *req, cJSON *root)
{
    char *str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!str) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "OOM");
    }
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    esp_err_t err = httpd_resp_sendstr(req, str);
    free(str);
    return err;
}

static char *read_req_body(httpd_req_t *req, size_t max_bytes)
{
    if (req->content_len <= 0 || (size_t)req->content_len > max_bytes) {
        return NULL;
    }
    char *buf = (char *)malloc((size_t)req->content_len + 1);
    if (!buf) {
        return NULL;
    }
    int total = 0;
    while (total < req->content_len) {
        int r = httpd_req_recv(req, buf + total, req->content_len - total);
        if (r <= 0) {
            if (r == HTTPD_SOCK_ERR_TIMEOUT) {
                continue;
            }
            free(buf);
            return NULL;
        }
        total += r;
    }
    buf[total] = '\0';
    return buf;
}

static cJSON *log_entry_to_json(const query_log_entry_t *e)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj) {
        return NULL;
    }
    char ip_str[16];
    ip4_addr_t ip = { .addr = e->client_ip };
    snprintf(ip_str, sizeof(ip_str), IPSTR, IP2STR(&ip));

    cJSON_AddNumberToObject(obj, "id", e->id);
    cJSON_AddNumberToObject(obj, "ts", (double)e->ts_epoch);
    cJSON_AddStringToObject(obj, "client", ip_str);
    cJSON_AddStringToObject(obj, "domain", e->domain);
    cJSON_AddStringToObject(obj, "qtype", dns_qtype_str(e->qtype));
    cJSON_AddStringToObject(obj, "status", query_log_status_str(e->status));
    cJSON_AddNumberToObject(obj, "ms", e->latency_ms);
    return obj;
}

/* ---- WebSocket async broadcast (thread-safe via httpd_queue_work) ---- */

typedef struct {
    char *payload;
    int   fds[MAX_WS_CLIENTS];
    int   fd_cnt;
} ws_broadcast_t;

static void ws_add_client(int fd)
{
    if (!s_ws_lock) {
        return;
    }
    xSemaphoreTake(s_ws_lock, portMAX_DELAY);
    for (int i = 0; i < MAX_WS_CLIENTS; i++) {
        if (s_ws_fds[i] == fd) {
            xSemaphoreGive(s_ws_lock);
            return;
        }
    }
    for (int i = 0; i < MAX_WS_CLIENTS; i++) {
        if (s_ws_fds[i] < 0) {
            s_ws_fds[i] = fd;
            break;
        }
    }
    xSemaphoreGive(s_ws_lock);
}

static void ws_remove_client(int fd)
{
    if (!s_ws_lock) {
        return;
    }
    xSemaphoreTake(s_ws_lock, portMAX_DELAY);
    for (int i = 0; i < MAX_WS_CLIENTS; i++) {
        if (s_ws_fds[i] == fd) {
            s_ws_fds[i] = -1;
        }
    }
    xSemaphoreGive(s_ws_lock);
}

static void ws_send_work(void *arg)
{
    ws_broadcast_t *b = (ws_broadcast_t *)arg;
    if (!b || !b->payload || !s_server) {
        if (b) {
            free(b->payload);
            free(b);
        }
        return;
    }

    httpd_ws_frame_t frame = {
        .final   = true,
        .type    = HTTPD_WS_TYPE_TEXT,
        .payload = (uint8_t *)b->payload,
        .len     = strlen(b->payload),
    };

    for (int i = 0; i < b->fd_cnt; i++) {
        int fd = b->fds[i];
        if (fd >= 0 && httpd_ws_get_fd_info(s_server, fd) == HTTPD_WS_CLIENT_WEBSOCKET) {
            if (httpd_ws_send_frame_async(s_server, fd, &frame) != ESP_OK) {
                ws_remove_client(fd);
            }
        } else {
            ws_remove_client(fd);
        }
    }

    free(b->payload);
    free(b);
}

static void on_query_log_ws(const query_log_entry_t *entry)
{
    if (!s_server || !s_ws_lock || !entry) {
        return;
    }

    int fds[MAX_WS_CLIENTS];
    int cnt = 0;
    xSemaphoreTake(s_ws_lock, portMAX_DELAY);
    for (int i = 0; i < MAX_WS_CLIENTS; i++) {
        if (s_ws_fds[i] >= 0) {
            fds[cnt++] = s_ws_fds[i];
        }
    }
    xSemaphoreGive(s_ws_lock);

    if (cnt == 0) {
        return;
    }

    cJSON *obj = log_entry_to_json(entry);
    if (!obj) {
        return;
    }
    char *json = cJSON_PrintUnformatted(obj);
    cJSON_Delete(obj);
    if (!json) {
        return;
    }

    ws_broadcast_t *b = (ws_broadcast_t *)malloc(sizeof(ws_broadcast_t));
    if (!b) {
        free(json);
        return;
    }
    b->payload = json;
    b->fd_cnt = cnt;
    memcpy(b->fds, fds, (size_t)cnt * sizeof(int));

    if (httpd_queue_work(s_server, ws_send_work, b) != ESP_OK) {
        free(b->payload);
        free(b);
    }
}

/* ---- Route Handlers ---- */

static esp_err_t index_get_handler(httpd_req_t *req)
{
    size_t gz_len = (size_t)(index_html_gz_end - index_html_gz_start);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
    httpd_resp_set_hdr(req, "Cache-Control", "max-age=3600");
    return httpd_resp_send(req, (const char *)index_html_gz_start, (ssize_t)gz_len);
}

static esp_err_t ca_crt_get_handler(httpd_req_t *req)
{
    size_t pem_len = 0;
    const char *pem = pixelserv_tls_get_ca_pem(&pem_len);
    if (!pem || pem_len == 0) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "CA not ready");
    }
    httpd_resp_set_type(req, "application/x-x509-ca-cert");
    httpd_resp_set_hdr(req, "Content-Disposition", "attachment; filename=\"esp32-adguard-ca.crt\"");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, pem, (ssize_t)pem_len);
}

static bool host_eq_ci(const char *host, const char *name)
{
    if (!host || !name) {
        return false;
    }
    size_t hlen = strlen(host);
    const char *colon = strchr(host, ':');
    if (colon && (size_t)(colon - host) < hlen) {
        hlen = (size_t)(colon - host); /* ignore :port */
    }
    while (hlen > 0 && host[hlen - 1] == '.') {
        hlen--;
    }
    size_t nlen = strlen(name);
    return hlen == nlen && strncasecmp(host, name, nlen) == 0;
}

static bool is_local_mgmt_host(const char *host)
{
    if (!host || host[0] == '\0') {
        return true;
    }
    char local_ip[24];
    net_manager_get_local_ip(local_ip, sizeof(local_ip));
    return host_eq_ci(host, "10.53.0.1") ||
           host_eq_ci(host, "192.168.4.1") ||
           host_eq_ci(host, "adguard.local") ||
           host_eq_ci(host, "localhost") ||
           (local_ip[0] != '\0' && host_eq_ci(host, local_ip));
}

static bool ci_contains(const char *s, const char *needle)
{
    size_t slen = strlen(s);
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > slen) {
        return false;
    }
    for (size_t i = 0; i <= slen - nlen; i++) {
        if (strncasecmp(s + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool uri_clean_ends_ci(const char *uri, const char *suf)
{
    if (!uri || !suf) {
        return false;
    }
    size_t len = strlen(uri);
    const char *q = strchr(uri, '?');
    if (q) {
        len = (size_t)(q - uri);
    }
    size_t slen = strlen(suf);
    return slen <= len && strncasecmp(uri + len - slen, suf, slen) == 0;
}

static const uint8_t k_port80_pixel_gif[43] = {
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
    0x44, 0x01, 0x00, 0x3b
};

static esp_err_t http_404_sinkhole_handler(httpd_req_t *req, httpd_err_code_t err)
{
    (void)err;
    char host[128] = {0};
    httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host));
    if (is_local_mgmt_host(host)) {
        return httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "Not Found");
    }
    const char *uri = req->uri;
    if (uri_clean_ends_ci(uri, ".mp4") || uri_clean_ends_ci(uri, ".m4s") ||
        uri_clean_ends_ci(uri, ".webm") || uri_clean_ends_ci(uri, ".mp3") ||
        uri_clean_ends_ci(uri, ".m3u8") || uri_clean_ends_ci(uri, ".ts")) {
        httpd_resp_set_status(req, "204 No Content");
        httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
        httpd_resp_set_hdr(req, "Cache-Control", "public, max-age=86400");
        return httpd_resp_send(req, NULL, 0);
    }
    httpd_resp_set_status(req, "200 OK");
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
    httpd_resp_set_hdr(req, "Cache-Control", "public, max-age=86400");
    if (uri_clean_ends_ci(uri, ".svg")) {
        httpd_resp_set_type(req, "image/svg+xml");
        return httpd_resp_sendstr(req, "<svg xmlns=\"http://www.w3.org/2000/svg\"/>");
    }
    if (uri_clean_ends_ci(uri, ".gif") || uri_clean_ends_ci(uri, ".png") ||
        uri_clean_ends_ci(uri, ".jpg") || uri_clean_ends_ci(uri, ".jpeg") ||
        uri_clean_ends_ci(uri, ".webp") || uri_clean_ends_ci(uri, ".ico") ||
        uri_clean_ends_ci(uri, ".bmp") || ci_contains(uri, "pixel") ||
        ci_contains(uri, "beacon")) {
        httpd_resp_set_type(req, "image/gif");
        return httpd_resp_send(req, (const char *)k_port80_pixel_gif,
                               (ssize_t)sizeof(k_port80_pixel_gif));
    }
    if (uri_clean_ends_ci(uri, ".json")) {
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{}");
    }
    if (uri_clean_ends_ci(uri, ".css")) {
        httpd_resp_set_type(req, "text/css; charset=utf-8");
        return httpd_resp_sendstr(req, "/* ok */\n");
    }
    if (uri_clean_ends_ci(uri, ".js") || uri_clean_ends_ci(uri, ".mjs") ||
        ci_contains(uri, "ads") || ci_contains(uri, "googlesyndication") ||
        ci_contains(uri, "analytics") || ci_contains(uri, "prebid")) {
        httpd_resp_set_type(req, "application/javascript; charset=utf-8");
        return httpd_resp_sendstr(req, pixelserv_stealth_js_stub());
    }
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_sendstr(req, "<!doctype html><html><body></body></html>");
}

static esp_err_t ws_logs_handler(httpd_req_t *req)
{
    int fd = httpd_req_to_sockfd(req);
    if (req->method == HTTP_GET) {
        ws_add_client(fd);
        return ESP_OK;
    }

    httpd_ws_frame_t pkt = {0};
    pkt.type = HTTPD_WS_TYPE_TEXT;
    esp_err_t err = httpd_ws_recv_frame(req, &pkt, 0);
    if (err != ESP_OK) {
        ws_remove_client(fd);
        return err;
    }
    if (pkt.len > 0) {
        uint8_t *buf = (uint8_t *)malloc(pkt.len + 1);
        if (buf) {
            pkt.payload = buf;
            httpd_ws_recv_frame(req, &pkt, pkt.len);
            free(buf);
        }
    }
    if (pkt.type == HTTPD_WS_TYPE_CLOSE) {
        ws_remove_client(fd);
    }
    return ESP_OK;
}

static esp_err_t api_status_get(httpd_req_t *req)
{
    filter_stats_t fs;
    query_counters_t qc;
    updater_status_t us;
    filter_engine_get_stats(&fs);
    query_log_get_counters(&qc);
    list_updater_get_status(&us);

    char sta_ip[24];
    char local_ip[24];
    net_manager_get_sta_ip(sta_ip, sizeof(sta_ip));
    net_manager_get_local_ip(local_ip, sizeof(local_ip));

    uint8_t mode = net_manager_get_active_mode();
    const char *mode_str = (mode == NET_MODE_AP_NAT) ? "AP+STA NAT" :
                           (mode == NET_MODE_USB_NCM) ? "USB-NCM DNS" : "LAN STA";

    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "enabled", fs.enabled);
    cJSON_AddNumberToObject(root, "pause_rem_sec", (double)filter_engine_get_pause_remaining_sec());
    cJSON_AddStringToObject(root, "mode", mode_str);
    cJSON_AddStringToObject(root, "sta_ip", sta_ip);
    cJSON_AddStringToObject(root, "local_ip", local_ip);
    cJSON_AddBoolToObject(root, "sta_connected", net_manager_is_sta_connected());
    cJSON_AddStringToObject(root, "upstream", upstream_dns_tier_str(upstream_dns_get_active_tier()));

    cJSON_AddNumberToObject(root, "deny_rules", fs.deny_count);
    cJSON_AddNumberToObject(root, "allow_rules", fs.allow_count);
    cJSON_AddNumberToObject(root, "user_deny", fs.user_deny_count);
    cJSON_AddNumberToObject(root, "user_allow", fs.user_allow_count);
    cJSON_AddNumberToObject(root, "last_updated", (double)fs.last_updated_epoch);

    cJSON_AddNumberToObject(root, "total", (double)qc.total);
    cJSON_AddNumberToObject(root, "blocked", (double)qc.blocked);
    cJSON_AddNumberToObject(root, "cname_blocked", (double)qc.cname_blocked);
    cJSON_AddNumberToObject(root, "cached", (double)qc.cached);
    cJSON_AddNumberToObject(root, "bypass_blocked", (double)qc.bypass_blocked);

    uint32_t sink_hits = 0, certs_cached = 0;
    pixelserv_tls_get_stats(&sink_hits, &certs_cached);

    cJSON_AddNumberToObject(root, "free_sram_kb", (double)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024));
    cJSON_AddNumberToObject(root, "free_psram_kb", (double)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));
    cJSON_AddBoolToObject(root, "stealth_sinkhole", config_store_get()->stealth_sinkhole);
    cJSON_AddNumberToObject(root, "sinkhole_hits", (double)sink_hits);
    cJSON_AddNumberToObject(root, "certs_cached", (double)certs_cached);

    cJSON *upd = cJSON_AddObjectToObject(root, "updater");
    cJSON_AddBoolToObject(upd, "running", us.running);
    cJSON_AddNumberToObject(upd, "lists_total", us.lists_total);
    cJSON_AddNumberToObject(upd, "lists_done", us.lists_done);
    cJSON_AddNumberToObject(upd, "rules_parsed", us.rules_parsed);
    cJSON_AddStringToObject(upd, "msg", us.status_msg);

    return send_json(req, root);
}

static esp_err_t api_toggle_post(httpd_req_t *req)
{
    char *body = read_req_body(req, 512);
    if (!body) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad body");
    }
    cJSON *in = cJSON_Parse(body);
    free(body);
    if (!in) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad JSON");
    }

    cJSON *pause_sec = cJSON_GetObjectItem(in, "pause_sec");
    cJSON *enabled   = cJSON_GetObjectItem(in, "enabled");

    if (cJSON_IsNumber(pause_sec)) {
        uint32_t sec = (pause_sec->valueint > 0) ? (uint32_t)pause_sec->valueint : 0;
        filter_engine_pause_seconds(sec);
    } else if (cJSON_IsBool(enabled)) {
        bool en = cJSON_IsTrue(enabled);
        filter_engine_set_enabled(en);
        app_config_t cfg = *config_store_get();
        cfg.blocking_enabled = en;
        config_store_save(&cfg);
    }
    cJSON_Delete(in);
    dns_cache_flush();

    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    cJSON_AddBoolToObject(out, "enabled", filter_engine_is_enabled());
    cJSON_AddNumberToObject(out, "pause_rem_sec", (double)filter_engine_get_pause_remaining_sec());
    return send_json(req, out);
}

static esp_err_t api_logs_get(httpd_req_t *req)
{
    const size_t k_max = 100;
    query_log_entry_t *entries = (query_log_entry_t *)heap_caps_malloc(
        k_max * sizeof(query_log_entry_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!entries) {
        entries = (query_log_entry_t *)malloc(k_max * sizeof(query_log_entry_t));
    }
    if (!entries) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "OOM");
    }

    size_t n = query_log_get_recent(entries, k_max);
    cJSON *arr = cJSON_CreateArray();
    for (size_t i = 0; i < n; i++) {
        cJSON *obj = log_entry_to_json(&entries[i]);
        if (obj) {
            cJSON_AddItemToArray(arr, obj);
        }
    }
    free(entries);
    return send_json(req, arr);
}

static esp_err_t api_rules_quick_post(httpd_req_t *req)
{
    char *body = read_req_body(req, 512);
    if (!body) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad body");
    }
    cJSON *in = cJSON_Parse(body);
    free(body);
    if (!in) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad JSON");
    }

    cJSON *action = cJSON_GetObjectItem(in, "action");
    cJSON *domain = cJSON_GetObjectItem(in, "domain");
    if (!cJSON_IsString(action) || !cJSON_IsString(domain)) {
        cJSON_Delete(in);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing action/domain");
    }

    bool is_allow = (strcmp(action->valuestring, "allow") == 0);
    esp_err_t err = filter_engine_add_user_rule(is_allow, domain->valuestring);
    if (err == ESP_OK) {
        config_store_append_user_rule(is_allow, domain->valuestring);
        dns_cache_flush();
    }
    cJSON_Delete(in);

    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", err == ESP_OK);
    return send_json(req, out);
}

static esp_err_t api_rules_custom_get(httpd_req_t *req)
{
    char *allow = config_store_read_text(FILE_USER_ALLOW_PATH, 65536);
    char *deny  = config_store_read_text(FILE_USER_DENY_PATH, 65536);

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "allow", allow ? allow : "");
    cJSON_AddStringToObject(root, "deny",  deny  ? deny  : "");
    free(allow);
    free(deny);
    return send_json(req, root);
}

static esp_err_t api_rules_custom_post(httpd_req_t *req)
{
    char *body = read_req_body(req, 65536);
    if (!body) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad body");
    }
    cJSON *in = cJSON_Parse(body);
    free(body);
    if (!in) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad JSON");
    }

    cJSON *allow = cJSON_GetObjectItem(in, "allow");
    cJSON *deny  = cJSON_GetObjectItem(in, "deny");
    const char *allow_s = cJSON_IsString(allow) ? allow->valuestring : "";
    const char *deny_s  = cJSON_IsString(deny)  ? deny->valuestring  : "";

    config_store_write_text(FILE_USER_ALLOW_PATH, allow_s);
    config_store_write_text(FILE_USER_DENY_PATH,  deny_s);
    filter_engine_reload_user_rules(allow_s, deny_s);
    dns_cache_flush();
    cJSON_Delete(in);

    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    return send_json(req, out);
}

static esp_err_t api_lists_get(httpd_req_t *req)
{
    char *urls = config_store_read_text(FILE_LISTS_PATH, 16384);
    updater_status_t us;
    list_updater_get_status(&us);

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "urls", urls ? urls : "");
    cJSON *upd = cJSON_AddObjectToObject(root, "updater");
    cJSON_AddBoolToObject(upd, "running", us.running);
    cJSON_AddNumberToObject(upd, "lists_total", us.lists_total);
    cJSON_AddNumberToObject(upd, "lists_done", us.lists_done);
    cJSON_AddNumberToObject(upd, "rules_parsed", us.rules_parsed);
    cJSON_AddStringToObject(upd, "msg", us.status_msg);
    free(urls);
    return send_json(req, root);
}

static esp_err_t api_lists_post(httpd_req_t *req)
{
    char *body = read_req_body(req, 16384);
    if (!body) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad body");
    }
    cJSON *in = cJSON_Parse(body);
    free(body);
    if (!in) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad JSON");
    }
    cJSON *urls = cJSON_GetObjectItem(in, "urls");
    if (cJSON_IsString(urls)) {
        config_store_write_text(FILE_LISTS_PATH, urls->valuestring);
    }
    cJSON_Delete(in);

    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    return send_json(req, out);
}

static esp_err_t api_lists_update_post(httpd_req_t *req)
{
    list_updater_trigger_now();
    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    return send_json(req, out);
}

static esp_err_t api_config_get(httpd_req_t *req)
{
    const app_config_t *cfg = config_store_get();
    cJSON *root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "net_mode", cfg->net_mode);
    cJSON_AddStringToObject(root, "sta_ssid", cfg->sta_ssid);
    cJSON_AddBoolToObject(root, "has_sta_pass", cfg->sta_pass[0] != '\0');
    cJSON_AddStringToObject(root, "ap_ssid", cfg->ap_ssid);
    cJSON_AddBoolToObject(root, "has_ap_pass", cfg->ap_pass[0] != '\0');
    cJSON_AddStringToObject(root, "dot_host", cfg->dot_host);
    cJSON_AddStringToObject(root, "dot_sni", cfg->dot_sni);
    cJSON_AddStringToObject(root, "doh_url", cfg->doh_url);
    cJSON_AddBoolToObject(root, "bypass_canary", cfg->bypass_canary);
    cJSON_AddBoolToObject(root, "bypass_doh_domains", cfg->bypass_doh_domains);
    cJSON_AddBoolToObject(root, "bypass_nat_hijack53", cfg->bypass_nat_hijack53);
    cJSON_AddBoolToObject(root, "bypass_nat_block853", cfg->bypass_nat_block853);
    cJSON_AddBoolToObject(root, "stealth_sinkhole", cfg->stealth_sinkhole);
    cJSON_AddNumberToObject(root, "auto_update_hours", cfg->auto_update_hours);
    return send_json(req, root);
}

static void json_copy_str(cJSON *in, const char *key, char *dst, size_t dst_size, bool skip_empty)
{
    cJSON *item = cJSON_GetObjectItem(in, key);
    if (cJSON_IsString(item)) {
        if (skip_empty && item->valuestring[0] == '\0') {
            return;
        }
        strlcpy(dst, item->valuestring, dst_size);
    }
}

static void json_copy_bool(cJSON *in, const char *key, bool *dst)
{
    cJSON *item = cJSON_GetObjectItem(in, key);
    if (cJSON_IsBool(item)) {
        *dst = cJSON_IsTrue(item);
    }
}

static esp_err_t api_config_post(httpd_req_t *req)
{
    char *body = read_req_body(req, 2048);
    if (!body) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad body");
    }
    cJSON *in = cJSON_Parse(body);
    free(body);
    if (!in) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad JSON");
    }

    app_config_t cfg = *config_store_get();
    cJSON *mode = cJSON_GetObjectItem(in, "net_mode");
    if (cJSON_IsNumber(mode) && mode->valueint >= 0 && mode->valueint <= NET_MODE_LAN_STA) {
        cfg.net_mode = (uint8_t)mode->valueint;
    }
    json_copy_str(in, "sta_ssid", cfg.sta_ssid, sizeof(cfg.sta_ssid), false);
    json_copy_str(in, "sta_pass", cfg.sta_pass, sizeof(cfg.sta_pass), true);
    json_copy_str(in, "ap_ssid",  cfg.ap_ssid,  sizeof(cfg.ap_ssid),  true);
    json_copy_str(in, "ap_pass",  cfg.ap_pass,  sizeof(cfg.ap_pass),  true);
    json_copy_str(in, "dot_host", cfg.dot_host, sizeof(cfg.dot_host), false);
    json_copy_str(in, "dot_sni",  cfg.dot_sni,  sizeof(cfg.dot_sni),  false);
    json_copy_str(in, "doh_url",  cfg.doh_url,  sizeof(cfg.doh_url),  false);

    json_copy_bool(in, "bypass_canary",       &cfg.bypass_canary);
    json_copy_bool(in, "bypass_doh_domains",  &cfg.bypass_doh_domains);
    json_copy_bool(in, "bypass_nat_hijack53", &cfg.bypass_nat_hijack53);
    json_copy_bool(in, "bypass_nat_block853", &cfg.bypass_nat_block853);
    json_copy_bool(in, "stealth_sinkhole",    &cfg.stealth_sinkhole);

    cJSON *hrs = cJSON_GetObjectItem(in, "auto_update_hours");
    if (cJSON_IsNumber(hrs) && hrs->valueint >= 0 && hrs->valueint <= 720) {
        cfg.auto_update_hours = (uint16_t)hrs->valueint;
    }
    cJSON_Delete(in);

    esp_err_t err = config_store_save(&cfg);
    filter_engine_set_bypass_flags(cfg.bypass_canary, cfg.bypass_doh_domains);
    nat_firewall_set_flags(cfg.bypass_nat_hijack53, cfg.bypass_nat_block853);
    dns_cache_flush();

    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", err == ESP_OK);
    return send_json(req, out);
}

static void reboot_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(600));
    esp_restart();
}

static esp_err_t api_reboot_post(httpd_req_t *req)
{
    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    esp_err_t err = send_json(req, out);
    xTaskCreate(reboot_task, "reboot_tmr", 2048, NULL, 1, NULL);
    return err;
}

esp_err_t web_server_start(void)
{
    if (!s_ws_lock) {
        s_ws_lock = xSemaphoreCreateMutex();
        if (!s_ws_lock) {
            return ESP_ERR_NO_MEM;
        }
    }

    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port      = 80;
    cfg.core_id          = 1;
    cfg.stack_size       = 8192;
    cfg.max_uri_handlers = 20;
    cfg.lru_purge_enable = true;

    esp_err_t err = httpd_start(&s_server, &cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start failed: %s", esp_err_to_name(err));
        return err;
    }

    static const httpd_uri_t routes[] = {
        { .uri = "/",                 .method = HTTP_GET,  .handler = index_get_handler },
        { .uri = "/ca.crt",           .method = HTTP_GET,  .handler = ca_crt_get_handler },
        { .uri = "/ws/logs",          .method = HTTP_GET,  .handler = ws_logs_handler, .is_websocket = true },
        { .uri = "/api/status",       .method = HTTP_GET,  .handler = api_status_get },
        { .uri = "/api/toggle",       .method = HTTP_POST, .handler = api_toggle_post },
        { .uri = "/api/logs",         .method = HTTP_GET,  .handler = api_logs_get },
        { .uri = "/api/rules/quick",  .method = HTTP_POST, .handler = api_rules_quick_post },
        { .uri = "/api/rules/custom", .method = HTTP_GET,  .handler = api_rules_custom_get },
        { .uri = "/api/rules/custom", .method = HTTP_POST, .handler = api_rules_custom_post },
        { .uri = "/api/lists",        .method = HTTP_GET,  .handler = api_lists_get },
        { .uri = "/api/lists",        .method = HTTP_POST, .handler = api_lists_post },
        { .uri = "/api/lists/update", .method = HTTP_POST, .handler = api_lists_update_post },
        { .uri = "/api/config",       .method = HTTP_GET,  .handler = api_config_get },
        { .uri = "/api/config",       .method = HTTP_POST, .handler = api_config_post },
        { .uri = "/api/reboot",       .method = HTTP_POST, .handler = api_reboot_post },
    };

    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        httpd_register_uri_handler(s_server, &routes[i]);
    }
    httpd_register_err_handler(s_server, HTTPD_404_NOT_FOUND, http_404_sinkhole_handler);

    query_log_set_callback(on_query_log_ws);
    ESP_LOGI(TAG, "Web UI running at http://adguard.local (%u B gzipped)",
             (unsigned)(index_html_gz_end - index_html_gz_start));
    return ESP_OK;
}
