#include "config_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esp_littlefs.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "config_store";
static const char *NVS_NS = "adguard";

static SemaphoreHandle_t s_lock = NULL;
static app_config_t      s_cfg;

static const char *DEFAULT_LISTS =
    "# One HTTPS AdGuard/Hosts blocklist URL per line\n"
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt\n"
    "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt\n";

static void set_defaults(app_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->net_mode            = NET_MODE_AP_NAT;
    strlcpy(cfg->ap_ssid, "ESP-AdGuard", sizeof(cfg->ap_ssid));
    strlcpy(cfg->ap_pass, "adguard123", sizeof(cfg->ap_pass));
    strlcpy(cfg->dot_host, "1.1.1.1", sizeof(cfg->dot_host));
    strlcpy(cfg->dot_sni, "cloudflare-dns.com", sizeof(cfg->dot_sni));
    strlcpy(cfg->doh_url, "https://1.1.1.1/dns-query", sizeof(cfg->doh_url));
    cfg->blocking_enabled    = true;
    cfg->bypass_canary       = true;
    cfg->bypass_doh_domains  = true;
    cfg->bypass_nat_hijack53 = true;
    cfg->bypass_nat_block853 = true;
    cfg->stealth_sinkhole    = false;
    cfg->auto_update_hours   = 24;
}

static bool file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static void seed_default_files(void)
{
    if (!file_exists(FILE_LISTS_PATH)) {
        config_store_write_text(FILE_LISTS_PATH, DEFAULT_LISTS);
    }
    if (!file_exists(FILE_USER_ALLOW_PATH)) {
        config_store_write_text(FILE_USER_ALLOW_PATH, "");
    }
    if (!file_exists(FILE_USER_DENY_PATH)) {
        config_store_write_text(FILE_USER_DENY_PATH, "");
    }
}

esp_err_t config_store_init(void)
{
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
        if (!s_lock) {
            return ESP_ERR_NO_MEM;
        }
    }

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        return err;
    }

    esp_vfs_littlefs_conf_t conf = {
        .base_path              = "/littlefs",
        .partition_label        = "storage",
        .format_if_mount_failed = true,
        .dont_mount             = false,
    };
    err = esp_vfs_littlefs_register(&conf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to mount LittleFS: %s", esp_err_to_name(err));
        return err;
    }

    size_t total = 0, used = 0;
    if (esp_littlefs_info("storage", &total, &used) == ESP_OK) {
        ESP_LOGI(TAG, "LittleFS mounted: %u/%u KB used", (unsigned)(used / 1024), (unsigned)(total / 1024));
    }

    seed_default_files();
    return config_store_load(&s_cfg);
}

static void nvs_read_str(nvs_handle_t h, const char *key, char *dst, size_t dst_size)
{
    size_t len = dst_size;
    if (nvs_get_str(h, key, dst, &len) != ESP_OK) {
        /* Keep default value already present in dst */
    }
}

static void nvs_read_u8_bool(nvs_handle_t h, const char *key, bool *dst)
{
    uint8_t v = *dst ? 1 : 0;
    if (nvs_get_u8(h, key, &v) == ESP_OK) {
        *dst = (v != 0);
    }
}

esp_err_t config_store_load(app_config_t *out)
{
    app_config_t tmp;
    set_defaults(&tmp);

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READONLY, &h);
    if (err == ESP_OK) {
        uint8_t mode = tmp.net_mode;
        if (nvs_get_u8(h, "net_mode", &mode) == ESP_OK && mode <= NET_MODE_LAN_STA) {
            tmp.net_mode = mode;
        }
        nvs_read_str(h, "sta_ssid", tmp.sta_ssid, sizeof(tmp.sta_ssid));
        nvs_read_str(h, "sta_pass", tmp.sta_pass, sizeof(tmp.sta_pass));
        nvs_read_str(h, "ap_ssid",  tmp.ap_ssid,  sizeof(tmp.ap_ssid));
        nvs_read_str(h, "ap_pass",  tmp.ap_pass,  sizeof(tmp.ap_pass));
        nvs_read_str(h, "dot_host", tmp.dot_host, sizeof(tmp.dot_host));
        nvs_read_str(h, "dot_sni",  tmp.dot_sni,  sizeof(tmp.dot_sni));
        nvs_read_str(h, "doh_url",  tmp.doh_url,  sizeof(tmp.doh_url));

        nvs_read_u8_bool(h, "blk_en",  &tmp.blocking_enabled);
        nvs_read_u8_bool(h, "bp_can",  &tmp.bypass_canary);
        nvs_read_u8_bool(h, "bp_doh",  &tmp.bypass_doh_domains);
        nvs_read_u8_bool(h, "bp_h53",  &tmp.bypass_nat_hijack53);
        nvs_read_u8_bool(h, "bp_b853", &tmp.bypass_nat_block853);
        nvs_read_u8_bool(h, "stealth", &tmp.stealth_sinkhole);

        uint16_t hrs = tmp.auto_update_hours;
        if (nvs_get_u16(h, "upd_hrs", &hrs) == ESP_OK) {
            tmp.auto_update_hours = hrs;
        }
        nvs_close(h);
    }

    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_cfg = tmp;
    if (out) {
        *out = tmp;
    }
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t config_store_save(const app_config_t *cfg)
{
    if (!cfg) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }

    nvs_set_u8(h, "net_mode", cfg->net_mode);
    nvs_set_str(h, "sta_ssid", cfg->sta_ssid);
    nvs_set_str(h, "sta_pass", cfg->sta_pass);
    nvs_set_str(h, "ap_ssid",  cfg->ap_ssid);
    nvs_set_str(h, "ap_pass",  cfg->ap_pass);
    nvs_set_str(h, "dot_host", cfg->dot_host);
    nvs_set_str(h, "dot_sni",  cfg->dot_sni);
    nvs_set_str(h, "doh_url",  cfg->doh_url);
    nvs_set_u8(h, "blk_en",  cfg->blocking_enabled ? 1 : 0);
    nvs_set_u8(h, "bp_can",  cfg->bypass_canary ? 1 : 0);
    nvs_set_u8(h, "bp_doh",  cfg->bypass_doh_domains ? 1 : 0);
    nvs_set_u8(h, "bp_h53",  cfg->bypass_nat_hijack53 ? 1 : 0);
    nvs_set_u8(h, "bp_b853", cfg->bypass_nat_block853 ? 1 : 0);
    nvs_set_u8(h, "stealth", cfg->stealth_sinkhole ? 1 : 0);
    nvs_set_u16(h, "upd_hrs", cfg->auto_update_hours);

    err = nvs_commit(h);
    nvs_close(h);

    if (err == ESP_OK) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_cfg = *cfg;
        xSemaphoreGive(s_lock);
    }
    return err;
}

const app_config_t *config_store_get(void)
{
    return &s_cfg;
}

char *config_store_read_text(const char *path, size_t max_bytes)
{
    if (!path) {
        return NULL;
    }
    FILE *f = fopen(path, "r");
    if (!f) {
        char *empty = (char *)calloc(1, 1);
        return empty;
    }

    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    size_t read_sz = (size_t)sz;
    if (read_sz > max_bytes) {
        read_sz = max_bytes;
    }

    char *buf = (char *)malloc(read_sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    size_t n = fread(buf, 1, read_sz, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

esp_err_t config_store_write_text(const char *path, const char *content)
{
    if (!path || !content) {
        return ESP_ERR_INVALID_ARG;
    }

    char tmp_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);

    FILE *f = fopen(tmp_path, "w");
    if (!f) {
        return ESP_FAIL;
    }

    size_t len = strlen(content);
    size_t written = (len > 0) ? fwrite(content, 1, len, f) : 0;
    int rc = fclose(f);
    if (written != len || rc != 0) {
        unlink(tmp_path);
        return ESP_FAIL;
    }

    unlink(path);
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t config_store_append_user_rule(bool is_allow, const char *domain)
{
    if (!domain || strlen(domain) < 3) {
        return ESP_ERR_INVALID_ARG;
    }

    const char *add_path = is_allow ? FILE_USER_ALLOW_PATH : FILE_USER_DENY_PATH;
    const char *rem_path = is_allow ? FILE_USER_DENY_PATH  : FILE_USER_ALLOW_PATH;

    /* Remove from opposite list if present */
    char *opp = config_store_read_text(rem_path, 65536);
    if (opp) {
        char *rebuilt = (char *)malloc(strlen(opp) + 1);
        if (rebuilt) {
            rebuilt[0] = '\0';
            bool changed = false;
            char *line = opp;
            while (*line) {
                char *nl = strchr(line, '\n');
                if (nl) {
                    *nl = '\0';
                }
                if (strlen(line) > 0 && strcasecmp(line, domain) != 0) {
                    strcat(rebuilt, line);
                    strcat(rebuilt, "\n");
                } else if (strcasecmp(line, domain) == 0) {
                    changed = true;
                }
                if (!nl) {
                    break;
                }
                line = nl + 1;
            }
            if (changed) {
                config_store_write_text(rem_path, rebuilt);
            }
            free(rebuilt);
        }
        free(opp);
    }

    /* Check if already in target list */
    char *cur = config_store_read_text(add_path, 65536);
    bool exists = false;
    if (cur) {
        char *p = cur;
        while (*p) {
            char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t)(nl - p) : strlen(p);
            if (l == strlen(domain) && strncasecmp(p, domain, l) == 0) {
                exists = true;
                break;
            }
            if (!nl) {
                break;
            }
            p = nl + 1;
        }
        free(cur);
    }

    if (exists) {
        return ESP_OK;
    }

    FILE *f = fopen(add_path, "a");
    if (!f) {
        return ESP_FAIL;
    }
    fprintf(f, "%s\n", domain);
    fclose(f);
    return ESP_OK;
}
