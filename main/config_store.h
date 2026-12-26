#ifndef CONFIG_STORE_H
#define CONFIG_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NET_MODE_AP_NAT   0
#define NET_MODE_USB_NCM  1
#define NET_MODE_LAN_STA  2

#define FILE_LISTS_PATH      "/littlefs/lists.txt"
#define FILE_USER_ALLOW_PATH "/littlefs/user_allow.txt"
#define FILE_USER_DENY_PATH  "/littlefs/user_deny.txt"

typedef struct {
    uint8_t  net_mode;
    char     sta_ssid[33];
    char     sta_pass[65];
    char     ap_ssid[33];
    char     ap_pass[65];
    char     dot_host[64];
    char     dot_sni[64];
    char     doh_url[128];
    bool     blocking_enabled;
    bool     bypass_canary;
    bool     bypass_doh_domains;
    bool     bypass_nat_hijack53;
    bool     bypass_nat_block853;
    bool     stealth_sinkhole;
    uint16_t auto_update_hours;
} app_config_t;

esp_err_t config_store_init(void);
esp_err_t config_store_load(app_config_t *out);
esp_err_t config_store_save(const app_config_t *cfg);
const app_config_t *config_store_get(void);

/** Read an entire small text file from LittleFS into a heap-allocated NUL-terminated buffer. */
char *config_store_read_text(const char *path, size_t max_bytes);

/** Atomically overwrite a text file in LittleFS. */
esp_err_t config_store_write_text(const char *path, const char *content);

/** Append a single normalized domain line to user_allow.txt or user_deny.txt (deduplicated). */
esp_err_t config_store_append_user_rule(bool is_allow, const char *domain);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_STORE_H */
