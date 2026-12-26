#include <stdlib.h>

#include "config_store.h"
#include "core/dns_cache.h"
#include "core/filter_engine.h"
#include "core/query_log.h"
#include "driver/gpio.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "list_updater.h"
#include "net/dns_server.h"
#include "net/net_manager.h"
#include "net/pixelserv_tls.h"
#include "net/upstream_dns.h"
#include "ui/web_server.h"

static const char *TAG = "adguard_main";

static void initial_sync_task(void *arg)
{
    (void)arg;
    /* Wait for network uplink, then pull initial lists if Flash DB is empty. */
    for (int i = 0; i < 60; i++) {
        if (net_manager_has_uplink()) {
            filter_stats_t fs;
            filter_engine_get_stats(&fs);
            if (!fs.flash_loaded || fs.deny_count == 0) {
                ESP_LOGI(TAG, "No Flash blocklist snapshot found; triggering initial download");
                list_updater_trigger_now();
            }
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    vTaskDelete(NULL);
}

static void boot_button_monitor_task(void *arg)
{
    (void)arg;
    const gpio_config_t io_cfg = {
        .pin_bit_mask = 1ULL << GPIO_NUM_0,
        .mode         = GPIO_MODE_INPUT,
        .pull_up_en   = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    gpio_config(&io_cfg);

    int held_ticks = 0;
    for (;;) {
        if (gpio_get_level(GPIO_NUM_0) == 0) {
            held_ticks++;
            if (held_ticks >= 20) { /* 5 seconds continuously held LOW */
                ESP_LOGW(TAG, "BOOT button held 5s — resetting network mode to Mode A (AP+STA NAT)");
                app_config_t reset_cfg = *config_store_get();
                reset_cfg.net_mode = NET_MODE_AP_NAT;
                config_store_save(&reset_cfg);
                vTaskDelay(pdMS_TO_TICKS(200));
                esp_restart();
            }
        } else {
            held_ticks = 0;
        }
        vTaskDelay(pdMS_TO_TICKS(250));
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "=== ESP32-S3 Embedded AdGuard Boot ===");
    ESP_LOGI(TAG, "Free SRAM: %u KB | Free PSRAM: %u KB",
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));

    /* 1. NVS + LittleFS + Config */
    ESP_ERROR_CHECK(config_store_init());
    const app_config_t *cfg = config_store_get();

    /* 2. Allocate ALL fixed PSRAM structures FIRST so dynamic filter_db never fragments heap */
    ESP_ERROR_CHECK(filter_engine_init());
    filter_engine_set_enabled(cfg->blocking_enabled);
    filter_engine_set_bypass_flags(cfg->bypass_canary, cfg->bypass_doh_domains);

    ESP_ERROR_CHECK(dns_cache_init());
    ESP_ERROR_CHECK(query_log_init());

    char *allow_txt = config_store_read_text(FILE_USER_ALLOW_PATH, 65536);
    char *deny_txt  = config_store_read_text(FILE_USER_DENY_PATH, 65536);
    filter_engine_reload_user_rules(allow_txt, deny_txt);
    free(allow_txt);
    free(deny_txt);

    /* 3. Dual-Mode Network Stack (AP+STA NAT / USB-NCM DNS / LAN STA) */
    ESP_ERROR_CHECK(net_manager_init(cfg));

    /* 4. 3-Tier Encrypted Upstream Resolver + Split-Path DNS Server */
    ESP_ERROR_CHECK(upstream_dns_init());
    ESP_ERROR_CHECK(dns_server_start());

    /* 5. Embedded AdGuard-Lite Web UI + WebSocket Server */
    ESP_ERROR_CHECK(web_server_start());

    /* 6. Stealth HTTPS Sinkhole (Pixelserv-TLS on TCP/443 with local ECDSA CA) */
    if (pixelserv_tls_start() != ESP_OK) {
        ESP_LOGW(TAG, "Pixelserv-TLS sinkhole failed to start; continuing without stealth HTTPS");
    }

    /* 7. Load compiled Flash DB LAST into the top contiguous PSRAM region */
    esp_err_t db_err = filter_engine_load_flash();
    if (db_err != ESP_OK) {
        ESP_LOGW(TAG, "Starting with empty compiled DB (%s); will download once uplink connects",
                 esp_err_to_name(db_err));
    }

    /* 8. On-Device Streaming Blocklist Updater */
    ESP_ERROR_CHECK(list_updater_init());

    xTaskCreatePinnedToCore(boot_button_monitor_task, "boot_btn", 2560, NULL, 1, NULL, 1);

    if (db_err != ESP_OK && (cfg->sta_ssid[0] != '\0' || cfg->net_mode == NET_MODE_USB_NCM)) {
        xTaskCreatePinnedToCore(initial_sync_task, "init_sync", 3072, NULL, 1, NULL, 1);
    }

    ESP_LOGI(TAG, "Ready! Mode=%u | SRAM free=%u KB | PSRAM free=%u KB",
             cfg->net_mode,
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));
}
