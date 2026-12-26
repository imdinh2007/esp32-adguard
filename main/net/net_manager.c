#include "net_manager.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "dhcpserver/dhcpserver.h"
#include "lwip/dns.h"
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
#include "mdns.h"
#include "net/nat_firewall.h"
#include "tinyusb.h"
#include "tinyusb_net.h"

static const char *TAG = "net_manager";

static esp_netif_t       *s_sta_netif       = NULL;
static esp_netif_t       *s_ap_netif        = NULL;
static esp_netif_t       *s_usb_netif       = NULL;
static esp_timer_handle_t s_sta_retry_timer = NULL;
static volatile bool      s_usb_ready       = false;
static volatile bool      s_usb_host_leased = false;
static volatile uint32_t  s_usb_gw_ip       = 0;
static volatile bool      s_sta_connected   = false;
static volatile bool      s_sntp_started    = false;
static volatile uint32_t  s_dorm_dns        = 0;
static uint8_t            s_active_mode     = NET_MODE_AP_NAT;
static int                s_retry_count     = 0;

static void start_sntp_once(void)
{
    if (s_sntp_started) {
        return;
    }
    s_sntp_started = true;
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    esp_sntp_setservername(1, "time.cloudflare.com");
    esp_sntp_init();
    ESP_LOGI(TAG, "SNTP client started");
}

static void start_mdns_service(void)
{
    esp_err_t err = mdns_init();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "mDNS init failed: %s", esp_err_to_name(err));
        return;
    }
    mdns_hostname_set("adguard");
    mdns_instance_name_set("ESP32-S3 AdGuard");
    mdns_service_add(NULL, "_http", "_tcp", 80, NULL, 0);
    ESP_LOGI(TAG, "mDNS ready: http://adguard.local");
}

static esp_err_t set_lwip_public_dns_cb(void *ctx)
{
    (void)ctx;
    ip_addr_t primary, secondary;
    IP_ADDR4(&primary, 1, 1, 1, 1);
    IP_ADDR4(&secondary, 1, 0, 0, 1);
    dns_setserver(0, &primary);
    dns_setserver(1, &secondary);
    return ESP_OK;
}

static esp_err_t set_usb_gw_cb(void *ctx)
{
    (void)ctx;
    if (!s_usb_netif) {
        return ESP_OK;
    }
    struct netif *lwip_nf = (struct netif *)esp_netif_get_netif_impl(s_usb_netif);
    if (lwip_nf) {
        ip4_addr_t gw = { .addr = s_usb_gw_ip };
        netif_set_gw(lwip_nf, &gw);
    }
    return ESP_OK;
}

static void sta_retry_timer_cb(void *arg)
{
    (void)arg;
    const app_config_t *cfg = config_store_get();
    if (cfg->sta_ssid[0] != '\0' && !s_sta_connected) {
        esp_wifi_connect();
    }
}

static void ip_assigned_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)base;
    (void)id;
    const ip_event_assigned_ip_to_client_t *ev = (const ip_event_assigned_ip_to_client_t *)data;
    if (!ev || ev->esp_netif != s_usb_netif || ev->ip.addr == 0) {
        return;
    }
    s_usb_host_leased = true;
    if (ev->ip.addr != s_usb_gw_ip) {
        s_usb_gw_ip = ev->ip.addr;
        esp_netif_tcpip_exec(set_usb_gw_cb, NULL);
    }
    ESP_LOGI(TAG, "USB-NCM host leased IP: " IPSTR " (USB-NAT gateway)", IP2STR(&ev->ip));

    if (s_sntp_started) {
        time_t now = time(NULL);
        struct tm tm_info;
        gmtime_r(&now, &tm_info);
        if ((tm_info.tm_year + 1900) < 2024) {
            esp_sntp_restart();
        }
    }
}

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_STA_START) {
            const app_config_t *cfg = config_store_get();
            if (cfg->sta_ssid[0] != '\0') {
                esp_wifi_connect();
            }
        } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
            s_sta_connected = false;
            const app_config_t *cfg = config_store_get();
            if (cfg->sta_ssid[0] != '\0') {
                uint32_t backoff_ms = (s_retry_count < 5) ? (500U << s_retry_count) : 15000U;
                if (backoff_ms > 15000U) {
                    backoff_ms = 15000U;
                }
                s_retry_count++;
                ESP_LOGW(TAG, "Wi-Fi STA disconnected, retrying in %u ms (attempt %d)",
                         (unsigned)backoff_ms, s_retry_count);
                if (s_sta_retry_timer) {
                    esp_timer_stop(s_sta_retry_timer);
                    esp_timer_start_once(s_sta_retry_timer, (uint64_t)backoff_ms * 1000ULL);
                } else {
                    esp_wifi_connect();
                }
            }
        } else if (id == WIFI_EVENT_AP_START && s_ap_netif) {
            ESP_LOGI(TAG, "SoftAP started");
            esp_netif_napt_enable(s_ap_netif);
            nat_firewall_attach(s_ap_netif);
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        s_sta_connected = true;
        s_retry_count = 0;

        esp_netif_dns_info_t dns;
        if (esp_netif_get_dns_info(s_sta_netif, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK &&
            dns.ip.type == IPADDR_TYPE_V4 && dns.ip.u_addr.ip4.addr != 0) {
            s_dorm_dns = dns.ip.u_addr.ip4.addr;
        }

        ESP_LOGI(TAG, "STA got IP: " IPSTR " (dorm DNS: " IPSTR ")",
                 IP2STR(&ev->ip_info.ip), IP2STR((const ip4_addr_t *)&s_dorm_dns));

        /* Keep SoftAP NAPT enabled once uplink is up */
        if (s_ap_netif) {
            esp_netif_napt_enable(s_ap_netif);
        }
        start_sntp_once();
    }
}

static void configure_dhcp_dns_only(esp_netif_t *netif, const char *ip_str,
                                    const char *gw_str, bool disable_router)
{
    esp_netif_ip_info_t ip_info;
    memset(&ip_info, 0, sizeof(ip_info));
    ip_info.ip.addr      = ipaddr_addr(ip_str);
    ip_info.gw.addr      = gw_str ? ipaddr_addr(gw_str) : 0;
    ip_info.netmask.addr = ipaddr_addr("255.255.255.0");

    esp_netif_dhcps_stop(netif);
    esp_netif_set_ip_info(netif, &ip_info);

    dhcps_offer_t offer_dns = OFFER_DNS;
    esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET,
                           ESP_NETIF_DOMAIN_NAME_SERVER,
                           &offer_dns, sizeof(offer_dns));

    esp_netif_dns_info_t dns_info = {
        .ip.type = IPADDR_TYPE_V4,
        .ip.u_addr.ip4.addr = ipaddr_addr(ip_str),
    };
    esp_netif_set_dns_info(netif, ESP_NETIF_DNS_MAIN, &dns_info);

    if (disable_router) {
        /* Omit DHCP Option 3 (Default Gateway) so the laptop keeps full-speed 5GHz Wi-Fi. */
        uint8_t router_off = 0;
        esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET,
                               ESP_NETIF_ROUTER_SOLICITATION_ADDRESS,
                               &router_off, sizeof(router_off));

        /* Deterministic lease pool starting at 10.53.0.2 for USB reverse-NAT gateway. */
        dhcps_lease_t lease = {
            .enable = true,
            .start_ip.addr = ipaddr_addr("10.53.0.2"),
            .end_ip.addr   = ipaddr_addr("10.53.0.10"),
        };
        esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET,
                               ESP_NETIF_REQUESTED_IP_ADDRESS,
                               &lease, sizeof(lease));
    }

    esp_netif_dhcps_start(netif);
}

/* ---- USB-NCM tinyusb <-> esp_netif glue ---- */

static esp_err_t usb_net_recv_cb(void *buffer, uint16_t len, void *ctx)
{
    esp_netif_t *netif = (esp_netif_t *)ctx;
    if (!s_usb_ready || !netif || !buffer || len == 0) {
        return ESP_OK;
    }
    void *copy = malloc(len);
    if (!copy) {
        return ESP_ERR_NO_MEM;
    }
    memcpy(copy, buffer, len);
    /* ethernetif_input takes ownership of `copy` and frees it via usb_net_free_rx even on error. */
    return esp_netif_receive(netif, copy, len, NULL);
}

static esp_err_t usb_net_transmit(void *h, void *buffer, size_t len)
{
    (void)h;
    if (tinyusb_net_send_sync(buffer, (uint16_t)len, NULL, pdMS_TO_TICKS(100)) != ESP_OK) {
        ESP_LOGD(TAG, "USB-NCM TX skipped/timeout");
    }
    return ESP_OK;
}

static void usb_net_free_rx(void *h, void *buffer)
{
    (void)h;
    free(buffer);
}

static esp_err_t init_usb_ncm_mode(void)
{
    ESP_LOGI(TAG, "Initializing USB-NCM DNS dongle (10.53.0.1/24, USB-NAT via 10.53.0.2, no host gw)");
    s_usb_gw_ip = ESP_IP4TOADDR(10, 53, 0, 2);

    const tinyusb_config_t tusb_cfg = {
        .device_descriptor        = NULL,
        .string_descriptor        = NULL,
        .external_phy             = false,
        .configuration_descriptor = NULL,
    };
    esp_err_t err = tinyusb_driver_install(&tusb_cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "tinyusb_driver_install failed: %s", esp_err_to_name(err));
        return err;
    }

    static const esp_netif_ip_info_t usb_ip = {
        .ip.addr      = ESP_IP4TOADDR(10, 53, 0, 1),
        .gw.addr      = ESP_IP4TOADDR(10, 53, 0, 2),
        .netmask.addr = ESP_IP4TOADDR(255, 255, 255, 0),
    };

    esp_netif_inherent_config_t base_cfg = {
        .flags      = ESP_NETIF_DHCP_SERVER | ESP_NETIF_FLAG_AUTOUP,
        .ip_info    = &usb_ip,
        .if_key     = "USB_NCM_DNS",
        .if_desc    = "usb_ncm",
        .route_prio = 150,
    };

    static const esp_netif_driver_ifconfig_t driver_cfg = {
        .handle                = (void *)1,
        .transmit              = usb_net_transmit,
        .driver_free_rx_buffer = usb_net_free_rx,
    };

    esp_netif_config_t netif_cfg = {
        .base   = &base_cfg,
        .driver = &driver_cfg,
        .stack  = ESP_NETIF_NETSTACK_DEFAULT_ETH,
    };

    s_usb_netif = esp_netif_new(&netif_cfg);
    if (!s_usb_netif) {
        return ESP_ERR_NO_MEM;
    }

    /* Distinct locally-administered MACs for host USB interface vs lwIP internal interface */
    uint8_t host_mac[6];
    uint8_t lwip_mac[6];
    ESP_ERROR_CHECK(esp_read_mac(host_mac, ESP_MAC_ETH));
    host_mac[0] = (uint8_t)((host_mac[0] | 0x02U) & ~0x01U);
    memcpy(lwip_mac, host_mac, 6);
    lwip_mac[5] ^= 0x01;
    esp_netif_set_mac(s_usb_netif, lwip_mac);

    tinyusb_net_config_t net_cfg = {
        .on_recv_callback = usb_net_recv_cb,
        .free_tx_buffer   = NULL,
        .user_context     = s_usb_netif,
    };
    memcpy(net_cfg.mac_addr, host_mac, 6);

    err = tinyusb_net_init(TINYUSB_USBDEV_0, &net_cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "tinyusb_net_init failed: %s", esp_err_to_name(err));
        return err;
    }

    esp_netif_action_start(s_usb_netif, NULL, 0, NULL);
    configure_dhcp_dns_only(s_usb_netif, "10.53.0.1", "10.53.0.2", true);
    esp_netif_set_default_netif(s_usb_netif);
    esp_netif_tcpip_exec(set_lwip_public_dns_cb, NULL);
    s_usb_ready = true;
    start_sntp_once();
    return ESP_OK;
}

esp_err_t net_manager_init(const app_config_t *cfg)
{
    if (!cfg) {
        return ESP_ERR_INVALID_ARG;
    }

    ESP_ERROR_CHECK(esp_netif_init());
    esp_err_t ev_err = esp_event_loop_create_default();
    if (ev_err != ESP_OK && ev_err != ESP_ERR_INVALID_STATE) {
        return ev_err;
    }

    nat_firewall_set_flags(cfg->bypass_nat_hijack53, cfg->bypass_nat_block853);

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_ASSIGNED_IP_TO_CLIENT, &ip_assigned_event_handler, NULL, NULL));

    /* Fall back to AP+STA mode if no dorm Wi-Fi credentials are configured yet */
    uint8_t mode = cfg->net_mode;
    if (cfg->sta_ssid[0] == '\0' && mode == NET_MODE_LAN_STA) {
        ESP_LOGW(TAG, "No Wi-Fi STA SSID configured; enabling SoftAP for onboarding");
        mode = NET_MODE_AP_NAT;
    }
    s_active_mode = mode;

    if (mode == NET_MODE_USB_NCM) {
        /* Mode B uses laptop internet via USB reverse-NAT; skip Wi-Fi radio completely. */
        esp_err_t uerr = init_usb_ncm_mode();
        if (uerr != ESP_OK) {
            ESP_LOGE(TAG, "USB-NCM initialization failed: %s", esp_err_to_name(uerr));
        }
        start_mdns_service();
        return ESP_OK;
    }

    s_sta_netif = esp_netif_create_default_wifi_sta();

    bool use_ap = (mode == NET_MODE_AP_NAT);
    if (use_ap) {
        s_ap_netif = esp_netif_create_default_wifi_ap();
        configure_dhcp_dns_only(s_ap_netif, "192.168.4.1", "192.168.4.1", false);
    }

    const esp_timer_create_args_t retry_args = {
        .callback = sta_retry_timer_cb,
        .name     = "sta_retry",
    };
    esp_timer_create(&retry_args, &s_sta_retry_timer);

    wifi_init_config_t wcfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wcfg));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL, NULL));

    ESP_ERROR_CHECK(esp_wifi_set_mode(use_ap ? WIFI_MODE_APSTA : WIFI_MODE_STA));

    wifi_config_t sta_cfg = {0};
    if (cfg->sta_ssid[0] != '\0') {
        strlcpy((char *)sta_cfg.sta.ssid, cfg->sta_ssid, sizeof(sta_cfg.sta.ssid));
        strlcpy((char *)sta_cfg.sta.password, cfg->sta_pass, sizeof(sta_cfg.sta.password));
        sta_cfg.sta.threshold.authmode = (cfg->sta_pass[0] != '\0') ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
    }

    if (use_ap) {
        wifi_config_t ap_cfg = {0};
        strlcpy((char *)ap_cfg.ap.ssid, cfg->ap_ssid, sizeof(ap_cfg.ap.ssid));
        ap_cfg.ap.ssid_len       = (uint8_t)strlen(cfg->ap_ssid);
        ap_cfg.ap.channel        = 1;
        ap_cfg.ap.max_connection = 6;
        if (strlen(cfg->ap_pass) >= 8) {
            strlcpy((char *)ap_cfg.ap.password, cfg->ap_pass, sizeof(ap_cfg.ap.password));
            ap_cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
        } else {
            ap_cfg.ap.authmode = WIFI_AUTH_OPEN;
        }
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));
    }

    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE)); /* Lowest DNS latency */

    start_mdns_service();
    return ESP_OK;
}

bool net_manager_is_sta_connected(void)
{
    return s_sta_connected;
}

bool net_manager_has_uplink(void)
{
    return s_sta_connected || (s_active_mode == NET_MODE_USB_NCM && s_usb_ready);
}

uint32_t net_manager_get_dorm_dns_ip(void)
{
    return s_dorm_dns;
}

void net_manager_get_sta_ip(char *buf, size_t len)
{
    if (!buf || len == 0) {
        return;
    }
    buf[0] = '\0';
    if (s_active_mode == NET_MODE_USB_NCM) {
        ip4_addr_t gw = { .addr = s_usb_gw_ip };
        snprintf(buf, len, "USB-NAT (" IPSTR ")", IP2STR(&gw));
        return;
    }
    esp_netif_ip_info_t info;
    if (s_sta_netif && esp_netif_get_ip_info(s_sta_netif, &info) == ESP_OK && info.ip.addr != 0) {
        snprintf(buf, len, IPSTR, IP2STR(&info.ip));
    } else {
        strlcpy(buf, "disconnected", len);
    }
}

void net_manager_get_local_ip(char *buf, size_t len)
{
    if (!buf || len == 0) {
        return;
    }
    if (s_active_mode == NET_MODE_AP_NAT) {
        strlcpy(buf, "192.168.4.1", len);
    } else if (s_active_mode == NET_MODE_USB_NCM) {
        strlcpy(buf, "10.53.0.1", len);
    } else {
        net_manager_get_sta_ip(buf, len);
    }
}

uint32_t net_manager_get_local_ip_addr(void)
{
    if (s_active_mode == NET_MODE_AP_NAT) {
        return ipaddr_addr("192.168.4.1");
    }
    if (s_active_mode == NET_MODE_USB_NCM) {
        return ipaddr_addr("10.53.0.1");
    }
    esp_netif_ip_info_t info;
    if (s_sta_netif && esp_netif_get_ip_info(s_sta_netif, &info) == ESP_OK) {
        return info.ip.addr;
    }
    return 0;
}

uint8_t net_manager_get_active_mode(void)
{
    return s_active_mode;
}
