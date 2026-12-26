#ifndef NET_MANAGER_H
#define NET_MANAGER_H

#include <stdbool.h>
#include <stdint.h>
#include "config_store.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t net_manager_init(const app_config_t *cfg);
bool      net_manager_is_sta_connected(void);
bool      net_manager_has_uplink(void);
uint32_t  net_manager_get_dorm_dns_ip(void); /* network byte order, 0 if unknown */
void      net_manager_get_sta_ip(char *buf, size_t len);
void      net_manager_get_local_ip(char *buf, size_t len);
uint32_t  net_manager_get_local_ip_addr(void); /* network byte order */
uint8_t   net_manager_get_active_mode(void);

#ifdef __cplusplus
}
#endif

#endif /* NET_MANAGER_H */
