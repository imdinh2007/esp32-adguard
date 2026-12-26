#ifndef NAT_FIREWALL_H
#define NAT_FIREWALL_H

#include <stdbool.h>
#include "esp_err.h"
#include "esp_netif.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Attach transparent UDP/53 hijack and port-853 DoT/DoQ blocker directly
 * to the SoftAP lwIP netif without redefining LWIP_HOOK_FILENAME.
 */
esp_err_t nat_firewall_attach(esp_netif_t *ap_netif);

/** Detach wrappers from the SoftAP lwIP netif (safe if not attached). */
void nat_firewall_detach(void);

/** Dynamically enable/disable aggressive NAT interception rules. */
void nat_firewall_set_flags(bool hijack_port53, bool block_port853);

#ifdef __cplusplus
}
#endif

#endif /* NAT_FIREWALL_H */
