#ifndef DNS_SERVER_H
#define DNS_SERVER_H

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Start split fast-path (RX) and slow-path (2x upstream workers) DNS tasks on Core 1. */
esp_err_t dns_server_start(void);

#ifdef __cplusplus
}
#endif

#endif /* DNS_SERVER_H */
