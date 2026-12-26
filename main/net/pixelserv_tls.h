#ifndef PIXELSERV_TLS_H
#define PIXELSERV_TLS_H

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize local ECDSA P-256 Root CA (persisted in LittleFS), shared leaf key,
 * 64-slot PSRAM DER cert cache, and start the port-443 stealth HTTPS sinkhole server.
 */
esp_err_t pixelserv_tls_start(void);

/** Return pointer to NUL-terminated local Root CA PEM certificate (and optional byte length). */
const char *pixelserv_tls_get_ca_pem(size_t *out_len);

/** Snapshot stealth sinkhole request hits and currently cached leaf cert count. */
void pixelserv_tls_get_stats(uint32_t *hits, uint32_t *certs_cached);

/** Shared harmless JS stub used by both port-443 HTTPS and port-80 HTTP sinkhole paths. */
const char *pixelserv_stealth_js_stub(void);

#ifdef __cplusplus
}
#endif

#endif /* PIXELSERV_TLS_H */
