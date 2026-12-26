#ifndef QUERY_LOG_H
#define QUERY_LOG_H

#include <stdint.h>
#include <stddef.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QUERY_LOG_CAPACITY 500

typedef enum {
    LOG_STATUS_ALLOWED = 0,
    LOG_STATUS_CACHED,
    LOG_STATUS_BLOCKED,
    LOG_STATUS_BLOCKED_USER,
    LOG_STATUS_CNAME_BLOCKED,
    LOG_STATUS_BYPASS_BLOCKED,
    LOG_STATUS_ERROR,
} query_log_status_t;

typedef struct {
    uint32_t           id;
    int64_t            ts_epoch;
    uint32_t           client_ip; /* network byte order */
    uint16_t           qtype;
    uint16_t           latency_ms;
    query_log_status_t status;
    char               domain[128];
} query_log_entry_t;

typedef struct {
    uint64_t total;
    uint64_t blocked;
    uint64_t cname_blocked;
    uint64_t cached;
    uint64_t bypass_blocked;
} query_counters_t;

typedef void (*query_log_cb_t)(const query_log_entry_t *entry);

esp_err_t query_log_init(void);
void query_log_set_callback(query_log_cb_t cb);
void query_log_record(uint32_t client_ip, const char *domain, uint16_t qtype,
                      query_log_status_t status, uint16_t latency_ms);
void query_log_inc_bypass_drop(void);
size_t query_log_get_recent(query_log_entry_t *out, size_t max_entries);
void query_log_get_counters(query_counters_t *out);
const char *query_log_status_str(query_log_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* QUERY_LOG_H */
