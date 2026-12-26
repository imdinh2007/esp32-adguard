#ifndef FILTER_ENGINE_H
#define FILTER_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FILTER_MAX_USER_RULES   1024
#define FILTER_MAX_DENY_HASHES  380000
#define FILTER_MAX_ALLOW_HASHES 8192
#define FILTER_PREFIX_BUCKETS   65536

typedef enum {
    FILTER_ALLOWED = 0,
    FILTER_BLOCKED,
    FILTER_BLOCKED_USER,
    FILTER_BLOCKED_BYPASS,
    FILTER_CANARY_NXDOMAIN,
    FILTER_CANARY_NODATA,
} filter_verdict_t;

typedef enum {
    FILTER_RULE_NONE = 0,
    FILTER_RULE_DENY,
    FILTER_RULE_ALLOW,
} filter_rule_type_t;

typedef struct {
    uint32_t deny_count;
    uint32_t allow_count;
    uint32_t user_deny_count;
    uint32_t user_allow_count;
    bool     enabled;
    int64_t  paused_until_us;
    bool     bypass_canary;
    bool     bypass_doh_domains;
    int64_t  last_updated_epoch;
    bool     flash_loaded;
} filter_stats_t;

/** Initialize mutexes and internal bypass tables. */
esp_err_t filter_engine_init(void);

/** Configure master blocking state and bypass defense flags. */
void filter_engine_set_enabled(bool enabled);
bool filter_engine_is_enabled(void);
void filter_engine_pause_seconds(uint32_t seconds);
int64_t filter_engine_get_pause_remaining_sec(void);
void filter_engine_set_bypass_flags(bool block_canary, bool block_doh_domains);

/**
 * Evaluate a domain name (case-insensitive, optional trailing dot).
 * Walks suffixes from full domain up to eTLD+1 with strict precedence:
 *   1. Enabled / Pause check
 *   2. Canary / DDR / DoH bypass defense (if enabled)
 *   3. User allowlist -> User denylist
 *   4. Compiled allowlist -> Compiled denylist
 */
filter_verdict_t filter_engine_check_domain(const char *domain, size_t len);

/**
 * Check a CNAME target against allow/deny lists (skips canary/pause bypass check
 * only when master blocking is disabled).
 */
filter_verdict_t filter_engine_check_cname(const char *cname, size_t len);
bool filter_engine_domain_is_allowed_explicit(const char *domain, size_t len);

/**
 * Parse a single rule line from AdGuard DNS filter, hosts file, or plain domain list.
 * Extracts a normalized domain into out_domain and returns FILTER_RULE_DENY/ALLOW/NONE.
 */
filter_rule_type_t filter_parse_line(const char *line, char *out_domain, size_t out_size);

/**
 * Parse a rule carrying the $badfilter modifier. Returns true and extracts the
 * base domain (and whether it was an allow rule) so the matching base rule can
 * be suppressed during list compilation.
 */
bool filter_parse_badfilter(const char *line, char *out_domain, size_t out_size, bool *out_is_allow);

/** Sort and deduplicate a u64 hash array in-place; returns the unique element count. */
size_t filter_engine_sort_dedup_u64(uint64_t *arr, size_t n);

/**
 * Zero-copy commit: sorts/dedups caller's PSRAM staging arrays in-place, shrinks them,
 * atomically takes ownership (setting *deny_buf_ptr / *allow_buf_ptr to NULL), rebuilds
 * the permanent 16-bit prefix index in-place, frees old tables, and saves to Flash.
 */
esp_err_t filter_engine_commit_staging(uint64_t **deny_buf_ptr, size_t deny_len,
                                       uint64_t **allow_buf_ptr, size_t allow_len,
                                       int64_t epoch_sec);

/** Load/save compiled AGDB snapshot from/to the "filter_db" Flash partition. */
esp_err_t filter_engine_load_flash(void);
esp_err_t filter_engine_save_flash(void);

/** Manage dynamic user allow/deny rules (persisted externally by config_store). */
esp_err_t filter_engine_reload_user_rules(const char *allow_text, const char *deny_text);
esp_err_t filter_engine_add_user_rule(bool is_allow, const char *domain);
esp_err_t filter_engine_remove_user_rule(bool is_allow, const char *domain);

/** Snapshot current counts and flags. */
void filter_engine_get_stats(filter_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* FILTER_ENGINE_H */
