#include "filter_engine.h"

#include <ctype.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_rom_crc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "xxhash64.h"

static const char *TAG = "filter_engine";

#define AGDB_MAGIC   0x42444741U /* "AGDB" little-endian */
#define AGDB_VERSION 1U

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t version;
    uint32_t deny_count;
    uint32_t allow_count;
    int64_t  updated_epoch;
    uint32_t data_crc32;
    uint32_t header_crc32;
} agdb_header_t;

static SemaphoreHandle_t s_lock = NULL;

/* Active compiled tables in PSRAM */
static uint64_t *s_deny_hashes     = NULL;
static uint32_t  s_deny_count      = 0;
static uint32_t *s_deny_prefix_idx = NULL; /* length FILTER_PREFIX_BUCKETS + 1 */

static uint64_t *s_allow_hashes    = NULL;
static uint32_t  s_allow_count     = 0;

/* Dynamic user rules (sorted in PSRAM) */
static uint64_t *s_user_deny       = NULL;
static uint32_t  s_user_deny_cnt   = 0;
static uint64_t *s_user_allow      = NULL;
static uint32_t  s_user_allow_cnt  = 0;

/* Built-in bypass defense & anti-adblock vendor hash tables */
static uint64_t s_canary_nxd[4];
static uint64_t s_canary_nodata[2];
static uint64_t s_doh_hosts[16];
static uint64_t s_anti_adblock[40];
static size_t   s_canary_nxd_cnt    = 0;
static size_t   s_canary_nodata_cnt = 0;
static size_t   s_doh_hosts_cnt     = 0;
static size_t   s_anti_adblock_cnt  = 0;

/* Runtime flags */
static volatile bool    s_enabled          = true;
static volatile int64_t s_paused_until_us  = 0;
static volatile bool    s_bypass_canary    = true;
static volatile bool    s_bypass_doh       = true;
static volatile int64_t s_last_updated_ep  = 0;
static volatile bool    s_flash_loaded     = false;

static void *psram_alloc(size_t size)
{
    void *p = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) {
        p = malloc(size);
    }
    return p;
}

static void *psram_calloc(size_t count, size_t size)
{
    void *p = heap_caps_calloc(count, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) {
        p = calloc(count, size);
    }
    return p;
}

static inline bool bsearch_u64_range(const uint64_t *arr, uint32_t lo, uint32_t hi, uint64_t key)
{
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        uint64_t v = arr[mid];
        if (v == key) {
            return true;
        }
        if (v < key) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return false;
}

static inline bool lookup_deny_compiled(uint64_t hash)
{
    if (!s_deny_hashes || s_deny_count == 0) {
        return false;
    }
    if (s_deny_prefix_idx) {
        uint32_t bucket = (uint32_t)(hash >> 48);
        return bsearch_u64_range(s_deny_hashes,
                                 s_deny_prefix_idx[bucket],
                                 s_deny_prefix_idx[bucket + 1],
                                 hash);
    }
    return bsearch_u64_range(s_deny_hashes, 0, s_deny_count, hash);
}

static inline bool lookup_u64_exact(const uint64_t *arr, uint32_t count, uint64_t hash)
{
    if (!arr || count == 0) {
        return false;
    }
    return bsearch_u64_range(arr, 0, count, hash);
}

static void build_prefix_index(const uint64_t *sorted, uint32_t count, uint32_t *idx_out)
{
    memset(idx_out, 0, (FILTER_PREFIX_BUCKETS + 1) * sizeof(uint32_t));
    for (uint32_t i = 0; i < count; i++) {
        uint32_t b = (uint32_t)(sorted[i] >> 48);
        idx_out[b + 1]++;
    }
    for (uint32_t b = 0; b < FILTER_PREFIX_BUCKETS; b++) {
        idx_out[b + 1] += idx_out[b];
    }
}

/**
 * 8-bit LSD Radix Sort for uint64_t arrays in PSRAM.
 * Runs O(n) (~60 ms for 250k hashes on ESP32-S3 @ 240 MHz).
 */
static esp_err_t radix_sort_u64(uint64_t *arr, size_t n)
{
    if (n <= 1) {
        return ESP_OK;
    }
    size_t need = n * sizeof(uint64_t);
    size_t avail = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (avail <= need + (512U * 1024U)) {
        return ESP_ERR_NO_MEM;
    }
    uint64_t *tmp = (uint64_t *)psram_alloc(need);
    if (!tmp) {
        return ESP_ERR_NO_MEM;
    }

    uint32_t counts[256];
    uint64_t *src = arr;
    uint64_t *dst = tmp;

    for (unsigned shift = 0; shift < 64; shift += 8) {
        memset(counts, 0, sizeof(counts));
        bool already_sorted = true;
        uint64_t prev = src[0];
        for (size_t i = 0; i < n; i++) {
            uint64_t v = src[i];
            if (v < prev) {
                already_sorted = false;
            }
            prev = v;
            counts[(v >> shift) & 0xFFU]++;
        }
        if (already_sorted && shift == 0) {
            break;
        }
        uint32_t sum = 0;
        for (unsigned b = 0; b < 256; b++) {
            uint32_t c = counts[b];
            counts[b] = sum;
            sum += c;
        }
        for (size_t i = 0; i < n; i++) {
            uint64_t v = src[i];
            uint32_t pos = counts[(v >> shift) & 0xFFU]++;
            dst[pos] = v;
        }
        uint64_t *swap = src;
        src = dst;
        dst = swap;
    }

    if (src != arr) {
        memcpy(arr, src, n * sizeof(uint64_t));
    }
    free(tmp);
    return ESP_OK;
}

static size_t dedup_sorted_u64(uint64_t *arr, size_t n)
{
    if (n <= 1) {
        return n;
    }
    size_t w = 1;
    for (size_t r = 1; r < n; r++) {
        if (arr[r] != arr[w - 1]) {
            arr[w++] = arr[r];
        }
    }
    return w;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void init_builtin_bypass_tables(void)
{
    static const char *const k_canary_nxd[] = {
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    };
    static const char *const k_canary_nodata[] = {
        "_dns.resolver.arpa",
    };
    static const char *const k_doh_hosts[] = {
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "chrome.cloudflare-dns.com",
        "dns.quad9.net",
        "dns9.quad9.net",
        "doh.opendns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "dns.adguard-dns.com",
        "dns.adguard.com",
        "doh.dns.sb",
        "one.one.one.one",
    };

    s_canary_nxd_cnt = sizeof(k_canary_nxd) / sizeof(k_canary_nxd[0]);
    for (size_t i = 0; i < s_canary_nxd_cnt; i++) {
        s_canary_nxd[i] = xxhash64_domain_lower(k_canary_nxd[i], strlen(k_canary_nxd[i]));
    }

    s_canary_nodata_cnt = sizeof(k_canary_nodata) / sizeof(k_canary_nodata[0]);
    for (size_t i = 0; i < s_canary_nodata_cnt; i++) {
        s_canary_nodata[i] = xxhash64_domain_lower(k_canary_nodata[i], strlen(k_canary_nodata[i]));
    }

    s_doh_hosts_cnt = sizeof(k_doh_hosts) / sizeof(k_doh_hosts[0]);
    for (size_t i = 0; i < s_doh_hosts_cnt; i++) {
        s_doh_hosts[i] = xxhash64_domain_lower(k_doh_hosts[i], strlen(k_doh_hosts[i]));
    }

    static const char *const k_anti_adblock[] = {
        /* Anti-adblock / paywall nag scripts (safe vendor domains) */
        "fundingchoicesmessages.google.com",
        "getadmiral.com",
        "admiral.mgr.consensu.org",
        "succeedscene.com",
        "functionalclam.com",
        "blockadblock.com",
        "detectadblock.com",
        "addefend.com",
        "pagefair.com",
        "pagefair.net",
        "instartlogic.com",
        "adblockdetector.com",
        "adblockdetection.com",
        "fuckadblock.com",
        "adshir.com",
        "adshir.net",
        /* High-value ad/tracking endpoints, including ones with list exceptions
         * or missing from the current list union. Curated at the DNS level and
         * still overridable by explicit user allowlist entries. */
        "googleadservices.com",
        "googletagservices.com",
        "twitchadvertising.tv",
        "huluads.com",
        "redditads.com",
        "tanx.com",
        "ads.tencent.com",
        "ads.weibo.com",
        "cryptoloot.pro",
        "ads.ironsource.mobi",
        "omtrdc.net",
        /* Smart-TV / streaming ad endpoints not consistently present in lists */
        "ngfts.lge.com",
        "scfs.vizio.com",
        "huluads.info",
        "adsterra.com",
        "ads.youtube.com",
        "rubiconproject.com",
        "imasdk.googleapis.com",
    };
    s_anti_adblock_cnt = sizeof(k_anti_adblock) / sizeof(k_anti_adblock[0]);
    for (size_t i = 0; i < s_anti_adblock_cnt; i++) {
        s_anti_adblock[i] = xxhash64_domain_lower(k_anti_adblock[i], strlen(k_anti_adblock[i]));
    }
    qsort(s_anti_adblock, s_anti_adblock_cnt, sizeof(uint64_t), cmp_u64);
}

esp_err_t filter_engine_init(void)
{
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
        if (!s_lock) {
            return ESP_ERR_NO_MEM;
        }
    }
    init_builtin_bypass_tables();

    if (!s_user_deny) {
        s_user_deny = (uint64_t *)psram_calloc(FILTER_MAX_USER_RULES, sizeof(uint64_t));
    }
    if (!s_user_allow) {
        s_user_allow = (uint64_t *)psram_calloc(FILTER_MAX_USER_RULES, sizeof(uint64_t));
    }
    if (!s_deny_prefix_idx) {
        s_deny_prefix_idx = (uint32_t *)psram_calloc(FILTER_PREFIX_BUCKETS + 1, sizeof(uint32_t));
    }
    if (!s_user_deny || !s_user_allow || !s_deny_prefix_idx) {
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG, "Filter engine initialized (%u canary NXD, %u canary NODATA, %u DoH hosts)",
             (unsigned)s_canary_nxd_cnt, (unsigned)s_canary_nodata_cnt, (unsigned)s_doh_hosts_cnt);
    return ESP_OK;
}

void filter_engine_set_enabled(bool enabled)
{
    s_enabled = enabled;
    if (enabled) {
        s_paused_until_us = 0;
    }
}

bool filter_engine_is_enabled(void)
{
    if (!s_enabled) {
        return false;
    }
    int64_t pu = s_paused_until_us;
    if (pu > 0) {
        if (esp_timer_get_time() < pu) {
            return false;
        }
        s_paused_until_us = 0;
    }
    return true;
}

void filter_engine_pause_seconds(uint32_t seconds)
{
    if (seconds == 0) {
        s_paused_until_us = 0;
        s_enabled = true;
    } else {
        s_enabled = true;
        s_paused_until_us = esp_timer_get_time() + ((int64_t)seconds * 1000000LL);
    }
}

int64_t filter_engine_get_pause_remaining_sec(void)
{
    int64_t pu = s_paused_until_us;
    if (pu <= 0) {
        return 0;
    }
    int64_t rem = (pu - esp_timer_get_time()) / 1000000LL;
    return rem > 0 ? rem : 0;
}

void filter_engine_set_bypass_flags(bool block_canary, bool block_doh_domains)
{
    s_bypass_canary = block_canary;
    s_bypass_doh    = block_doh_domains;
}

/** Walk domain suffixes checking a hash predicate (exact match + parent domains). */
static filter_verdict_t evaluate_locked(const char *domain, size_t len, bool check_bypass)
{
    while (len > 0 && domain[len - 1] == '.') {
        len--;
    }
    if (len == 0 || len > 253) {
        return FILTER_ALLOWED;
    }

    uint64_t hashes[128];
    size_t hcnt = 0;
    const char *p = domain;
    const char *end = domain + len;

    while (p < end && hcnt < 128) {
        size_t slen = (size_t)(end - p);
        hashes[hcnt++] = xxhash64_domain_lower(p, slen);
        const char *dot = (const char *)memchr(p, '.', slen);
        if (!dot) {
            break;
        }
        p = dot + 1;
        /* Stop before checking bare TLD alone for adlists (still keep for exact canary if needed). */
    }

    if (check_bypass) {
        if (s_bypass_canary && hcnt > 0) {
            for (size_t i = 0; i < s_canary_nxd_cnt; i++) {
                if (hashes[0] == s_canary_nxd[i]) {
                    return FILTER_CANARY_NXDOMAIN;
                }
            }
            for (size_t i = 0; i < s_canary_nodata_cnt; i++) {
                if (hashes[0] == s_canary_nodata[i]) {
                    return FILTER_CANARY_NODATA;
                }
            }
        }
        if (s_bypass_doh && hcnt > 0) {
            for (size_t i = 0; i < hcnt; i++) {
                for (size_t j = 0; j < s_doh_hosts_cnt; j++) {
                    if (hashes[i] == s_doh_hosts[j]) {
                        return FILTER_BLOCKED_BYPASS;
                    }
                }
            }
        }
    }

    /* Do not match single-label TLDs against allow/deny lists. */
    size_t check_cnt = (hcnt > 1) ? (hcnt - 1) : hcnt;

    /* Pass 1: User Allowlist (highest priority) */
    for (size_t i = 0; i < check_cnt; i++) {
        if (lookup_u64_exact(s_user_allow, s_user_allow_cnt, hashes[i])) {
            return FILTER_ALLOWED;
        }
    }

    /* Pass 2: User Denylist */
    for (size_t i = 0; i < check_cnt; i++) {
        if (lookup_u64_exact(s_user_deny, s_user_deny_cnt, hashes[i])) {
            return FILTER_BLOCKED_USER;
        }
    }

    /* Pass 2.5: Built-in anti-adblock vendor domains (overridable by User Allowlist) */
    for (size_t i = 0; i < check_cnt; i++) {
        if (lookup_u64_exact(s_anti_adblock, s_anti_adblock_cnt, hashes[i])) {
            return FILTER_BLOCKED;
        }
    }

    /* Pass 3: Compiled Allowlist (@@||allow^ overrides ||deny^) */
    for (size_t i = 0; i < check_cnt; i++) {
        if (lookup_u64_exact(s_allow_hashes, s_allow_count, hashes[i])) {
            return FILTER_ALLOWED;
        }
    }

    /* Pass 4: Compiled Denylist (16-bit prefix narrowed binary search) */
    for (size_t i = 0; i < check_cnt; i++) {
        if (lookup_deny_compiled(hashes[i])) {
            return FILTER_BLOCKED;
        }
    }

    return FILTER_ALLOWED;
}

filter_verdict_t filter_engine_check_domain(const char *domain, size_t len)
{
    if (!domain || !filter_engine_is_enabled()) {
        return FILTER_ALLOWED;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    filter_verdict_t v = evaluate_locked(domain, len, true);
    xSemaphoreGive(s_lock);
    return v;
}

filter_verdict_t filter_engine_check_cname(const char *cname, size_t len)
{
    if (!cname || !filter_engine_is_enabled()) {
        return FILTER_ALLOWED;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    filter_verdict_t v = evaluate_locked(cname, len, false);
    xSemaphoreGive(s_lock);
    return v;
}

bool filter_engine_domain_is_allowed_explicit(const char *domain, size_t len)
{
    if (!domain || len == 0) {
        return false;
    }
    while (len > 0 && domain[len - 1] == '.') {
        len--;
    }
    if (len == 0 || len > 253) {
        return false;
    }

    uint64_t hashes[128];
    size_t hcnt = 0;
    const char *p = domain;
    const char *end = domain + len;
    while (p < end && hcnt < 128) {
        size_t slen = (size_t)(end - p);
        hashes[hcnt++] = xxhash64_domain_lower(p, slen);
        const char *dot = (const char *)memchr(p, '.', slen);
        if (!dot) {
            break;
        }
        p = dot + 1;
    }
    size_t check_cnt = (hcnt > 1) ? (hcnt - 1) : hcnt;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool allowed = false;
    for (size_t i = 0; i < check_cnt && !allowed; i++) {
        if (lookup_u64_exact(s_user_allow, s_user_allow_cnt, hashes[i]) ||
            lookup_u64_exact(s_allow_hashes, s_allow_count, hashes[i])) {
            allowed = true;
        }
    }
    xSemaphoreGive(s_lock);
    return allowed;
}

static bool has_substr(const char *hay, size_t hay_len, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hay_len) {
        return false;
    }
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_valid_domain_char(char c)
{
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_';
}

static bool is_ip_literal(const char *s, size_t len)
{
    bool has_dot = false;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '.') {
            has_dot = true;
        } else if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return has_dot;
}

static bool normalize_and_validate_domain(const char *in, size_t len, char *out, size_t out_size)
{
    while (len > 0 && (in[0] == '.' || in[0] == ' ' || in[0] == '\t')) {
        in++;
        len--;
    }
    while (len > 0 && (in[len - 1] == '.' || in[len - 1] == ' ' || in[len - 1] == '\t')) {
        len--;
    }
    if (len < 3 || len > 253 || len + 1 > out_size) {
        return false;
    }

    bool has_dot = false;
    bool label_empty = true;
    size_t label_len = 0;
    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (!is_valid_domain_char(c)) {
            return false;
        }
        if (c == '.') {
            if (label_empty || label_len > 63) {
                return false;
            }
            has_dot = true;
            label_empty = true;
            label_len = 0;
        } else {
            label_empty = false;
            label_len++;
        }
        out[i] = (char)xxh_ascii_lower((uint8_t)c);
    }
    if (!has_dot || label_empty || label_len > 63) {
        return false;
    }
    out[len] = '\0';

    if (is_ip_literal(out, len)) {
        return false;
    }
    if (strcmp(out, "localhost") == 0 || strcmp(out, "localdomain") == 0) {
        return false;
    }
    return true;
}


static bool option_has_token(const char *opts, size_t olen, const char *tok)
{
    if (!opts || olen == 0 || !tok) {
        return false;
    }
    size_t tlen = strlen(tok);
    size_t pos = 0;
    while (pos < olen) {
        size_t start = pos;
        while (pos < olen && opts[pos] != ',') {
            pos++;
        }
        size_t len = pos - start;
        size_t key_len = 0;
        while (key_len < len && opts[start + key_len] != '=') {
            key_len++;
        }
        if (key_len == tlen && memcmp(opts + start, tok, tlen) == 0) {
            return true;
        }
        if (pos < olen) {
            pos++; /* skip comma */
        }
    }
    return false;
}

static bool options_only_important(const char *opts, size_t olen)
{
    if (!opts || olen == 0) {
        return false;
    }
    size_t pos = 0;
    while (pos < olen) {
        size_t start = pos;
        while (pos < olen && opts[pos] != ',') {
            pos++;
        }
        size_t len = pos - start;
        if (len != 9 || memcmp(opts + start, "important", 9) != 0) {
            return false;
        }
        if (pos < olen) {
            pos++;
        }
    }
    return true;
}

typedef struct {
    const char *domain;
    size_t domain_len;
    const char *options;
    size_t options_len;
    bool is_allow;
} adblock_rule_syntax_t;

static bool parse_adblock_pipe_syntax(const char *line, size_t len, adblock_rule_syntax_t *out)
{
    if (!line || len < 3 || !out) {
        return false;
    }
    const char *end = line + len;
    bool is_allow = (len >= 4 && line[0] == '@' && line[1] == '@');
    const char *p = is_allow ? line + 2 : line;
    if (p >= end || *p != '|') {
        return false;
    }
    bool double_pipe = (p + 1 < end && p[1] == '|');
    if (is_allow) {
        p += double_pipe ? 2 : 1;
    } else {
        if (!double_pipe) {
            return false; /* single-pipe deny is a prefix pattern we do not support */
        }
        p += 2;
    }
    if (p >= end) {
        return false;
    }
    const char *dom = p;
    const char *sep = dom;
    while (sep < end && *sep != '^' && *sep != '$' && *sep != '/' && *sep != '*') {
        sep++;
    }
    if (sep < end && (*sep == '/' || *sep == '*')) {
        return false;
    }
    const char *opts = NULL;
    size_t opt_len = 0;
    if (sep < end && *sep == '^') {
        const char *q = sep + 1;
        if (q < end && *q == '|') {
            q++; /* optional trailing anchor, e.g. @@||domain^| */
        }
        if (q < end) {
            if (*q != '$') {
                return false;
            }
            opts = q + 1;
            opt_len = (size_t)(end - opts);
        }
    } else if (sep < end && *sep == '$') {
        opts = sep + 1;
        opt_len = (size_t)(end - opts);
    }
    out->domain = dom;
    out->domain_len = (size_t)(sep - dom);
    out->options = opts;
    out->options_len = opt_len;
    out->is_allow = is_allow;
    return true;
}

filter_rule_type_t filter_parse_line(const char *line, char *out_domain, size_t out_size)
{
    if (!line || !out_domain || out_size < 4) {
        return FILTER_RULE_NONE;
    }

    /* Skip UTF-8 BOM if present, then leading whitespace */
    size_t len = strlen(line);
    if (len >= 3 && (unsigned char)line[0] == 0xEF &&
        (unsigned char)line[1] == 0xBB && (unsigned char)line[2] == 0xBF) {
        line += 3;
        len -= 3;
    }
    while (len > 0 && (*line == ' ' || *line == '\t')) {
        line++;
        len--;
    }
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n' ||
                       line[len - 1] == ' '  || line[len - 1] == '\t')) {
        len--;
    }
    if (len < 3) {
        return FILTER_RULE_NONE;
    }

    /* Skip comments, metadata, cosmetic rules, and regex rules */
    if (line[0] == '!' || line[0] == '#' || line[0] == '[' || line[0] == '/') {
        return FILTER_RULE_NONE;
    }

    /* Adblock syntax: @@||domain^ (allow), @@|domain^| (allow), ||domain^ (deny) */
    if (line[0] == '@' || line[0] == '|') {
        adblock_rule_syntax_t syn;
        if (!parse_adblock_pipe_syntax(line, len, &syn)) {
            return FILTER_RULE_NONE;
        }
        if (syn.options && syn.options_len > 0 &&
            !options_only_important(syn.options, syn.options_len)) {
            /* Skip unsupported modifiers ($badfilter, $denyallow, $client=, etc.). */
            return FILTER_RULE_NONE;
        }
        if (normalize_and_validate_domain(syn.domain, syn.domain_len, out_domain, out_size)) {
            return syn.is_allow ? FILTER_RULE_ALLOW : FILTER_RULE_DENY;
        }
        return FILTER_RULE_NONE;
    }

    /* Reject browser cosmetic/selector or wildcard lines */
    if (has_substr(line, len, "##") || has_substr(line, len, "#@#") ||
        has_substr(line, len, "#$#") || memchr(line, '*', len) ||
        memchr(line, '/', len)) {
        return FILTER_RULE_NONE;
    }

    /* Check hosts file format: 0.0.0.0 domain.com [ #comment ] */
    const char *tok = line;
    const char *end = line + len;
    if (len >= 8 && strncmp(tok, "0.0.0.0", 7) == 0 && (tok[7] == ' ' || tok[7] == '\t')) {
        tok += 8;
    } else if (len >= 10 && strncmp(tok, "127.0.0.1", 9) == 0 && (tok[9] == ' ' || tok[9] == '\t')) {
        tok += 10;
    } else if (len >= 5 && strncmp(tok, "::1", 3) == 0 && (tok[3] == ' ' || tok[3] == '\t')) {
        tok += 4;
    } else if (len >= 3 && strncmp(tok, "::", 2) == 0 && (tok[2] == ' ' || tok[2] == '\t')) {
        tok += 2;
    } else {
        /* Plain bare domain list (strip inline comment if present) */
        const char *dom_end = tok;
        while (dom_end < end && *dom_end != ' ' && *dom_end != '\t' && *dom_end != '#') {
            dom_end++;
        }
        if (normalize_and_validate_domain(tok, (size_t)(dom_end - tok), out_domain, out_size)) {
            return FILTER_RULE_DENY;
        }
        return FILTER_RULE_NONE;
    }

    while (tok < end && (*tok == ' ' || *tok == '\t')) {
        tok++;
    }
    const char *dom_end = tok;
    while (dom_end < end && *dom_end != ' ' && *dom_end != '\t' && *dom_end != '#') {
        dom_end++;
    }
    if (normalize_and_validate_domain(tok, (size_t)(dom_end - tok), out_domain, out_size)) {
        return FILTER_RULE_DENY;
    }
    return FILTER_RULE_NONE;
}

/* Parse a $badfilter rule so the matching base rule can be removed before commit.
 * Supports deny/allow pipe syntax and plain-domain rules. */
bool filter_parse_badfilter(const char *line, char *out_domain, size_t out_size, bool *out_is_allow)
{
    if (!line || !out_domain || out_size < 4 || !out_is_allow) {
        return false;
    }
    size_t len = strlen(line);
    if (len >= 3 && (unsigned char)line[0] == 0xEF &&
        (unsigned char)line[1] == 0xBB && (unsigned char)line[2] == 0xBF) {
        line += 3;
        len -= 3;
    }
    while (len > 0 && (*line == ' ' || *line == '\t')) {
        line++;
        len--;
    }
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n' ||
                       line[len - 1] == ' '  || line[len - 1] == '\t')) {
        len--;
    }
    if (len < 4 || line[0] == '!' || line[0] == '#') {
        return false;
    }
    const char *end = line + len;
    const char *dom = NULL;
    size_t dom_len = 0;
    const char *opts = NULL;
    size_t opt_len = 0;
    bool is_allow = false;

    if (line[0] == '@' || line[0] == '|') {
        adblock_rule_syntax_t syn;
        if (!parse_adblock_pipe_syntax(line, len, &syn)) {
            return false;
        }
        if (!syn.options) {
            return false;
        }
        dom = syn.domain;
        dom_len = syn.domain_len;
        opts = syn.options;
        opt_len = syn.options_len;
        is_allow = syn.is_allow;
    } else {
        const char *dollar = (const char *)memchr(line, '$', len);
        if (!dollar || dollar == line || dollar + 1 >= end) {
            return false;
        }
        dom = line;
        dom_len = (size_t)(dollar - line);
        if (memchr(dom, '/', dom_len) || memchr(dom, '*', dom_len)) {
            return false;
        }
        opts = dollar + 1;
        opt_len = (size_t)(end - opts);
        is_allow = false;
    }
    if (!option_has_token(opts, opt_len, "badfilter")) {
        return false;
    }
    if (!normalize_and_validate_domain(dom, dom_len, out_domain, out_size)) {
        return false;
    }
    *out_is_allow = is_allow;
    return true;
}

static void heapsort_sift_u64(uint64_t *arr, size_t root, size_t end)
{
    while (root * 2 + 1 < end) {
        size_t child = root * 2 + 1;
        if (child + 1 < end && arr[child] < arr[child + 1]) {
            child++;
        }
        if (arr[root] >= arr[child]) {
            return;
        }
        uint64_t tmp = arr[root];
        arr[root] = arr[child];
        arr[child] = tmp;
        root = child;
    }
}

/* In-place heapsort with periodic yields: safe fallback when PSRAM is too
 * fragmented for radix sort's temporary buffer, and avoids starving IDLE/TWDT. */
static void heapsort_u64(uint64_t *arr, size_t n)
{
    if (n <= 1) {
        return;
    }
    for (size_t start = n / 2; start > 0; ) {
        start--;
        heapsort_sift_u64(arr, start, n);
        if ((start & 0x0FFFU) == 0) {
            taskYIELD();
        }
    }
    for (size_t end = n; end > 1; ) {
        end--;
        uint64_t tmp = arr[0];
        arr[0] = arr[end];
        arr[end] = tmp;
        heapsort_sift_u64(arr, 0, end);
        if ((end & 0x0FFFU) == 0) {
            taskYIELD();
        }
    }
}

size_t filter_engine_sort_dedup_u64(uint64_t *arr, size_t n)
{
    if (!arr || n <= 1) {
        return n ? n : 0;
    }
    bool sorted = true;
    for (size_t i = 1; i < n; i++) {
        if (arr[i] < arr[i - 1]) {
            sorted = false;
            break;
        }
    }
    if (!sorted) {
        if (radix_sort_u64(arr, n) != ESP_OK) {
            heapsort_u64(arr, n);
        }
    }
    return dedup_sorted_u64(arr, n);
}

esp_err_t filter_engine_commit_staging(uint64_t **deny_buf_ptr, size_t deny_len,
                                       uint64_t **allow_buf_ptr, size_t allow_len,
                                       int64_t epoch_sec)
{
    int64_t t0 = esp_timer_get_time();

    uint64_t *deny_buf  = deny_buf_ptr ? *deny_buf_ptr : NULL;
    uint64_t *allow_buf = allow_buf_ptr ? *allow_buf_ptr : NULL;

    if (deny_len > FILTER_MAX_DENY_HASHES || allow_len > FILTER_MAX_ALLOW_HASHES ||
        (deny_len > 0 && !deny_buf) || (allow_len > 0 && !allow_buf)) {
        ESP_LOGE(TAG, "Refusing commit with invalid sizes (deny=%u allow=%u)",
                 (unsigned)deny_len, (unsigned)allow_len);
        return ESP_ERR_INVALID_SIZE;
    }

    if (deny_buf && deny_len > 1) {
        deny_len = filter_engine_sort_dedup_u64(deny_buf, deny_len);
    }
    if (allow_buf && allow_len > 1) {
        allow_len = filter_engine_sort_dedup_u64(allow_buf, allow_len);
    }

    /* Shrink staging buffers in-place (zero duplicate copy) before taking ownership. */
    uint64_t *new_deny = NULL;
    if (deny_buf && deny_len > 0) {
        uint64_t *shrunk = (uint64_t *)heap_caps_realloc(
            deny_buf, deny_len * sizeof(uint64_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        new_deny = shrunk ? shrunk : deny_buf;
    } else if (deny_buf) {
        free(deny_buf);
    }
    if (deny_buf_ptr) {
        *deny_buf_ptr = NULL;
    }

    uint64_t *new_allow = NULL;
    if (allow_buf && allow_len > 0) {
        uint64_t *shrunk = (uint64_t *)heap_caps_realloc(
            allow_buf, allow_len * sizeof(uint64_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        new_allow = shrunk ? shrunk : allow_buf;
    } else if (allow_buf) {
        free(allow_buf);
    }
    if (allow_buf_ptr) {
        *allow_buf_ptr = NULL;
    }

    /* If the compiled list is byte-identical, keep current tables and skip Flash erase/write. */
    bool unchanged = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_deny_count == deny_len && s_allow_count == allow_len &&
        (deny_len == 0 || (s_deny_hashes &&
                           memcmp(s_deny_hashes, new_deny, deny_len * sizeof(uint64_t)) == 0)) &&
        (allow_len == 0 || (s_allow_hashes &&
                            memcmp(s_allow_hashes, new_allow, allow_len * sizeof(uint64_t)) == 0))) {
        unchanged = true;
        s_last_updated_ep = epoch_sec;
    }
    xSemaphoreGive(s_lock);
    if (unchanged) {
        free(new_deny);
        free(new_allow);
        ESP_LOGI(TAG, "Filter DB unchanged (%u deny, %u allow); skipping Flash write",
                 (unsigned)deny_len, (unsigned)allow_len);
        return ESP_OK;
    }

    /* Atomic pointer swap & in-place prefix index rebuild (zero heap allocations). */
    xSemaphoreTake(s_lock, portMAX_DELAY);
    uint64_t *old_deny  = s_deny_hashes;
    uint64_t *old_allow = s_allow_hashes;

    s_deny_hashes     = new_deny;
    s_deny_count      = (uint32_t)deny_len;
    s_allow_hashes    = new_allow;
    s_allow_count     = (uint32_t)allow_len;
    s_last_updated_ep = epoch_sec;

    if (s_deny_prefix_idx) {
        if (new_deny && deny_len > 0) {
            build_prefix_index(new_deny, (uint32_t)deny_len, s_deny_prefix_idx);
        } else {
            memset(s_deny_prefix_idx, 0, (FILTER_PREFIX_BUCKETS + 1) * sizeof(uint32_t));
        }
    }
    xSemaphoreGive(s_lock);

    free(old_deny);
    free(old_allow);

    int64_t dt_ms = (esp_timer_get_time() - t0) / 1000LL;
    ESP_LOGI(TAG, "Committed filter DB (zero-copy): %u deny, %u allow (%lld ms, free PSRAM %u KB)",
             (unsigned)deny_len, (unsigned)allow_len, (long long)dt_ms,
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));

    return filter_engine_save_flash();
}

esp_err_t filter_engine_save_flash(void)
{
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, 0x40, "filter_db");
    if (!part) {
        ESP_LOGE(TAG, "Partition 'filter_db' not found");
        return ESP_ERR_NOT_FOUND;
    }

    /*
     * Snapshot pointers/counts under s_lock, then release s_lock during Flash I/O.
     * Only the single-threaded list_updater mutates s_deny_hashes/s_allow_hashes,
     * so releasing s_lock keeps DNS queries completely non-blocking and lets us
     * yield between 64 KB erase/write chunks so TWDT never fires.
     */
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const uint64_t *deny_ptr  = s_deny_hashes;
    const uint64_t *allow_ptr = s_allow_hashes;
    uint32_t deny_cnt         = s_deny_count;
    uint32_t allow_cnt        = s_allow_count;
    int64_t  upd_ep           = s_last_updated_ep;
    xSemaphoreGive(s_lock);

    size_t deny_bytes  = (size_t)deny_cnt * sizeof(uint64_t);
    size_t allow_bytes = (size_t)allow_cnt * sizeof(uint64_t);
    size_t total_bytes = sizeof(agdb_header_t) + deny_bytes + allow_bytes;

    if (total_bytes > part->size) {
        ESP_LOGE(TAG, "Filter DB (%u B) exceeds partition (%u B)",
                 (unsigned)total_bytes, (unsigned)part->size);
        return ESP_ERR_INVALID_SIZE;
    }

    uint32_t data_crc = 0;
    if (deny_bytes > 0) {
        data_crc = esp_rom_crc32_le(data_crc, (const uint8_t *)deny_ptr, deny_bytes);
    }
    if (allow_bytes > 0) {
        data_crc = esp_rom_crc32_le(data_crc, (const uint8_t *)allow_ptr, allow_bytes);
    }

    agdb_header_t hdr = {
        .magic         = AGDB_MAGIC,
        .version       = AGDB_VERSION,
        .deny_count    = deny_cnt,
        .allow_count   = allow_cnt,
        .updated_epoch = upd_ep,
        .data_crc32    = data_crc,
        .header_crc32  = 0,
    };
    hdr.header_crc32 = esp_rom_crc32_le(0, (const uint8_t *)&hdr,
                                        offsetof(agdb_header_t, header_crc32));

    /* Erase in 64 KB chunks with brief yields so IDLE/TWDT never starves */
    const size_t k_chunk = 64U * 1024U;
    size_t erase_size = (total_bytes + 0xFFFU) & ~0xFFFU;
    esp_err_t err = ESP_OK;
    for (size_t off = 0; off < erase_size && err == ESP_OK; off += k_chunk) {
        size_t len = (erase_size - off > k_chunk) ? k_chunk : (erase_size - off);
        err = esp_partition_erase_range(part, off, len);
        vTaskDelay(pdMS_TO_TICKS(15));
    }

    /* Write deny payload in 64 KB chunks */
    for (size_t off = 0; off < deny_bytes && err == ESP_OK; off += k_chunk) {
        size_t len = (deny_bytes - off > k_chunk) ? k_chunk : (deny_bytes - off);
        err = esp_partition_write(part, sizeof(hdr) + off,
                                  ((const uint8_t *)deny_ptr) + off, len);
        vTaskDelay(pdMS_TO_TICKS(10));
    }

    /* Write allow payload in 64 KB chunks */
    for (size_t off = 0; off < allow_bytes && err == ESP_OK; off += k_chunk) {
        size_t len = (allow_bytes - off > k_chunk) ? k_chunk : (allow_bytes - off);
        err = esp_partition_write(part, sizeof(hdr) + deny_bytes + off,
                                  ((const uint8_t *)allow_ptr) + off, len);
        vTaskDelay(pdMS_TO_TICKS(10));
    }

    /* Commit header LAST so power loss mid-write never leaves a half-written DB valid */
    if (err == ESP_OK) {
        err = esp_partition_write(part, 0, &hdr, sizeof(hdr));
    }

    if (err == ESP_OK) {
        s_flash_loaded = true;
        ESP_LOGI(TAG, "Saved AGDB snapshot (%u KB, CRC=0x%08lx)",
                 (unsigned)(total_bytes / 1024), (unsigned long)data_crc);
    } else {
        ESP_LOGE(TAG, "Failed saving AGDB snapshot: %s", esp_err_to_name(err));
    }
    return err;
}

esp_err_t filter_engine_load_flash(void)
{
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, 0x40, "filter_db");
    if (!part) {
        return ESP_ERR_NOT_FOUND;
    }

    agdb_header_t hdr;
    esp_err_t err = esp_partition_read(part, 0, &hdr, sizeof(hdr));
    if (err != ESP_OK) {
        return err;
    }

    if (hdr.magic != AGDB_MAGIC || hdr.version != AGDB_VERSION) {
        ESP_LOGI(TAG, "No valid AGDB snapshot in Flash yet");
        return ESP_ERR_NOT_FOUND;
    }

    uint32_t expected_hcrc = esp_rom_crc32_le(0, (const uint8_t *)&hdr,
                                              offsetof(agdb_header_t, header_crc32));
    if (hdr.header_crc32 != expected_hcrc) {
        ESP_LOGW(TAG, "AGDB header CRC mismatch");
        return ESP_ERR_INVALID_CRC;
    }

    if (hdr.deny_count > FILTER_MAX_DENY_HASHES ||
        hdr.allow_count > FILTER_MAX_ALLOW_HASHES) {
        ESP_LOGW(TAG, "AGDB snapshot count out of range");
        return ESP_ERR_INVALID_SIZE;
    }
    size_t deny_bytes  = (size_t)hdr.deny_count * sizeof(uint64_t);
    size_t allow_bytes = (size_t)hdr.allow_count * sizeof(uint64_t);
    if (sizeof(hdr) + deny_bytes + allow_bytes > part->size) {
        ESP_LOGW(TAG, "AGDB snapshot bounds invalid");
        return ESP_ERR_INVALID_SIZE;
    }

    uint64_t *new_deny  = deny_bytes ? (uint64_t *)psram_alloc(deny_bytes) : NULL;
    uint64_t *new_allow = allow_bytes ? (uint64_t *)psram_alloc(allow_bytes) : NULL;

    if ((deny_bytes && !new_deny) || (allow_bytes && !new_allow)) {
        free(new_deny);
        free(new_allow);
        return ESP_ERR_NO_MEM;
    }

    if (deny_bytes > 0) {
        err = esp_partition_read(part, sizeof(hdr), new_deny, deny_bytes);
    }
    if (err == ESP_OK && allow_bytes > 0) {
        err = esp_partition_read(part, sizeof(hdr) + deny_bytes, new_allow, allow_bytes);
    }
    if (err != ESP_OK) {
        free(new_deny);
        free(new_allow);
        return err;
    }

    uint32_t crc = 0;
    if (deny_bytes > 0) {
        crc = esp_rom_crc32_le(crc, (const uint8_t *)new_deny, deny_bytes);
    }
    if (allow_bytes > 0) {
        crc = esp_rom_crc32_le(crc, (const uint8_t *)new_allow, allow_bytes);
    }
    if (crc != hdr.data_crc32) {
        ESP_LOGW(TAG, "AGDB data CRC mismatch (got 0x%08lx, exp 0x%08lx)",
                 (unsigned long)crc, (unsigned long)hdr.data_crc32);
        free(new_deny);
        free(new_allow);
        return ESP_ERR_INVALID_CRC;
    }

    xSemaphoreTake(s_lock, portMAX_DELAY);
    free(s_deny_hashes);
    free(s_allow_hashes);
    s_deny_hashes     = new_deny;
    s_deny_count      = hdr.deny_count;
    s_allow_hashes    = new_allow;
    s_allow_count     = hdr.allow_count;
    s_last_updated_ep = hdr.updated_epoch;
    s_flash_loaded    = true;
    if (s_deny_prefix_idx) {
        if (new_deny && hdr.deny_count > 0) {
            build_prefix_index(new_deny, hdr.deny_count, s_deny_prefix_idx);
        } else {
            memset(s_deny_prefix_idx, 0, (FILTER_PREFIX_BUCKETS + 1) * sizeof(uint32_t));
        }
    }
    xSemaphoreGive(s_lock);

    ESP_LOGI(TAG, "Loaded AGDB snapshot: %u deny, %u allow",
             (unsigned)hdr.deny_count, (unsigned)hdr.allow_count);
    return ESP_OK;
}

static uint32_t parse_user_list_into(const char *text, uint64_t *out, uint32_t max_entries)
{
    if (!text || !out || max_entries == 0) {
        return 0;
    }
    uint32_t cnt = 0;
    char line[300];
    char dom[256];
    const char *p = text;

    while (*p && cnt < max_entries) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l >= sizeof(line)) {
            l = sizeof(line) - 1;
        }
        memcpy(line, p, l);
        line[l] = '\0';
        filter_rule_type_t rt = filter_parse_line(line, dom, sizeof(dom));
        if (rt != FILTER_RULE_NONE) {
            out[cnt++] = xxhash64_domain_lower(dom, strlen(dom));
        }
        if (!nl) {
            break;
        }
        p = nl + 1;
    }

    if (cnt > 1) {
        qsort(out, cnt, sizeof(uint64_t), cmp_u64);
        cnt = (uint32_t)dedup_sorted_u64(out, cnt);
    }
    return cnt;
}

esp_err_t filter_engine_reload_user_rules(const char *allow_text, const char *deny_text)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_user_allow_cnt = parse_user_list_into(allow_text, s_user_allow, FILTER_MAX_USER_RULES);
    s_user_deny_cnt  = parse_user_list_into(deny_text, s_user_deny, FILTER_MAX_USER_RULES);
    xSemaphoreGive(s_lock);
    ESP_LOGI(TAG, "Reloaded user rules: %u allow, %u deny",
             (unsigned)s_user_allow_cnt, (unsigned)s_user_deny_cnt);
    return ESP_OK;
}

static esp_err_t insert_sorted_user_hash(uint64_t *arr, uint32_t *cnt, uint64_t h)
{
    uint32_t n = *cnt;
    if (lookup_u64_exact(arr, n, h)) {
        return ESP_OK;
    }
    if (n >= FILTER_MAX_USER_RULES) {
        return ESP_ERR_NO_MEM;
    }
    uint32_t pos = n;
    while (pos > 0 && arr[pos - 1] > h) {
        arr[pos] = arr[pos - 1];
        pos--;
    }
    arr[pos] = h;
    *cnt = n + 1;
    return ESP_OK;
}

static void remove_sorted_user_hash(uint64_t *arr, uint32_t *cnt, uint64_t h)
{
    uint32_t n = *cnt;
    for (uint32_t i = 0; i < n; i++) {
        if (arr[i] == h) {
            memmove(&arr[i], &arr[i + 1], (n - i - 1) * sizeof(uint64_t));
            *cnt = n - 1;
            return;
        }
    }
}

esp_err_t filter_engine_add_user_rule(bool is_allow, const char *domain)
{
    char norm[256];
    if (!domain || !normalize_and_validate_domain(domain, strlen(domain), norm, sizeof(norm))) {
        return ESP_ERR_INVALID_ARG;
    }
    uint64_t h = xxhash64_domain_lower(norm, strlen(norm));
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t err;
    if (is_allow) {
        remove_sorted_user_hash(s_user_deny, &s_user_deny_cnt, h);
        err = insert_sorted_user_hash(s_user_allow, &s_user_allow_cnt, h);
    } else {
        remove_sorted_user_hash(s_user_allow, &s_user_allow_cnt, h);
        err = insert_sorted_user_hash(s_user_deny, &s_user_deny_cnt, h);
    }
    xSemaphoreGive(s_lock);
    return err;
}

esp_err_t filter_engine_remove_user_rule(bool is_allow, const char *domain)
{
    char norm[256];
    if (!domain || !normalize_and_validate_domain(domain, strlen(domain), norm, sizeof(norm))) {
        return ESP_ERR_INVALID_ARG;
    }
    uint64_t h = xxhash64_domain_lower(norm, strlen(norm));
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (is_allow) {
        remove_sorted_user_hash(s_user_allow, &s_user_allow_cnt, h);
    } else {
        remove_sorted_user_hash(s_user_deny, &s_user_deny_cnt, h);
    }
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

void filter_engine_get_stats(filter_stats_t *out)
{
    if (!out) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    out->deny_count         = s_deny_count;
    out->allow_count        = s_allow_count;
    out->user_deny_count    = s_user_deny_cnt;
    out->user_allow_count   = s_user_allow_cnt;
    out->enabled            = filter_engine_is_enabled();
    out->paused_until_us    = s_paused_until_us;
    out->bypass_canary      = s_bypass_canary;
    out->bypass_doh_domains = s_bypass_doh;
    out->last_updated_epoch = s_last_updated_ep;
    out->flash_loaded       = s_flash_loaded;
    xSemaphoreGive(s_lock);
}
