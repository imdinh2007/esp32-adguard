#include "dns_cache.h"

#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "xxhash64.h"

static const char *TAG = "dns_cache";

#define CACHE_HASH_SLOTS 2048U /* 2x capacity for <=0.5 load factor */
#define CACHE_IDX_EMPTY  (-1)
#define CACHE_IDX_TOMB   (-2)

typedef struct {
    bool     in_use;
    uint64_t domain_hash;
    uint64_t key_hash;
    uint16_t qtype;
    uint16_t pkt_len;
    int64_t  expire_us;
    int32_t  lru_prev;
    int32_t  lru_next;
    uint8_t  pkt[DNS_CACHE_MAX_RDATA];
} cache_entry_t;

static SemaphoreHandle_t s_lock   = NULL;
static cache_entry_t    *s_pool   = NULL;
static int32_t          *s_table  = NULL; /* open-addressed index table into s_pool */
static int32_t           s_head   = -1;   /* most recently used */
static int32_t           s_tail   = -1;   /* least recently used */
static uint32_t          s_used   = 0;

static inline uint64_t make_key(uint64_t domain_hash, uint16_t qtype)
{
    return domain_hash ^ ((uint64_t)qtype * 0x9E3779B97F4A7C15ULL);
}

static void lru_detach(int32_t idx)
{
    cache_entry_t *e = &s_pool[idx];
    if (e->lru_prev >= 0) {
        s_pool[e->lru_prev].lru_next = e->lru_next;
    } else if (s_head == idx) {
        s_head = e->lru_next;
    }
    if (e->lru_next >= 0) {
        s_pool[e->lru_next].lru_prev = e->lru_prev;
    } else if (s_tail == idx) {
        s_tail = e->lru_prev;
    }
    e->lru_prev = -1;
    e->lru_next = -1;
}

static void lru_push_front(int32_t idx)
{
    cache_entry_t *e = &s_pool[idx];
    e->lru_prev = -1;
    e->lru_next = s_head;
    if (s_head >= 0) {
        s_pool[s_head].lru_prev = idx;
    } else {
        s_tail = idx;
    }
    s_head = idx;
}

static int32_t hash_find_slot(uint64_t key, uint16_t qtype, uint64_t domain_hash)
{
    uint32_t mask = CACHE_HASH_SLOTS - 1U;
    uint32_t pos = (uint32_t)key & mask;
    for (uint32_t i = 0; i < CACHE_HASH_SLOTS; i++) {
        int32_t idx = s_table[pos];
        if (idx == CACHE_IDX_EMPTY) {
            return -1;
        }
        if (idx >= 0) {
            const cache_entry_t *e = &s_pool[idx];
            if (e->in_use && e->key_hash == key && e->qtype == qtype && e->domain_hash == domain_hash) {
                return (int32_t)pos;
            }
        }
        pos = (pos + 1U) & mask;
    }
    return -1;
}

static void hash_insert(uint64_t key, int32_t pool_idx)
{
    uint32_t mask = CACHE_HASH_SLOTS - 1U;
    uint32_t pos = (uint32_t)key & mask;
    for (uint32_t i = 0; i < CACHE_HASH_SLOTS; i++) {
        int32_t idx = s_table[pos];
        if (idx == CACHE_IDX_EMPTY || idx == CACHE_IDX_TOMB) {
            s_table[pos] = pool_idx;
            return;
        }
        pos = (pos + 1U) & mask;
    }
}

static void hash_remove_idx(uint64_t key, int32_t pool_idx)
{
    uint32_t mask = CACHE_HASH_SLOTS - 1U;
    uint32_t pos = (uint32_t)key & mask;
    for (uint32_t i = 0; i < CACHE_HASH_SLOTS; i++) {
        int32_t idx = s_table[pos];
        if (idx == CACHE_IDX_EMPTY) {
            return;
        }
        if (idx == pool_idx) {
            s_table[pos] = CACHE_IDX_TOMB;
            return;
        }
        pos = (pos + 1U) & mask;
    }
}

static void hash_rebuild(void)
{
    for (uint32_t i = 0; i < CACHE_HASH_SLOTS; i++) {
        s_table[i] = CACHE_IDX_EMPTY;
    }
    for (int32_t i = 0; i < DNS_CACHE_CAPACITY; i++) {
        if (s_pool[i].in_use) {
            hash_insert(s_pool[i].key_hash, i);
        }
    }
}

esp_err_t dns_cache_init(void)
{
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
        if (!s_lock) {
            return ESP_ERR_NO_MEM;
        }
    }

    s_pool = (cache_entry_t *)heap_caps_calloc(
        DNS_CACHE_CAPACITY, sizeof(cache_entry_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_table = (int32_t *)heap_caps_malloc(
        CACHE_HASH_SLOTS * sizeof(int32_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_pool || !s_table) {
        free(s_pool);
        free(s_table);
        s_pool = NULL;
        s_table = NULL;
        return ESP_ERR_NO_MEM;
    }

    for (uint32_t i = 0; i < CACHE_HASH_SLOTS; i++) {
        s_table[i] = CACHE_IDX_EMPTY;
    }
    s_head = -1;
    s_tail = -1;
    s_used = 0;

    ESP_LOGI(TAG, "DNS LRU cache ready: %u entries (%u KB PSRAM)",
             (unsigned)DNS_CACHE_CAPACITY,
             (unsigned)((DNS_CACHE_CAPACITY * sizeof(cache_entry_t) +
                         CACHE_HASH_SLOTS * sizeof(int32_t)) / 1024));
    return ESP_OK;
}

bool dns_cache_get(const char *qname, size_t qname_len, uint16_t qtype,
                   uint16_t txid, uint8_t *out_pkt, size_t out_cap, size_t *out_len)
{
    if (!s_pool || !qname || !out_pkt || !out_len) {
        return false;
    }

    uint64_t dh = xxhash64_domain_lower(qname, qname_len);
    uint64_t key = make_key(dh, qtype);
    int64_t now = esp_timer_get_time();

    xSemaphoreTake(s_lock, portMAX_DELAY);
    int32_t slot = hash_find_slot(key, qtype, dh);
    if (slot < 0) {
        xSemaphoreGive(s_lock);
        return false;
    }

    int32_t idx = s_table[slot];
    cache_entry_t *e = &s_pool[idx];
    if (now >= e->expire_us || e->pkt_len > out_cap) {
        if (now >= e->expire_us) {
            lru_detach(idx);
            e->in_use = false;
            s_table[slot] = CACHE_IDX_TOMB;
            if (s_used > 0) {
                s_used--;
            }
        }
        xSemaphoreGive(s_lock);
        return false;
    }

    memcpy(out_pkt, e->pkt, e->pkt_len);
    out_pkt[0] = (uint8_t)(txid >> 8);
    out_pkt[1] = (uint8_t)(txid & 0xFFU);
    *out_len = e->pkt_len;

    if (s_head != idx) {
        lru_detach(idx);
        lru_push_front(idx);
    }
    xSemaphoreGive(s_lock);
    return true;
}

void dns_cache_put(const char *qname, size_t qname_len, uint16_t qtype,
                   const uint8_t *pkt, size_t pkt_len, uint32_t ttl_sec)
{
    if (!s_pool || !qname || !pkt || pkt_len < 12 || pkt_len > DNS_CACHE_MAX_RDATA) {
        return;
    }

    uint64_t dh = xxhash64_domain_lower(qname, qname_len);
    uint64_t key = make_key(dh, qtype);
    int64_t expire_us = esp_timer_get_time() + ((int64_t)ttl_sec * 1000000LL);

    xSemaphoreTake(s_lock, portMAX_DELAY);

    static uint32_t s_ops_since_rebuild = 0;
    if (++s_ops_since_rebuild >= 1024) {
        hash_rebuild();
        s_ops_since_rebuild = 0;
    }

    int32_t slot = hash_find_slot(key, qtype, dh);
    int32_t idx;

    if (slot >= 0) {
        idx = s_table[slot];
        lru_detach(idx);
    } else if (s_used < DNS_CACHE_CAPACITY) {
        idx = -1;
        for (int32_t i = 0; i < DNS_CACHE_CAPACITY; i++) {
            if (!s_pool[i].in_use) {
                idx = i;
                break;
            }
        }
        if (idx < 0) {
            xSemaphoreGive(s_lock);
            return;
        }
        s_used++;
        hash_insert(key, idx);
    } else {
        /* Evict LRU tail */
        idx = s_tail;
        if (idx < 0) {
            xSemaphoreGive(s_lock);
            return;
        }
        lru_detach(idx);
        hash_remove_idx(s_pool[idx].key_hash, idx);
        hash_insert(key, idx);
    }

    cache_entry_t *e = &s_pool[idx];
    e->in_use      = true;
    e->domain_hash = dh;
    e->key_hash    = key;
    e->qtype       = qtype;
    e->pkt_len     = (uint16_t)pkt_len;
    e->expire_us   = expire_us;
    memcpy(e->pkt, pkt, pkt_len);
    lru_push_front(idx);

    xSemaphoreGive(s_lock);
}

void dns_cache_evict_domain(const char *domain, size_t domain_len)
{
    if (!s_pool || !domain) {
        return;
    }
    uint64_t dh = xxhash64_domain_lower(domain, domain_len);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int32_t i = 0; i < DNS_CACHE_CAPACITY; i++) {
        if (s_pool[i].in_use && s_pool[i].domain_hash == dh) {
            lru_detach(i);
            hash_remove_idx(s_pool[i].key_hash, i);
            s_pool[i].in_use = false;
            if (s_used > 0) {
                s_used--;
            }
        }
    }
    xSemaphoreGive(s_lock);
}

void dns_cache_flush(void)
{
    if (!s_pool) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int32_t i = 0; i < DNS_CACHE_CAPACITY; i++) {
        s_pool[i].in_use = false;
        s_pool[i].lru_prev = -1;
        s_pool[i].lru_next = -1;
    }
    for (uint32_t i = 0; i < CACHE_HASH_SLOTS; i++) {
        s_table[i] = CACHE_IDX_EMPTY;
    }
    s_head = -1;
    s_tail = -1;
    s_used = 0;
    xSemaphoreGive(s_lock);
}
