#include "pixelserv_tls.h"

#include <ctype.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "config_store.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/asn1.h"
#include "mbedtls/error.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

static const char *TAG = "pixelserv_tls";

#define CA_KEY_PATH        "/littlefs/ca_key.pem"
#define CA_CERT_PATH       "/littlefs/ca_cert.pem"
#define CA_SUBJECT_DN      "CN=ESP32-S3 AdGuard Local CA,O=ESP32-AdGuard"

#define CERT_CACHE_SLOTS   64
#define CERT_DER_MAX_LEN   1024
#define PIXELSERV_WORKERS  3
#define PIXELSERV_Q_DEPTH  12

typedef struct {
    bool     used;
    char     host[128];
    uint8_t  der[CERT_DER_MAX_LEN];
    size_t   der_len;
    uint64_t last_used;
} cert_cache_slot_t;

typedef struct {
    mbedtls_x509_crt  leaf_crt;
    mbedtls_pk_context *leaf_pk;
    bool              crt_loaded;
} worker_conn_ctx_t;

static const char *const k_alpn_http11[] = {"http/1.1", NULL};

/* Harmless JS stub satisfying common anti-adblock/video-player detectors. */
static const char k_stealth_js[] =
    "(function(){try{"
    "window.canRunAds=true;window.isAdBlockActive=false;window.adblock=false;"
    "window.google_ad_status=1;window.adsbygoogle=window.adsbygoogle||[];"
    "if(!window.adsbygoogle.loaded){window.adsbygoogle.loaded=true;}"
    "window.adsbygoogle.push=function(o){try{if(o&&typeof o.callback==='function'){setTimeout(o.callback,0);}}catch(e){}return 1;};"
    "var g=window.googletag=window.googletag||{};g.cmd=g.cmd||[];"
    "g.pubads=function(){return{addEventListener:function(){},enableSingleRequest:function(){},"
    "refresh:function(){},setTargeting:function(){return this;},collapseEmptyDivs:function(){return this;},"
    "disableInitialLoad:function(){},setCentering:function(){},setPrivacySettings:function(){return this;},"
    "getSlots:function(){return[];}};};"
    "g.apiReady=true;g.pubadsReady=true;g.enableServices=function(){};g.display=function(){};g.destroySlots=function(){};"
    "g.defineSlot=function(){var s={addService:function(){return s;},setTargeting:function(){return s;},"
    "setCollapseEmptyDiv:function(){return s;},defineSizeMapping:function(){return s;}};return s;};"
    "g.defineOutOfPageSlot=function(){return g.defineSlot();};"
    "try{if(g.cmd&&g.cmd.length){var q=g.cmd.slice(0);g.cmd.length=0;for(var i=0;i<q.length;i++){if(typeof q[i]==='function'){q[i]();}}}"
    "g.cmd.push=function(f){try{if(typeof f==='function'){f();}}catch(e){}return 0;};}catch(e){}"
    "window.dataLayer=window.dataLayer||[];window.dataLayer.push=function(){return 0;};"
    "window.gtag=window.gtag||function(){};"
    "window.googlefc=window.googlefc||{callbackQueue:[],apiReady:true};"
    "if(!window.googlefc.callbackQueue){window.googlefc.callbackQueue=[];}"
    "var ima=({AdDisplayContainer:function(){this.initialize=function(){};this.destroy=function(){};},"
    "AdsLoader:function(){this.addEventListener=function(){};this.removeEventListener=function(){};this.requestAds=function(){};this.contentComplete=function(){};this.destroy=function(){};},"
    "AdsRequest:function(){this.adTagUrl='';this.linear=true;},AdsRenderingSettings:function(){},"
    "settings:{setLocale:function(){},setNumRedirects:function(){},setPlayerType:function(){},setPlayerVersion:function(){},setVpaidMode:function(){},setAutoPlayAdBreaks:function(){},setDisableCustomPlaybackForIOS10Plus:function(){}}});"
    "window.google=window.google||{};if(!window.google.ima){window.google.ima=ima;}"
    "}catch(e){}})();\n";

/* Canonical 43-byte 1x1 transparent GIF */
static const uint8_t k_pixel_gif[43] = {
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
    0x44, 0x01, 0x00, 0x3b
};

static SemaphoreHandle_t  s_cert_lock   = NULL;
static QueueHandle_t      s_conn_q      = NULL;
static cert_cache_slot_t *s_cert_cache  = NULL;
static uint64_t           s_lru_clock   = 1;

static mbedtls_pk_context s_ca_pk;
static mbedtls_x509_crt   s_ca_crt;
static mbedtls_pk_context s_leaf_pub_pk; /* used by CA signer under s_cert_lock */
static char              *s_ca_cert_pem = NULL;
static size_t             s_ca_cert_len = 0;
static char              *s_leaf_key_pem = NULL;
static size_t             s_leaf_key_len = 0;
static uint8_t            s_fallback_der[CERT_DER_MAX_LEN];
static size_t             s_fallback_der_len = 0;

static volatile uint32_t  s_hits         = 0;
static volatile uint32_t  s_certs_cached = 0;
static volatile bool      s_started      = false;

const char *pixelserv_stealth_js_stub(void)
{
    return k_stealth_js;
}

const char *pixelserv_tls_get_ca_pem(size_t *out_len)
{
    if (out_len) {
        *out_len = s_ca_cert_len;
    }
    return s_ca_cert_pem;
}

void pixelserv_tls_get_stats(uint32_t *hits, uint32_t *certs_cached)
{
    if (hits) {
        *hits = s_hits;
    }
    if (certs_cached) {
        *certs_cached = s_certs_cached;
    }
}

/* ---- Crypto & X.509 helpers (mbedTLS 4.0 + TF-PSA-Crypto) ---- */

static int gen_ecdsa_p256_pk(mbedtls_pk_context *pk)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH |
                                   PSA_KEY_USAGE_SIGN_MESSAGE |
                                   PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);

    psa_key_id_t key_id = 0;
    psa_status_t st = psa_generate_key(&attr, &key_id);
    if (st != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_generate_key failed: %d", (int)st);
        return -1;
    }

    mbedtls_pk_init(pk);
    int ret = mbedtls_pk_copy_from_psa(key_id, pk);
    psa_destroy_key(key_id);
    if (ret != 0) {
        ESP_LOGE(TAG, "mbedtls_pk_copy_from_psa failed: -0x%04x", (unsigned)(-ret));
        mbedtls_pk_free(pk);
    }
    return ret;
}

static void fill_random_serial(uint8_t serial[8])
{
    esp_fill_random(serial, 8);
    serial[0] = (uint8_t)((serial[0] & 0x7FU) | 0x01U); /* positive non-zero ASN.1 INTEGER */
}

static void format_validity_window(char not_before[16], char not_after[16])
{
    time_t now = time(NULL);
    struct tm t_now;
    gmtime_r(&now, &t_now);
    if ((t_now.tm_year + 1900) >= 2024) {
        time_t t0 = now - 86400;
        time_t t1 = now + (365LL * 86400LL);
        struct tm tm0, tm1;
        gmtime_r(&t0, &tm0);
        gmtime_r(&t1, &tm1);
        strftime(not_before, 16, "%Y%m%d%H%M%S", &tm0);
        strftime(not_after,  16, "%Y%m%d%H%M%S", &tm1);
    } else {
        strlcpy(not_before, "20250101000000", 16);
        strlcpy(not_after,  "20271231235959", 16);
    }
}

static esp_err_t init_or_load_root_ca(void)
{
    char *key_pem  = config_store_read_text(CA_KEY_PATH, 4096);
    char *cert_pem = config_store_read_text(CA_CERT_PATH, 4096);

    bool loaded = false;
    if (key_pem && cert_pem && key_pem[0] != '\0' && cert_pem[0] != '\0') {
        mbedtls_pk_init(&s_ca_pk);
        mbedtls_x509_crt_init(&s_ca_crt);
        int kret = mbedtls_pk_parse_key(&s_ca_pk,
                                        (const unsigned char *)key_pem, strlen(key_pem) + 1,
                                        NULL, 0);
        int cret = mbedtls_x509_crt_parse(&s_ca_crt,
                                          (const unsigned char *)cert_pem, strlen(cert_pem) + 1);
        if (kret == 0 && cret == 0) {
            s_ca_cert_pem = cert_pem;
            s_ca_cert_len = strlen(cert_pem);
            free(key_pem);
            loaded = true;
            ESP_LOGI(TAG, "Loaded persistent local Root CA (%u B PEM)", (unsigned)s_ca_cert_len);
        } else {
            ESP_LOGW(TAG, "Stored CA invalid (k=-0x%x, c=-0x%x); regenerating",
                     (unsigned)(-kret), (unsigned)(-cret));
            mbedtls_pk_free(&s_ca_pk);
            mbedtls_x509_crt_free(&s_ca_crt);
        }
    }

    if (loaded) {
        return ESP_OK;
    }

    free(key_pem);
    free(cert_pem);

    ESP_LOGI(TAG, "Generating new persistent ECDSA P-256 Local Root CA...");
    if (gen_ecdsa_p256_pk(&s_ca_pk) != 0) {
        return ESP_FAIL;
    }

    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &s_ca_pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &s_ca_pk);

    uint8_t serial[8];
    fill_random_serial(serial);

    int ret = 0;
    ret |= mbedtls_x509write_crt_set_subject_name(&crt, CA_SUBJECT_DN);
    ret |= mbedtls_x509write_crt_set_issuer_name(&crt, CA_SUBJECT_DN);
    ret |= mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial));
    ret |= mbedtls_x509write_crt_set_validity(&crt, "20240101000000", "20340101000000");
    ret |= mbedtls_x509write_crt_set_basic_constraints(&crt, 1, 0);
    ret |= mbedtls_x509write_crt_set_key_usage(&crt,
                                               MBEDTLS_X509_KU_KEY_CERT_SIGN |
                                               MBEDTLS_X509_KU_CRL_SIGN);
    ret |= mbedtls_x509write_crt_set_subject_key_identifier(&crt);
    ret |= mbedtls_x509write_crt_set_authority_key_identifier(&crt);

    char *new_cert_pem = (char *)calloc(1, 4096);
    char *new_key_pem  = (char *)calloc(1, 2048);
    if (!new_cert_pem || !new_key_pem || ret != 0) {
        ESP_LOGE(TAG, "Root CA setup failed (ret=%d)", ret);
        mbedtls_x509write_crt_free(&crt);
        free(new_cert_pem);
        free(new_key_pem);
        return ESP_FAIL;
    }

    int cret = mbedtls_x509write_crt_pem(&crt, (unsigned char *)new_cert_pem, 4096);
    int kret = mbedtls_pk_write_key_pem(&s_ca_pk, (unsigned char *)new_key_pem, 2048);
    mbedtls_x509write_crt_free(&crt);

    if (cret != 0 || kret != 0) {
        ESP_LOGE(TAG, "Root CA PEM export failed (c=-0x%x, k=-0x%x)",
                 (unsigned)(-cret), (unsigned)(-kret));
        free(new_cert_pem);
        free(new_key_pem);
        return ESP_FAIL;
    }

    config_store_write_text(CA_KEY_PATH, new_key_pem);
    config_store_write_text(CA_CERT_PATH, new_cert_pem);
    free(new_key_pem);

    mbedtls_x509_crt_init(&s_ca_crt);
    if (mbedtls_x509_crt_parse(&s_ca_crt,
                               (const unsigned char *)new_cert_pem,
                               strlen(new_cert_pem) + 1) != 0) {
        free(new_cert_pem);
        return ESP_FAIL;
    }

    s_ca_cert_pem = new_cert_pem;
    s_ca_cert_len = strlen(new_cert_pem);
    ESP_LOGI(TAG, "Generated and persisted Local Root CA (%u B PEM)", (unsigned)s_ca_cert_len);
    return ESP_OK;
}

static esp_err_t init_shared_leaf_key(void)
{
    if (gen_ecdsa_p256_pk(&s_leaf_pub_pk) != 0) {
        return ESP_FAIL;
    }
    s_leaf_key_pem = (char *)calloc(1, 2048);
    if (!s_leaf_key_pem) {
        return ESP_ERR_NO_MEM;
    }
    int ret = mbedtls_pk_write_key_pem(&s_leaf_pub_pk, (unsigned char *)s_leaf_key_pem, 2048);
    if (ret != 0) {
        ESP_LOGE(TAG, "Leaf key PEM export failed: -0x%04x", (unsigned)(-ret));
        free(s_leaf_key_pem);
        s_leaf_key_pem = NULL;
        return ESP_FAIL;
    }
    s_leaf_key_len = strlen(s_leaf_key_pem) + 1;
    return ESP_OK;
}

static void sanitize_hostname(const unsigned char *in, size_t in_len, char *out, size_t out_cap)
{
    size_t w = 0;
    for (size_t i = 0; i < in_len && w + 1 < out_cap; i++) {
        unsigned char c = in[i];
        if (c >= 'A' && c <= 'Z') {
            c = (unsigned char)(c + ('a' - 'A'));
        }
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
            out[w++] = (char)c;
        }
    }
    while (w > 0 && out[w - 1] == '.') {
        w--;
    }
    if (w < 3 || !memchr(out, '.', w)) {
        strlcpy(out, "adguard.sinkhole", out_cap);
    } else {
        out[w] = '\0';
    }
}

/* Must be called with s_cert_lock held (or during single-threaded init). */
static int sign_leaf_cert_der_locked(const char *host, uint8_t *der_out,
                                     size_t der_cap, size_t *der_len_out)
{
    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &s_leaf_pub_pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &s_ca_pk);

    /* X.509 CN max length is 64 chars; full hostname goes into SAN DNS entry. */
    char cn_host[65];
    size_t hlen = strlen(host);
    if (hlen <= 64) {
        strlcpy(cn_host, host, sizeof(cn_host));
    } else {
        strlcpy(cn_host, host + (hlen - 64), sizeof(cn_host));
    }
    char subj_dn[80];
    snprintf(subj_dn, sizeof(subj_dn), "CN=%s", cn_host);

    uint8_t serial[8];
    fill_random_serial(serial);

    char nb[16], na[16];
    format_validity_window(nb, na);

    mbedtls_x509_san_list san = {
        .node = {
            .type = MBEDTLS_X509_SAN_DNS_NAME,
            .san.unstructured_name = {
                .tag = MBEDTLS_ASN1_IA5_STRING,
                .p   = (unsigned char *)host,
                .len = hlen,
            },
        },
        .next = NULL,
    };

    mbedtls_asn1_sequence eku = {
        .buf = {
            .tag = MBEDTLS_ASN1_OID,
            .len = sizeof(MBEDTLS_OID_SERVER_AUTH) - 1,
            .p   = (unsigned char *)MBEDTLS_OID_SERVER_AUTH,
        },
        .next = NULL,
    };

    int ret = 0;
    ret |= mbedtls_x509write_crt_set_subject_name(&crt, subj_dn);
    ret |= mbedtls_x509write_crt_set_issuer_name(&crt, CA_SUBJECT_DN);
    ret |= mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial));
    ret |= mbedtls_x509write_crt_set_validity(&crt, nb, na);
    ret |= mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1);
    ret |= mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    ret |= mbedtls_x509write_crt_set_ext_key_usage(&crt, &eku);
    ret |= mbedtls_x509write_crt_set_subject_alternative_name(&crt, &san);
    ret |= mbedtls_x509write_crt_set_subject_key_identifier(&crt);
    ret |= mbedtls_x509write_crt_set_authority_key_identifier(&crt);

    if (ret != 0) {
        mbedtls_x509write_crt_free(&crt);
        return ret;
    }

    uint8_t tmp[CERT_DER_MAX_LEN];
    int der_len = mbedtls_x509write_crt_der(&crt, tmp, sizeof(tmp));
    mbedtls_x509write_crt_free(&crt);

    if (der_len <= 0 || (size_t)der_len > der_cap) {
        return (der_len < 0) ? der_len : -1;
    }
    /* mbedtls_x509write_crt_der writes right-aligned at the end of tmp. */
    memcpy(der_out, tmp + sizeof(tmp) - (size_t)der_len, (size_t)der_len);
    *der_len_out = (size_t)der_len;
    return 0;
}

static bool get_or_sign_leaf_der(const char *host, uint8_t *der_out,
                                 size_t der_cap, size_t *der_len_out)
{
    xSemaphoreTake(s_cert_lock, portMAX_DELAY);

    int empty_idx = -1;
    int lru_idx   = 0;
    uint64_t lru_ts = UINT64_MAX;

    for (int i = 0; i < CERT_CACHE_SLOTS; i++) {
        if (s_cert_cache[i].used) {
            if (strcmp(s_cert_cache[i].host, host) == 0) {
                s_cert_cache[i].last_used = ++s_lru_clock;
                size_t len = s_cert_cache[i].der_len;
                if (len <= der_cap) {
                    memcpy(der_out, s_cert_cache[i].der, len);
                    *der_len_out = len;
                    xSemaphoreGive(s_cert_lock);
                    return true;
                }
            }
            if (s_cert_cache[i].last_used < lru_ts) {
                lru_ts  = s_cert_cache[i].last_used;
                lru_idx = i;
            }
        } else if (empty_idx < 0) {
            empty_idx = i;
        }
    }

    size_t signed_len = 0;
    int ret = sign_leaf_cert_der_locked(host, der_out, der_cap, &signed_len);
    if (ret != 0) {
        ESP_LOGW(TAG, "Failed signing leaf cert for %s: -0x%04x", host, (unsigned)(-ret));
        xSemaphoreGive(s_cert_lock);
        return false;
    }

    int slot = (empty_idx >= 0) ? empty_idx : lru_idx;
    if (!s_cert_cache[slot].used) {
        s_certs_cached++;
    }
    s_cert_cache[slot].used      = true;
    strlcpy(s_cert_cache[slot].host, host, sizeof(s_cert_cache[slot].host));
    memcpy(s_cert_cache[slot].der, der_out, signed_len);
    s_cert_cache[slot].der_len   = signed_len;
    s_cert_cache[slot].last_used = ++s_lru_clock;

    *der_len_out = signed_len;
    xSemaphoreGive(s_cert_lock);
    ESP_LOGD(TAG, "Signed & cached leaf cert for %s (%u B DER)", host, (unsigned)signed_len);
    return true;
}

/* ---- TLS BIO & SNI callback ---- */

static int tls_bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    ssize_t ret = send(fd, buf, len, 0);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return (int)ret;
}

static int tls_bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    ssize_t ret = recv(fd, buf, len, 0);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    if (ret == 0) {
        return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    }
    return (int)ret;
}

static int sni_callback(void *p_info, mbedtls_ssl_context *ssl,
                        const unsigned char *name, size_t name_len)
{
    worker_conn_ctx_t *wctx = (worker_conn_ctx_t *)p_info;
    if (!wctx || !wctx->leaf_pk) {
        return 0;
    }

    char host[128];
    sanitize_hostname(name, name_len, host, sizeof(host));

    uint8_t der[CERT_DER_MAX_LEN];
    size_t der_len = 0;
    if (!get_or_sign_leaf_der(host, der, sizeof(der), &der_len)) {
        return 0; /* fall back to default cert */
    }

    if (wctx->crt_loaded) {
        mbedtls_x509_crt_free(&wctx->leaf_crt);
        mbedtls_x509_crt_init(&wctx->leaf_crt);
        wctx->crt_loaded = false;
    }

    if (mbedtls_x509_crt_parse_der(&wctx->leaf_crt, der, der_len) == 0) {
        wctx->crt_loaded = true;
        mbedtls_ssl_set_hs_own_cert(ssl, &wctx->leaf_crt, wctx->leaf_pk);
    }
    return 0;
}

/* ---- Stealth HTTP Stub Responder ---- */

static bool path_has_ci(const char *path, const char *needle)
{
    size_t plen = strlen(path);
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > plen) {
        return false;
    }
    for (size_t i = 0; i <= plen - nlen; i++) {
        if (strncasecmp(path + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool ends_with_ci(const char *s, size_t len, const char *suf)
{
    size_t slen = strlen(suf);
    if (slen > len) {
        return false;
    }
    return strncasecmp(s + len - slen, suf, slen) == 0;
}

static void ssl_write_all(mbedtls_ssl_context *ssl, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    int retries = 0;
    while (off < len && retries < 20) {
        int r = mbedtls_ssl_write(ssl, buf + off, len - off);
        if (r > 0) {
            off += (size_t)r;
            retries = 0;
        } else if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) {
            retries++;
            vTaskDelay(pdMS_TO_TICKS(10));
        } else {
            break;
        }
    }
}

static bool ends_with_any_ci(const char *path, size_t len, const char *const *exts, size_t cnt)
{
    for (size_t i = 0; i < cnt; i++) {
        if (ends_with_ci(path, len, exts[i])) {
            return true;
        }
    }
    return false;
}

static bool path_has_any_ci(const char *path, const char *const *needles, size_t cnt)
{
    for (size_t i = 0; i < cnt; i++) {
        if (path_has_ci(path, needles[i])) {
            return true;
        }
    }
    return false;
}

static void send_stealth_http_response(mbedtls_ssl_context *ssl, const char *req_buf)
{
    char method[12] = "GET";
    char path[256]  = "/";
    sscanf(req_buf, "%11s %255s", method, path);

    /* Strip query string for extension matching */
    char *q = strchr(path, '?');
    size_t clean_len = q ? (size_t)(q - path) : strlen(path);

    if (strcasecmp(method, "OPTIONS") == 0) {
        static const char k_opt_hdr[] =
            "HTTP/1.1 204 No Content\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
            "Access-Control-Allow-Headers: *\r\n"
            "Access-Control-Max-Age: 86400\r\n"
            "Connection: close\r\n\r\n";
        ssl_write_all(ssl, (const uint8_t *)k_opt_hdr, sizeof(k_opt_hdr) - 1);
        return;
    }

    /* Fail ad media requests immediately instead of serving JS/HTML into a decoder. */
    static const char *const k_media_ext[] = {
        ".mp4", ".m4s", ".m4a", ".mp3", ".webm", ".m3u8", ".ts", ".aac", ".ogg", ".flv"
    };
    if (ends_with_any_ci(path, clean_len, k_media_ext,
                         sizeof(k_media_ext) / sizeof(k_media_ext[0]))) {
        static const char k_no_content[] =
            "HTTP/1.1 204 No Content\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Cache-Control: public, max-age=86400\r\n"
            "Connection: close\r\n\r\n";
        ssl_write_all(ssl, (const uint8_t *)k_no_content, sizeof(k_no_content) - 1);
        return;
    }

    const char *ctype = "text/html; charset=utf-8";
    const uint8_t *body = (const uint8_t *)"<!doctype html><html><body></body></html>";
    size_t body_len = 41;

    static const char *const k_image_ext[] = {
        ".gif", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".svg", ".bmp", ".avif"
    };
    static const char *const k_image_words[] = {"pixel", "beacon"};
    static const char *const k_js_words[] = {
        "adsbygoogle", "gpt.js", "show_ads", "prebid", "analytics", "gtm", "fbevents",
        "admiral", "ads", "advert", "vast", "vmap", "imasdk", "doubleclick", "googlesyndication"
    };

    if (ends_with_ci(path, clean_len, ".css")) {
        ctype    = "text/css; charset=utf-8";
        body     = (const uint8_t *)"/* ok */\n";
        body_len = 9;
    } else if (ends_with_any_ci(path, clean_len, k_image_ext,
                                sizeof(k_image_ext) / sizeof(k_image_ext[0])) ||
               path_has_any_ci(path, k_image_words,
                               sizeof(k_image_words) / sizeof(k_image_words[0]))) {
        ctype    = "image/gif";
        body     = k_pixel_gif;
        body_len = sizeof(k_pixel_gif);
    } else if (ends_with_ci(path, clean_len, ".json") ||
               path_has_ci(path, "json")) {
        ctype    = "application/json";
        body     = (const uint8_t *)"{}";
        body_len = 2;
    } else if (ends_with_ci(path, clean_len, ".js") ||
               ends_with_ci(path, clean_len, ".mjs") ||
               path_has_any_ci(path, k_js_words,
                               sizeof(k_js_words) / sizeof(k_js_words[0]))) {
        ctype    = "application/javascript; charset=utf-8";
        body     = (const uint8_t *)k_stealth_js;
        body_len = sizeof(k_stealth_js) - 1;
    }

    char hdr[384];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %u\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: *\r\n"
        "Cache-Control: public, max-age=86400\r\n"
        "Connection: close\r\n\r\n",
        ctype, (unsigned)body_len);

    ssl_write_all(ssl, (const uint8_t *)hdr, (size_t)hlen);
    if (strcasecmp(method, "HEAD") != 0 && body_len > 0) {
        ssl_write_all(ssl, body, body_len);
    }
}

static int read_http_request(mbedtls_ssl_context *ssl, char *buf, size_t cap)
{
    size_t off = 0;
    int64_t deadline = esp_timer_get_time() + 2000000LL;
    while (off + 1 < cap && esp_timer_get_time() < deadline) {
        int r = mbedtls_ssl_read(ssl, (unsigned char *)buf + off, cap - 1 - off);
        if (r > 0) {
            off += (size_t)r;
            buf[off] = '\0';
            if (strstr(buf, "\r\n\r\n") || strstr(buf, "\n\n")) {
                break;
            }
            continue;
        }
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            vTaskDelay(pdMS_TO_TICKS(5));
            continue;
        }
        break;
    }
    return (int)off;
}

/* ---- Worker & Acceptor Tasks ---- */

static void pixelserv_worker_task(void *arg)
{
    (void)arg;

    mbedtls_pk_context worker_leaf_pk;
    mbedtls_pk_init(&worker_leaf_pk);
    if (mbedtls_pk_parse_key(&worker_leaf_pk,
                             (const unsigned char *)s_leaf_key_pem, s_leaf_key_len,
                             NULL, 0) != 0) {
        ESP_LOGE(TAG, "Worker failed parsing shared leaf key");
        vTaskDelete(NULL);
        return;
    }

    mbedtls_x509_crt fallback_crt;
    mbedtls_x509_crt_init(&fallback_crt);
    mbedtls_x509_crt_parse_der(&fallback_crt, s_fallback_der, s_fallback_der_len);

    worker_conn_ctx_t wctx;
    memset(&wctx, 0, sizeof(wctx));
    mbedtls_x509_crt_init(&wctx.leaf_crt);
    wctx.leaf_pk = &worker_leaf_pk;

    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_config_defaults(&conf,
                                MBEDTLS_SSL_IS_SERVER,
                                MBEDTLS_SSL_TRANSPORT_STREAM,
                                MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_own_cert(&conf, &fallback_crt, &worker_leaf_pk);
    mbedtls_ssl_conf_sni(&conf, sni_callback, &wctx);
    mbedtls_ssl_conf_alpn_protocols(&conf, k_alpn_http11);

    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);

    char *req_buf = (char *)malloc(1024);
    if (!req_buf) {
        ESP_LOGE(TAG, "Worker OOM");
        vTaskDelete(NULL);
        return;
    }

    for (;;) {
        int client_fd = -1;
        if (xQueueReceive(s_conn_q, &client_fd, portMAX_DELAY) != pdTRUE || client_fd < 0) {
            continue;
        }

        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_init(&ssl);
        if (mbedtls_ssl_setup(&ssl, &conf) == 0) {
            mbedtls_ssl_set_bio(&ssl, &client_fd, tls_bio_send, tls_bio_recv, NULL);

            int hs = 0;
            int64_t hs_deadline = esp_timer_get_time() + 6000000LL;
            while ((hs = mbedtls_ssl_handshake(&ssl)) != 0) {
                if (hs != MBEDTLS_ERR_SSL_WANT_READ && hs != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    break;
                }
                if (esp_timer_get_time() >= hs_deadline) {
                    break;
                }
                vTaskDelay(pdMS_TO_TICKS(5));
            }

            if (hs == 0) {
                int r = read_http_request(&ssl, req_buf, 1024);
                if (r > 0) {
                    s_hits++;
                    send_stealth_http_response(&ssl, req_buf);
                }
                mbedtls_ssl_close_notify(&ssl);
            }
        }

        if (wctx.crt_loaded) {
            mbedtls_x509_crt_free(&wctx.leaf_crt);
            mbedtls_x509_crt_init(&wctx.leaf_crt);
            wctx.crt_loaded = false;
        }
        close(client_fd);
    }
}

static void pixelserv_accept_task(void *arg)
{
    (void)arg;

    int listen_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_fd < 0) {
        ESP_LOGE(TAG, "Failed creating TCP/443 socket: errno=%d", errno);
        vTaskDelete(NULL);
        return;
    }

    int reuse = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr = {
        .sin_family      = AF_INET,
        .sin_port        = htons(443),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(listen_fd, 8) < 0) {
        ESP_LOGE(TAG, "Failed bind/listen on TCP/443: errno=%d", errno);
        close(listen_fd);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "Pixelserv-TLS stealth sinkhole listening on TCP port 443 (%d workers)",
             PIXELSERV_WORKERS);

    for (;;) {
        int cfd = accept(listen_fd, NULL, NULL);
        if (cfd < 0) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        if (xQueueSend(s_conn_q, &cfd, pdMS_TO_TICKS(50)) != pdTRUE) {
            close(cfd);
        }
    }
}

esp_err_t pixelserv_tls_start(void)
{
    if (s_started) {
        return ESP_OK;
    }

    psa_status_t pst = psa_crypto_init();
    if (pst != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_crypto_init failed: %d", (int)pst);
        return ESP_FAIL;
    }

    s_cert_lock = xSemaphoreCreateMutex();
    s_conn_q    = xQueueCreate(PIXELSERV_Q_DEPTH, sizeof(int));
    s_cert_cache = (cert_cache_slot_t *)heap_caps_calloc(
        CERT_CACHE_SLOTS, sizeof(cert_cache_slot_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_cert_cache) {
        s_cert_cache = (cert_cache_slot_t *)calloc(CERT_CACHE_SLOTS, sizeof(cert_cache_slot_t));
    }
    if (!s_cert_lock || !s_conn_q || !s_cert_cache) {
        return ESP_ERR_NO_MEM;
    }

    esp_err_t err = init_or_load_root_ca();
    if (err != ESP_OK) {
        return err;
    }
    err = init_shared_leaf_key();
    if (err != ESP_OK) {
        return err;
    }

    if (sign_leaf_cert_der_locked("adguard.sinkhole", s_fallback_der,
                                  sizeof(s_fallback_der), &s_fallback_der_len) != 0) {
        ESP_LOGE(TAG, "Failed signing fallback leaf cert");
        return ESP_FAIL;
    }

    for (int i = 0; i < PIXELSERV_WORKERS; i++) {
        char name[16];
        snprintf(name, sizeof(name), "pxtls_w%d", i);
        xTaskCreatePinnedToCore(pixelserv_worker_task, name, 10240, NULL, 3, NULL, 0);
    }
    xTaskCreatePinnedToCore(pixelserv_accept_task, "pxtls_acc", 3072, NULL, 3, NULL, 0);

    s_started = true;
    return ESP_OK;
}
