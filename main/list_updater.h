#ifndef LIST_UPDATER_H
#define LIST_UPDATER_H

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool     running;
    uint32_t lists_total;
    uint32_t lists_done;
    uint32_t rules_parsed;
    uint32_t last_error;
    char     status_msg[96];
} updater_status_t;

esp_err_t list_updater_init(void);
void list_updater_trigger_now(void);
void list_updater_get_status(updater_status_t *out);

#ifdef __cplusplus
}
#endif

#endif /* LIST_UPDATER_H */
