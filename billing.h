#ifndef BILLING_H
#define BILLING_H
#include <stdint.h>
typedef enum { TIER_FREE = 0, TIER_PRO = 1, TIER_ENTERPRISE = 2 } tenant_tier_t;
typedef struct {
    char api_key[24], hmac_secret[40], name[20];
    tenant_tier_t tier; int64_t balance_microusd;
    uint32_t watchdog_ms, max_cow_pages, allow_net;
    uint64_t last_ts, total_runs, total_cycles, blocked_attacks;
} tenant_t;
void billing_init(void);
tenant_t *billing_lookup_key(const char *api_key);
tenant_t *billing_auth(const char *api_key, int *http_err);
uint64_t billing_charge(tenant_t *t, uint64_t cycles, uint32_t cow_pages, uint32_t fs_ops, uint32_t net_ops, int killed);
int billing_topup(const char *api_key, int64_t microusd);
void billing_dump(void);
void billing_dump_json_uart1(void);
#endif
