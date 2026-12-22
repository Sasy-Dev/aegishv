#include "billing.h"
#include "common.h"
#include "uart.h"
#include "spinlock.h"
#define MAX_TENANTS 3
static tenant_t tenants[MAX_TENANTS];
static spinlock_t bill_lock = {0};

void billing_init(void) {
    memset(tenants, 0, sizeof(tenants));
    memcpy(tenants[0].api_key, "sk-free-001", 12); memcpy(tenants[0].hmac_secret, "hmac-secret-free-001", 21);
    memcpy(tenants[0].name, "Free-Sandbox", 13); tenants[0].tier = TIER_FREE; tenants[0].balance_microusd = 5000;
    tenants[0].watchdog_ms = 10; tenants[0].max_cow_pages = 64; tenants[0].allow_net = 0;

    memcpy(tenants[1].api_key, "sk-pro-001", 11); memcpy(tenants[1].hmac_secret, "hmac-secret-pro-001", 20);
    memcpy(tenants[1].name, "Pro-AgentCloud", 15); tenants[1].tier = TIER_PRO; tenants[1].balance_microusd = 1000000;
    tenants[1].watchdog_ms = 35; tenants[1].max_cow_pages = 256; tenants[1].allow_net = 1;

    memcpy(tenants[2].api_key, "sk-ent-999", 11); memcpy(tenants[2].hmac_secret, "hmac-secret-ent-999", 20);
    memcpy(tenants[2].name, "Enterprise-AI", 14); tenants[2].tier = TIER_ENTERPRISE; tenants[2].balance_microusd = 50000000;
    tenants[2].watchdog_ms = 150; tenants[2].max_cow_pages = 520; tenants[2].allow_net = 1;
}

tenant_t *billing_lookup_key(const char *api_key) {
    for (int i = 0; i < MAX_TENANTS; i++) if (strcmp(tenants[i].api_key, api_key) == 0) return &tenants[i];
    return 0;
}

tenant_t *billing_auth(const char *api_key, int *http_err) {
    spin_lock(&bill_lock);
    tenant_t *t = billing_lookup_key(api_key);
    if (!t) { *http_err = 401; spin_unlock(&bill_lock); return 0; }
    if (t->balance_microusd <= 0) { *http_err = 402; spin_unlock(&bill_lock); return 0; }
    *http_err = 200; spin_unlock(&bill_lock); return t;
}

uint64_t billing_charge(tenant_t *t, uint64_t cycles, uint32_t cow_pages, uint32_t fs_ops, uint32_t net_ops, int killed) {
    spin_lock(&bill_lock);
    uint64_t cost = 5ULL + (cycles / 5000ULL) + ((uint64_t)cow_pages * 25ULL) + ((uint64_t)fs_ops * 10ULL) + ((uint64_t)net_ops * 100ULL);
    if (killed) cost += 250ULL;
    t->balance_microusd -= (int64_t)cost; if (t->balance_microusd < 0) t->balance_microusd = 0;
    t->total_runs++; t->total_cycles += cycles; if (killed) t->blocked_attacks++;
    spin_unlock(&bill_lock); return cost;
}

int billing_topup(const char *api_key, int64_t microusd) {
    if (microusd <= 0) return -1;
    spin_lock(&bill_lock); tenant_t *t = billing_lookup_key(api_key);
    if (t) { t->balance_microusd += microusd; spin_unlock(&bill_lock); return 0; }
    spin_unlock(&bill_lock); return -1;
}

void billing_dump(void) {
    spin_lock(&bill_lock); uart_puts("\n=== [BILLING LEDGER] ===\n");
    for (int i = 0; i < MAX_TENANTS; i++) {
        uart_puts("  Key: "); uart_puts(tenants[i].api_key); uart_puts(" | Bal: "); uart_put_dec((uint64_t)tenants[i].balance_microusd);
        uart_puts(" | Runs: "); uart_put_dec(tenants[i].total_runs); uart_puts("\n");
    }
    spin_unlock(&bill_lock);
}

void billing_dump_json_uart1(void) {
    spin_lock(&bill_lock); uart1_puts("{\"tenants\":[");
    for (int i = 0; i < MAX_TENANTS; i++) {
        if (i > 0) uart1_putc(',');
        uart1_puts("{\"api_key\":\""); uart1_puts(tenants[i].api_key);
        uart1_puts("\",\"name\":\""); uart1_puts(tenants[i].name);
        uart1_puts("\",\"balance_microusd\":"); uart1_put_dec((uint64_t)tenants[i].balance_microusd);
        uart1_puts(",\"total_runs\":"); uart1_put_dec(tenants[i].total_runs);
        uart1_puts(",\"blocked_attacks\":"); uart1_put_dec(tenants[i].blocked_attacks); uart1_puts("}");
    }
    uart1_puts("]}\n"); spin_unlock(&bill_lock);
}
