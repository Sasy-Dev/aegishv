#include "billing.h"
#include "common.h"
#include "uart.h"
#include "spinlock.h"
#include "nvme.h"

#define MAX_TENANTS    6
#define DB_MAGIC       0x41454744U /* "AEGD" */
#define DB_VERSION     1U
#define DB_LBA_START   2ULL

typedef struct {
    uint32_t magic, version, count, checksum;
    tenant_t entries[MAX_TENANTS];
} __attribute__((packed)) nvme_db_t;

static tenant_t tenants[MAX_TENANTS];
static spinlock_t bill_lock = {0};
static int loaded_nvme = 0;
static uint32_t nvme_saves = 0;

static uint32_t fnv1a(const uint8_t *p, uint32_t n) {
    uint32_t h = 2166136261U;
    for (uint32_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619U; }
    return h;
}

int billing_save_nvme(void) {
    if (!nvme_is_ready()) return -1;
    uint8_t raw[1024];
    memset(raw, 0, sizeof(raw));
    nvme_db_t *db = (nvme_db_t *)raw;

    spin_lock(&bill_lock);
    db->magic = DB_MAGIC; db->version = DB_VERSION; db->count = MAX_TENANTS;
    memcpy(db->entries, tenants, sizeof(tenants));
    db->checksum = fnv1a((const uint8_t *)db->entries, (uint32_t)sizeof(tenants));
    spin_unlock(&bill_lock);

    if (nvme_write_sector(DB_LBA_START, raw) != 0) return -2;
    if (nvme_write_sector(DB_LBA_START + 1, raw + 512) != 0) return -3;
    nvme_saves++;
    return 0;
}

static int billing_load_nvme(void) {
    if (!nvme_is_ready()) return -1;
    uint8_t raw[1024];
    if (nvme_read_sector(DB_LBA_START, raw) != 0) return -2;
    if (nvme_read_sector(DB_LBA_START + 1, raw + 512) != 0) return -3;

    nvme_db_t *db = (nvme_db_t *)raw;
    if (db->magic != DB_MAGIC || db->version != DB_VERSION || db->count != MAX_TENANTS) return -4;
    uint32_t sum = fnv1a((const uint8_t *)db->entries, (uint32_t)sizeof(tenants));
    if (sum != db->checksum) return -5;

    memcpy(tenants, db->entries, sizeof(tenants));
    loaded_nvme = 1;
    return 0;
}

void billing_init(void) {
    memset(tenants, 0, sizeof(tenants));
    if (billing_load_nvme() == 0) return;

    memcpy(tenants[0].api_key, "sk-free-001", 12); memcpy(tenants[0].hmac_secret, "hmac-secret-free-001", 21);
    memcpy(tenants[0].name, "Free-Sandbox", 13); tenants[0].tier = TIER_FREE; tenants[0].balance_microusd = 5000;
    tenants[0].watchdog_ms = 10; tenants[0].max_cow_pages = 64; tenants[0].allow_net = 0; tenants[0].active = 1;

    memcpy(tenants[1].api_key, "sk-pro-001", 11); memcpy(tenants[1].hmac_secret, "hmac-secret-pro-001", 20);
    memcpy(tenants[1].name, "Pro-AgentCloud", 15); tenants[1].tier = TIER_PRO; tenants[1].balance_microusd = 1000000;
    tenants[1].watchdog_ms = 35; tenants[1].max_cow_pages = 256; tenants[1].allow_net = 1; tenants[1].active = 1;

    memcpy(tenants[2].api_key, "sk-ent-999", 11); memcpy(tenants[2].hmac_secret, "hmac-secret-ent-999", 20);
    memcpy(tenants[2].name, "Enterprise-AI", 14); tenants[2].tier = TIER_ENTERPRISE; tenants[2].balance_microusd = 50000000;
    tenants[2].watchdog_ms = 150; tenants[2].max_cow_pages = 520; tenants[2].allow_net = 1; tenants[2].active = 1;

    billing_save_nvme();
}

int billing_loaded_from_nvme(void) { return loaded_nvme; }
uint32_t billing_nvme_saves(void) { return nvme_saves; }

tenant_t *billing_lookup_key(const char *api_key) {
    for (int i = 0; i < MAX_TENANTS; i++)
        if (tenants[i].active && strcmp(tenants[i].api_key, api_key) == 0) return &tenants[i];
    return 0;
}

int billing_add_tenant(const char *key, const char *secret, const char *name,
                       uint32_t tier, int64_t balance) {
    spin_lock(&bill_lock);
    if (billing_lookup_key(key)) { spin_unlock(&bill_lock); return -1; }
    int slot = -1;
    for (int i = 0; i < MAX_TENANTS; i++) if (!tenants[i].active) { slot = i; break; }
    if (slot < 0) { spin_unlock(&bill_lock); return -2; }

    memset(&tenants[slot], 0, sizeof(tenant_t));
    for (int i = 0; i < 23 && key[i]; i++) tenants[slot].api_key[i] = key[i];
    for (int i = 0; i < 39 && secret[i]; i++) tenants[slot].hmac_secret[i] = secret[i];
    for (int i = 0; i < 19 && name[i]; i++) tenants[slot].name[i] = name[i];
    tenants[slot].tier = (tier > 2) ? 2 : tier;
    tenants[slot].balance_microusd = balance;
    tenants[slot].watchdog_ms = (tier == 2) ? 150 : ((tier == 1) ? 35 : 10);
    tenants[slot].max_cow_pages = (tier == 2) ? 520 : ((tier == 1) ? 256 : 64);
    tenants[slot].allow_net = (tier >= 1) ? 1 : 0;
    tenants[slot].active = 1;
    spin_unlock(&bill_lock);
    billing_save_nvme();
    return 0;
}

tenant_t *billing_auth(const char *api_key, int *http_err) {
    spin_lock(&bill_lock);
    tenant_t *t = billing_lookup_key(api_key);
    if (!t) { *http_err = 401; spin_unlock(&bill_lock); return 0; }
    if (t->balance_microusd <= 0) { *http_err = 402; spin_unlock(&bill_lock); return 0; }
    *http_err = 200; spin_unlock(&bill_lock); return t;
}

uint64_t billing_charge(tenant_t *t, uint64_t cycles, uint32_t cow_pages,
                        uint32_t fs_ops, uint32_t net_ops, int killed) {
    spin_lock(&bill_lock);
    uint64_t cost = 5ULL + (cycles / 5000ULL) + ((uint64_t)cow_pages * 25ULL) +
                    ((uint64_t)fs_ops * 10ULL) + ((uint64_t)net_ops * 100ULL);
    if (killed) cost += 250ULL;
    t->balance_microusd -= (int64_t)cost; if (t->balance_microusd < 0) t->balance_microusd = 0;
    t->total_runs++; t->total_cycles += cycles; if (killed) t->blocked_attacks++;
    spin_unlock(&bill_lock);
    billing_save_nvme();
    return cost;
}

int billing_topup(const char *api_key, int64_t microusd) {
    if (microusd <= 0) return -1;
    spin_lock(&bill_lock); tenant_t *t = billing_lookup_key(api_key);
    if (!t) { spin_unlock(&bill_lock); return -1; }
    t->balance_microusd += microusd;
    spin_unlock(&bill_lock);
    billing_save_nvme();
    return 0;
}

void billing_dump(void) {
    spin_lock(&bill_lock);
    uart_puts("\n=== [NVMe-PERSISTENT BILLING LEDGER (saves="); uart_put_dec(nvme_saves); uart_puts(")] ===\n");
    for (int i = 0; i < MAX_TENANTS; i++) if (tenants[i].active) {
        uart_puts("  Key: "); uart_puts(tenants[i].api_key);
        uart_puts(" | Bal: "); uart_put_dec((uint64_t)tenants[i].balance_microusd);
        uart_puts(" | Runs: "); uart_put_dec(tenants[i].total_runs);
        uart_puts(" | Attacks: "); uart_put_dec(tenants[i].blocked_attacks); uart_puts("\n");
    }
    spin_unlock(&bill_lock);
}

void billing_dump_json_uart1(void) {
    spin_lock(&bill_lock); uart1_puts("{\"nvme_loaded\":"); uart1_put_dec((uint64_t)loaded_nvme);
    uart1_puts(",\"nvme_saves\":"); uart1_put_dec(nvme_saves); uart1_puts(",\"tenants\":[");
    int first = 1;
    for (int i = 0; i < MAX_TENANTS; i++) if (tenants[i].active) {
        if (!first) uart1_putc(',');
        first = 0;
        uart1_puts("{\"api_key\":\""); uart1_puts(tenants[i].api_key);
        uart1_puts("\",\"name\":\""); uart1_puts(tenants[i].name);
        uart1_puts("\",\"tier\":"); uart1_put_dec(tenants[i].tier);
        uart1_puts(",\"balance_microusd\":"); uart1_put_dec((uint64_t)tenants[i].balance_microusd);
        uart1_puts(",\"total_runs\":"); uart1_put_dec(tenants[i].total_runs);
        uart1_puts(",\"total_cycles\":"); uart1_put_dec(tenants[i].total_cycles);
        uart1_puts(",\"blocked_attacks\":"); uart1_put_dec(tenants[i].blocked_attacks); uart1_puts("}");
    }
    uart1_puts("]}\n"); spin_unlock(&bill_lock);
}
