#include "pmu_audit.h"
#include "common.h"
#include "uart.h"
#include "spinlock.h"
#define AUDIT_CAP 40
typedef struct { uint64_t timestamp_us, arg1, arg2; uint16_t vmid, cpu, type; } audit_entry_t;
static audit_entry_t ring[AUDIT_CAP];
static uint32_t ring_head = 0, ring_count = 0;
static spinlock_t audit_lock = {0};

void pmu_init(void) {
    uint64_t pmcr; __asm__ volatile("mrs %0, pmcr_el0" : "=r"(pmcr));
    pmcr |= (1ULL << 0) | (1ULL << 2); __asm__ volatile("msr pmcr_el0, %0" : : "r"(pmcr));
    __asm__ volatile("msr pmcntenset_el0, %0\nisb\n" : : "r"(1ULL << 31));
}
uint64_t pmu_read_cycles(void) { uint64_t c; __asm__ volatile("mrs %0, pmccntr_el0" : "=r"(c)); return c; }

void audit_log(uint16_t vmid, audit_type_t type, uint64_t arg1, uint64_t arg2) {
    spin_lock(&audit_lock);
    uint32_t idx = ring_head % AUDIT_CAP;
    ring[idx].timestamp_us = timer_us(); ring[idx].vmid = vmid; ring[idx].cpu = (uint16_t)cpu_id();
    ring[idx].type = (uint16_t)type; ring[idx].arg1 = arg1; ring[idx].arg2 = arg2;
    ring_head++; if (ring_count < AUDIT_CAP) ring_count++;
    spin_unlock(&audit_lock);
}

static const char *evt_name(uint16_t t) {
    switch (t) {
        case EVT_VM_BOOT: return "VM_BOOT"; case EVT_HVC_CALL: return "HVC_CALL";
        case EVT_COW_FAULT: return "COW_FAULT"; case EVT_NET_ALLOW: return "NET_ALLOW";
        case EVT_NET_DENY: return "NET_DENY"; case EVT_TRAP_KILL: return "TRAP_KILL";
        case EVT_WATCHDOG_KILL: return "WATCHDOG_KILL"; case EVT_ELF_LOAD: return "ELF_LOAD";
        case EVT_ELF_REJECT: return "ELF_REJECT"; case EVT_BILLING_CHARGE: return "BILLING_CHG";
        case EVT_AUTH_FAIL: return "AUTH_FAIL"; default: return "UNKNOWN";
    }
}

void audit_dump(void) {
    spin_lock(&audit_lock); uart_puts("\n=== [EL2 FLIGHT RECORDER] ===\n");
    uint32_t start = (ring_head > ring_count) ? (ring_head - ring_count) : 0;
    for (uint32_t i = 0; i < ring_count; i++) {
        audit_entry_t *e = &ring[(start + i) % AUDIT_CAP];
        uart_puts("  ["); uart_put_dec(e->timestamp_us); uart_puts(" us] CPU="); uart_put_dec(e->cpu);
        uart_puts(" VMID="); uart_put_dec(e->vmid); uart_puts(" | "); uart_puts(evt_name(e->type)); uart_puts("\n");
    }
    spin_unlock(&audit_lock);
}

void audit_dump_json_uart1(void) {
    spin_lock(&audit_lock); uart1_putc('[');
    uint32_t start = (ring_head > ring_count) ? (ring_head - ring_count) : 0;
    uint32_t show = (ring_count > 16) ? 16 : ring_count; start += (ring_count - show);
    for (uint32_t i = 0; i < show; i++) {
        audit_entry_t *e = &ring[(start + i) % AUDIT_CAP];
        if (i > 0) uart1_putc(',');
        uart1_puts("{\"ts_us\":"); uart1_put_dec(e->timestamp_us);
        uart1_puts(",\"cpu\":"); uart1_put_dec(e->cpu);
        uart1_puts(",\"vmid\":"); uart1_put_dec(e->vmid);
        uart1_puts(",\"event\":\""); uart1_puts(evt_name(e->type)); uart1_puts("\"}");
    }
    uart1_putc(']'); spin_unlock(&audit_lock);
}
