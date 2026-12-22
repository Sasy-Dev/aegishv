#include <stdint.h>
#include "common.h"
#include "fdt.h"
#include "acpi.h"
#include "pci.h"
#include "nvme.h"
#include "crypto_auth.h"
#include "spinlock.h"
#include "uart.h"
#include "pmm.h"
#include "pmu_audit.h"
#include "gic_watchdog.h"
#include "stage2.h"
#include "memfs.h"
#include "billing.h"
#include "elf_loader.h"
#include "virtio_net.h"
#include "net_fw.h"
#include "wasm_samples.h"

typedef struct { uint64_t regs[13]; } hv_host_ctx_t;
typedef struct { uint64_t x[31], elr_el2, spsr_el2, esr_el2, far_el2, hpfar_el2; } trap_frame_t;
typedef struct {
    volatile uint32_t pending, done;
    uint64_t entry_ipa;
    tenant_t *tenant;
    int reset_cow, quiet, rc;
    uint64_t cycles, exec_us, cost_uusd;
} cpu_job_t;

extern int enter_sandbox_el1(uint64_t entry_ipa, uint64_t sp_ipa, hv_host_ctx_t *ctx);
extern int psci_cpu_on(uint64_t target_cpu, uint64_t entry, uint64_t ctx_id);
extern void clean_dcache_range(uint64_t addr, uint64_t size);
extern void _secondary_start(void);
extern void agent_wasm_runner(void);
extern void agent_bytecode_runner(void);
extern void agent_safe_workload(void);
extern void agent_rogue_mmio_escape(void);
extern void agent_rogue_hv_spy(void);
extern void agent_rogue_wx_exploit(void);
extern void agent_rogue_inf_loop(void);
extern void agent_rogue_ssrf(void);
extern void agent_safe_dns(void);

static const char hv_secret_token[] = "HV_MASTER_KEY_DO_NOT_LEAK_2026";
static sandbox_vm_t vms[MAX_CPUS];
static sandbox_vm_t *active_vm[MAX_CPUS];
static tenant_t *active_tenant[MAX_CPUS];
static uint32_t active_hvc_count[MAX_CPUS];
static int active_quiet[MAX_CPUS];
static volatile uint32_t cpu_online[MAX_CPUS];
static cpu_job_t cpu_jobs[MAX_CPUS];
static uint32_t online_count = 1, next_rr_cpu = 0;
static spinlock_t console_lock = {0};

static inline uint64_t read_current_el(void) {
    uint64_t v; __asm__ volatile("mrs %0, CurrentEL" : "=r"(v)); return (v >> 2) & 0x3;
}

static const char *translate_guest_str(sandbox_vm_t *vm, uint64_t ptr) {
    if (ptr >= SANDBOX_BASE && ptr < SANDBOX_RW_BASE) return (const char *)ptr;
    if (ptr >= SANDBOX_RW_BASE && ptr < (SANDBOX_RW_BASE + SANDBOX_RW_SIZE)) {
        uint32_t slot = (uint32_t)((ptr - SANDBOX_RW_BASE) >> 12);
        if (vm->stack_cow_pages[slot]) return (const char *)(vm->stack_cow_pages[slot] + (ptr & 0xFFFUL));
        return (const char *)ptr;
    }
    if (ptr >= SHARED_RING_IPA && ptr < (SHARED_RING_IPA + 4096UL)) return (const char *)(vm->ring_pa + (ptr - SHARED_RING_IPA));
    return 0;
}

static void load_wasm_into_vm(sandbox_vm_t *vm, const uint8_t *wasm_bytes, uint32_t len) {
    if (len > WASM_BUF_MAX) len = WASM_BUF_MAX;
    for (int i = 0; i < WASM_BUF_PAGES; i++) {
        uint32_t off = (uint32_t)i * 4096U;
        if (off >= len) break;
        uint32_t chunk = (len - off > 4096U) ? 4096U : (len - off);
        memcpy((void *)vm->wasm_pages[i], wasm_bytes + off, chunk);
        clean_dcache_range(vm->wasm_pages[i], chunk);
    }
    aegis_ring_t *r = (aegis_ring_t *)vm->ring_pa;
    r->wasm_len = len; r->wasm_ret = 0;
}

int el2_irq_dispatch(trap_frame_t *tf) {
    uint32_t cid = cpu_id(), iar = gic_ack_irq(), intid = iar & 0x3FFU;
    gic_eoi_irq(iar);
    if (intid == 26U) {
        watchdog_disarm();
        if (!active_quiet[cid]) {
            spin_lock(&console_lock);
            uart_puts("\n  [EL2 WATCHDOG CPU="); uart_put_dec(cid); uart_puts("] PREEMPTED!\n");
            spin_unlock(&console_lock);
        }
        audit_log(active_vm[cid]->vmid, EVT_WATCHDOG_KILL, tf->elr_el2, 0);
        return -3;
    }
    return 0;
}

int el2_sync_dispatch(trap_frame_t *tf) {
    uint32_t cid = cpu_id();
    sandbox_vm_t *vm = active_vm[cid];
    tenant_t *t = active_tenant[cid];
    uint64_t ec = (tf->esr_el2 >> 26) & 0x3F, iss = tf->esr_el2 & 0x1FFFFFFULL;

    if (ec == 0x16) {
        uint64_t imm = iss & 0xFFFF;
        active_hvc_count[cid]++;
        audit_log(vm->vmid, EVT_HVC_CALL, imm, tf->x[0]);
        if (imm == 0) return 1;
        if (imm == 1) {
            const char *msg = translate_guest_str(vm, tf->x[0]);
            if (!msg) return -2;
            if (!active_quiet[cid]) {
                spin_lock(&console_lock);
                uart_puts("  [CPU"); uart_put_dec(cid); uart_puts(" VMID"); uart_put_dec(vm->vmid); uart_puts("] ");
                for (int i = 0; i < 100 && msg[i]; i++) uart_putc(msg[i]);
                uart_puts("\n"); spin_unlock(&console_lock);
            }
            tf->x[0] = 0; return 0;
        }
        if (imm == 2) { tf->x[0] = 0; return 0; }
        if (imm == 3) {
            if (t && !t->allow_net) return -5;
            watchdog_disarm();
            int rc = net_fw_handle_dns_query(vm, (uint32_t)tf->x[0], (uint16_t)tf->x[1], active_quiet[cid]);
            watchdog_arm_ms(t ? t->watchdog_ms : 25);
            if (rc < 0) return rc;
            tf->x[0] = 0; return 0;
        }
        if (imm == 4) { tf->x[0] = 0; return 0; }
        if (imm == 6) {
            const char *nm = translate_guest_str(vm, tf->x[0]), *dt = translate_guest_str(vm, tf->x[1]);
            if (!nm || !dt) return -2;
            memfs_write_file(vm, nm, dt, (uint32_t)tf->x[2]);
            tf->x[0] = 0; return 0;
        }
        if (imm == 7) {
            const char *nm = translate_guest_str(vm, tf->x[0]);
            if (!nm) return -2;
            memfs_read_file(vm, nm, ((aegis_ring_t *)vm->ring_pa)->resp_buf, 224);
            tf->x[0] = 0; return 0;
        }
        if (imm == 9) { /* Outbound HTTPS Tool-Calling Proxy */
            if (t && !t->allow_net) return -5;
            const char *url = translate_guest_str(vm, tf->x[0]);
            if (!url) return -2;
            watchdog_disarm();
            int rc = net_fw_handle_http_proxy(vm, url, active_quiet[cid]);
            watchdog_arm_ms(t ? t->watchdog_ms : 35);
            if (rc < 0) return rc;
            tf->x[0] = (uint64_t)rc; return 0;
        }
        return -1;
    }

    uint64_t sctlr_el1; __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr_el1));
    uint64_t ipa = ((sctlr_el1 & 1ULL) == 0) ? tf->far_el2
                   : (((tf->hpfar_el2 & 0xFFFFFFFFFF0ULL) << 8) | (tf->far_el2 & 0xFFFULL));
    if (ec == 0x24 && (iss & (1ULL << 6))) {
        if (!t || vm->cow_faults < t->max_cow_pages) {
            if (stage2_handle_cow_fault(vm, ipa)) { audit_log(vm->vmid, EVT_COW_FAULT, ipa, vm->cow_faults); return 0; }
        }
    }
    if (!active_quiet[cid]) {
        spin_lock(&console_lock);
        uart_puts("\n  [EL2 TRAP] EC="); uart_put_hex(ec); uart_puts(" IPA="); uart_put_hex(ipa);
        uart_puts(" -> KILLED\n"); spin_unlock(&console_lock);
    }
    audit_log(vm->vmid, EVT_TRAP_KILL, ec, ipa);
    return -1;
}
void el2_fatal_panic(uint64_t esr, uint64_t elr, uint64_t far) {
    spin_lock(&console_lock);
    uart_puts("\n[FATAL EL2 PANIC] ESR="); uart_put_hex(esr);
    uart_puts(" ELR="); uart_put_hex(elr); uart_puts(" FAR="); uart_put_hex(far); uart_puts("\n");
    spin_unlock(&console_lock);
    while (1) { __asm__ volatile("wfe"); }
}

static int execute_on_current_cpu(sandbox_vm_t *vm, tenant_t *t, uint64_t entry_ipa,
                                  int reset_cow, int quiet, uint64_t *out_cyc,
                                  uint64_t *out_us, uint64_t *out_cost) {
    uint32_t cid = cpu_id(); hv_host_ctx_t host_ctx;
    active_vm[cid] = vm; active_tenant[cid] = t;
    active_hvc_count[cid] = 0; active_quiet[cid] = quiet;
    if (reset_cow) stage2_vm_reset_cow(vm);
    aegis_ring_t *r = (aegis_ring_t *)vm->ring_pa;
    memset(r->resp_buf, 0, sizeof(r->resp_buf)); r->resp_len = 0;

    stage2_vm_activate(vm);
    audit_log(vm->vmid, EVT_VM_BOOT, entry_ipa, cid);
    uint64_t c0 = pmu_read_cycles(), t0 = timer_us();
    watchdog_arm_ms(t ? t->watchdog_ms : 25);
    int rc = enter_sandbox_el1(entry_ipa, SANDBOX_STACK_TOP, &host_ctx);
    watchdog_disarm();
    uint64_t t1 = timer_us(), c1 = pmu_read_cycles();
    stage2_vm_deactivate();

    *out_cyc = c1 - c0; *out_us = t1 - t0;
    *out_cost = t ? billing_charge(t, *out_cyc, vm->cow_faults, vm->memfs_ops, vm->net_ops, rc < 0) : 0;
    if (t) audit_log(vm->vmid, EVT_BILLING_CHARGE, *out_cost, (uint64_t)t->balance_microusd);
    return rc;
}

static int dispatch_vm_to_cpu(uint32_t target_cpu, tenant_t *t, uint64_t entry_ipa,
                              int reset_cow, int quiet, uint64_t *out_cyc,
                              uint64_t *out_us, uint64_t *out_cost) {
    if (target_cpu == 0 || target_cpu >= online_count)
        return execute_on_current_cpu(&vms[0], t, entry_ipa, reset_cow, quiet, out_cyc, out_us, out_cost);
    cpu_job_t *j = &cpu_jobs[target_cpu];
    j->done = 0; j->entry_ipa = entry_ipa; j->tenant = t; j->reset_cow = reset_cow; j->quiet = quiet;
    __asm__ volatile("dsb sy" ::: "memory"); j->pending = 1;
    __asm__ volatile("dsb sy\nsev\n" ::: "memory");
    while (!j->done) __asm__ volatile("yield");
    *out_cyc = j->cycles; *out_us = j->exec_us; *out_cost = j->cost_uusd;
    return j->rc;
}

void secondary_hv_main(uint64_t cid) {
    el2_mmu_enable_cpu(); pmu_init(); gic_init_percpu(); stage2_init_cpu();
    cpu_online[cid] = 1;
    __asm__ volatile("dsb sy\nsev\n" ::: "memory");
    while (1) {
        if (cpu_jobs[cid].pending) {
            cpu_job_t *j = &cpu_jobs[cid]; j->pending = 0;
            j->rc = execute_on_current_cpu(&vms[cid], j->tenant, j->entry_ipa,
                                           j->reset_cow, j->quiet, &j->cycles, &j->exec_us, &j->cost_uusd);
            __asm__ volatile("dsb sy" ::: "memory"); j->done = 1;
            __asm__ volatile("dsb sy\nsev\n" ::: "memory");
        }
        __asm__ volatile("wfe");
    }
}

static void boot_secondary_cores(void) {
    cpu_online[0] = 1;
    for (uint32_t i = 1; i < MAX_CPUS; i++) {
        if (psci_cpu_on(i, (uint64_t)_secondary_start, i) == 0) {
            uint64_t t0 = timer_us();
            while (!cpu_online[i] && (timer_us() - t0) < 200000ULL) __asm__ volatile("yield");
            if (cpu_online[i]) online_count++;
        }
    }
}

static uint32_t compile_script(const char *s, aegis_ring_t *r) {
    uint32_t n = 0;
    while (*s && n < MAX_PROG_INSNS - 1) {
        while (*s == ' ' || *s == ';') s++;
        if (!*s) break;
        aegis_insn_t *ins = &r->prog[n]; memset(ins, 0, sizeof(*ins));
        if (strncmp(s, "COMPUTE ", 8) == 0) {
            s += 8; uint32_t val = 0;
            while (*s >= '0' && *s <= '9') { val = val * 10 + (uint32_t)(*s - '0'); s++; }
            ins->op = OP_COMPUTE; ins->arg1 = val ? val : 1000; n++;
        } else if (strncmp(s, "LOG ", 4) == 0) {
            s += 4; ins->op = OP_LOG; int k = 0; while (*s && *s != ';' && k < 50) ins->text[k++] = *s++; n++;
        } else if (strncmp(s, "WRITE ", 6) == 0) {
            s += 6; ins->op = OP_MEMFS_WRITE; int k = 0; while (*s && *s != ';' && *s != ' ' && k < 22) ins->text[k++] = *s++; n++;
        } else if (strncmp(s, "READ ", 5) == 0) {
            s += 5; ins->op = OP_MEMFS_READ; int k = 0; while (*s && *s != ';' && *s != ' ' && k < 22) ins->text[k++] = *s++; n++;
        } else if (strncmp(s, "SSRF", 4) == 0) { s += 4; ins->op = OP_NET_DNS; ins->arg1 = 0xA9FEA9FEU; ins->arg2 = 80; n++; }
        else if (strncmp(s, "DNS", 3) == 0)   { s += 3; ins->op = OP_NET_DNS; ins->arg1 = 0x0A000203U; ins->arg2 = 53; n++; }
        else if (strncmp(s, "LOOP", 4) == 0)  { s += 4; ins->op = OP_INF_LOOP; n++; }
        else if (strncmp(s, "SPY", 3) == 0)   { s += 3; ins->op = OP_ATTACK_EL2; n++; }
        else if (strncmp(s, "WX", 2) == 0)    { s += 2; ins->op = OP_ATTACK_WX; n++; }
        else if (strncmp(s, "EXIT", 4) == 0)  { s += 4; ins->op = OP_HALT; n++; break; }
        while (*s && *s != ';') s++;
    }
    r->prog[n].op = OP_HALT; r->insn_count = n + 1;
    return r->insn_count;
}

static uint8_t hex_nib(char c) {
    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
    if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
    return 0xFF;
}

static void emit_json_body(sandbox_vm_t *vm, uint32_t cid, tenant_t *t, int rc,
                           uint64_t cyc, uint64_t us, uint64_t cost, int include_wasm_ret) {
    aegis_ring_t *r = (aegis_ring_t *)vm->ring_pa;
    const char *st = (rc > 0) ? "CLEAN_EXIT" : (rc == -3) ? "WATCHDOG_KILLED" :
                     (rc == -4) ? "FIREWALL_BLOCKED" : (rc == -5) ? "TIER_FORBIDDEN" : "SECURITY_KILLED";
    uart1_puts("{\"status\":\""); uart1_puts(st);
    uart1_puts("\",\"cpu\":"); uart1_put_dec(cid);
    uart1_puts(",\"vmid\":"); uart1_put_dec(vm->vmid);
    uart1_puts(",\"tenant\":\""); uart1_puts(t->api_key);
    uart1_puts("\",\"cycles\":"); uart1_put_dec(cyc);
    uart1_puts(",\"exec_us\":"); uart1_put_dec(us);
    uart1_puts(",\"cow_pages\":"); uart1_put_dec(vm->cow_faults);
    uart1_puts(",\"cost_microusd\":"); uart1_put_dec(cost);
    uart1_puts(",\"balance_microusd\":"); uart1_put_dec((uint64_t)t->balance_microusd);
    if (include_wasm_ret) {
        uart1_puts(",\"wasm_return\":");
        if (r->wasm_ret < 0) { uart1_putc('-'); uart1_put_dec((uint64_t)(-r->wasm_ret)); }
        else uart1_put_dec((uint64_t)r->wasm_ret);
    }
    uart1_puts(",\"output\":\"");
    for (int i = 0; i < 600 && r->resp_buf[i]; i++) {
        char c = r->resp_buf[i];
        if (c == '"' || c == '\\') uart1_putc('\''); else if (c >= 32) uart1_putc(c);
    }
    uart1_puts("\"}");
}
static void handle_api_line(char *line) {
        if (strncmp(line, "STATUS_JSON", 11) == 0) {
        uart1_puts("{\"version\":\"1.2.0\",\"el\":"); uart1_put_dec(read_current_el());
        uart1_puts(",\"gic\":"); uart1_put_dec((uint64_t)gic_get_version());
        uart1_puts(",\"fdt\":"); uart1_put_dec((uint64_t)g_hw.fdt_found);
        uart1_puts(",\"cores\":"); uart1_put_dec(online_count);
        uart1_puts(",\"pmm_used\":"); uart1_put_dec(pmm_used_count());
        uart1_puts(",\"pmm_total\":"); uart1_put_dec(PMM_MAX_PAGES);
        uart1_puts(",\"nic\":\""); uart1_puts(virtio_net_is_ready() ? virtio_net_transport_name() : "Offline");
        uart1_puts("\",\"audit\":"); audit_dump_json_uart1(); uart1_puts("}\n"); return;
    }
    if (strncmp(line, "AUTH_RUN ", 9) == 0 || strncmp(line, "AUTH_WASM ", 10) == 0) {
        int is_wasm = (line[5] == 'W'); const char *p = line + (is_wasm ? 10 : 9);
        char key[24], ts_s[24], sig[68]; int ki=0, ti=0, si=0;
        while (*p && *p != ' ' && ki < 23) key[ki++] = *p++; key[ki]=0; while (*p==' ') p++;
        while (*p && *p != ' ' && ti < 23) ts_s[ti++] = *p++; ts_s[ti]=0; while (*p==' ') p++;
        while (*p && *p != ' ' && si < 65) sig[si++] = *p++; sig[si]=0; while (*p==' ') p++;
        uint64_t ts = 0; for (int i=0; ts_s[i]>='0'&&ts_s[i]<='9'; i++) ts = ts*10 + (uint64_t)(ts_s[i]-'0');
        int err = 200; tenant_t *t = billing_auth(key, &err);
        if (!t) { uart1_puts(err==402 ? "{\"error\":\"PAYMENT_REQUIRED\",\"code\":402}\n":"{\"error\":\"UNAUTHORIZED\",\"code\":401}\n"); return; }
        if (ts <= t->last_ts || !hmac_verify_hex(t->hmac_secret, ts_s, p, sig)) {
            audit_log(0, EVT_AUTH_FAIL, ts, 403); uart1_puts("{\"error\":\"INVALID_HMAC_OR_REPLAY\",\"code\":403}\n"); return;
        }
        t->last_ts = ts; uint32_t target_cpu = next_rr_cpu; next_rr_cpu = (next_rr_cpu + 1) % online_count;
        sandbox_vm_t *vm = &vms[target_cpu]; stage2_vm_reset_cow(vm);
        if (is_wasm) {
            uint8_t *wasm_up = (uint8_t *)0x45400000UL; uint32_t wl=0;
            while (p[0] && p[1] && wl < WASM_BUF_MAX) {
                uint8_t hi=hex_nib(p[0]), lo=hex_nib(p[1]); if (hi==0xFF||lo==0xFF) break;
                wasm_up[wl++] = (uint8_t)((hi<<4)|lo); p += 2;
            }
            load_wasm_into_vm(vm, wasm_up, wl);
        } else compile_script(p, (aegis_ring_t *)vm->ring_pa);
        uint64_t cyc=0, us=0, cost=0;
        int rc = dispatch_vm_to_cpu(target_cpu, t, (uint64_t)(is_wasm ? agent_wasm_runner : agent_bytecode_runner), 0, 1, &cyc, &us, &cost);
        emit_json_body(vm, target_cpu, t, rc, cyc, us, cost, is_wasm); uart1_putc('\n'); return;
    }
        if (strncmp(line, "ADMIN_ADD_TENANT ", 17) == 0) {
        const char *p = line + 17;
        char adm_k[24], nk[24], ns[40], nm[20]; uint32_t tier = 0; int64_t bal = 0;
        int i;
        for (i=0; *p && *p!=' ' && i<23; i++) adm_k[i]=*p++; adm_k[i]=0; while(*p==' ') p++;
        for (i=0; *p && *p!=' ' && i<23; i++) nk[i]=*p++;    nk[i]=0;    while(*p==' ') p++;
        for (i=0; *p && *p!=' ' && i<39; i++) ns[i]=*p++;    ns[i]=0;    while(*p==' ') p++;
        while (*p>='0' && *p<='9') { tier = tier*10 + (uint32_t)(*p-'0'); p++; } while(*p==' ') p++;
        while (*p>='0' && *p<='9') { bal = bal*10 + (*p-'0'); p++; } while(*p==' ') p++;
        for (i=0; *p && *p!=' ' && i<19; i++) nm[i]=*p++;    nm[i]=0;
        int err = 200; tenant_t *adm = billing_auth(adm_k, &err);
        if (!adm || adm->tier != TIER_ENTERPRISE) { uart1_puts("{\"error\":\"ADMIN_FORBIDDEN\",\"code\":403}\n"); return; }
        if (billing_add_tenant(nk, ns, nm, tier, bal) == 0) {
            uart1_puts("{\"status\":\"TENANT_CREATED\",\"api_key\":\""); uart1_puts(nk); uart1_puts("\"}\n");
        } else uart1_puts("{\"error\":\"TENANT_LIMIT_OR_EXISTS\",\"code\":400}\n");
        return;
    }
    if (strncmp(line, "NVME_SAVE", 9) == 0) {
        int rc = billing_save_nvme();
        uart1_puts(rc == 0 ? "{\"status\":\"NVME_SAVED\"}\n" : "{\"error\":\"NVME_ERROR\",\"code\":500}\n");
        return;
    }
    if (strncmp(line, "BILLING", 7) == 0) { billing_dump_json_uart1(); return; }
    if (strncmp(line, "TOPUP ", 6) == 0) {
        char key[24]; int ki = 0; const char *p = line + 6;
        while (*p && *p != ' ' && ki < 23) key[ki++] = *p++;
        key[ki] = '\0'; while (*p == ' ') p++;
        int64_t amt = 0; while (*p >= '0' && *p <= '9') { amt = amt * 10 + (*p - '0'); p++; }
        if (billing_topup(key, amt) == 0) uart1_puts("{\"status\":\"TOPUP_OK\"}\n");
        else uart1_puts("{\"error\":\"INVALID_KEY_OR_AMOUNT\",\"code\":400}\n");
        return;
    }
    if (strncmp(line, "RUN_BATCH ", 10) == 0) {
        char key[24]; int ki = 0; const char *p = line + 10;
        while (*p && *p != ' ' && ki < 23) key[ki++] = *p++;
        key[ki] = '\0'; while (*p == ' ') p++;
        int err = 200; tenant_t *t = billing_auth(key, &err);
        if (!t) { uart1_puts(err == 402 ? "{\"error\":\"PAYMENT_REQUIRED\",\"code\":402}\n" : "{\"error\":\"UNAUTHORIZED\",\"code\":401}\n"); return; }

        uint32_t cnt = (online_count > MAX_CPUS) ? MAX_CPUS : online_count;
        uint64_t wall0 = timer_us();
        for (uint32_t i = 0; i < cnt; i++) { stage2_vm_reset_cow(&vms[i]); compile_script(p, (aegis_ring_t *)vms[i].ring_pa); }
        for (uint32_t i = 1; i < cnt; i++) {
            cpu_jobs[i].done = 0; cpu_jobs[i].entry_ipa = (uint64_t)agent_bytecode_runner;
            cpu_jobs[i].tenant = t; cpu_jobs[i].reset_cow = 0; cpu_jobs[i].quiet = 1;
            __asm__ volatile("dsb sy" ::: "memory"); cpu_jobs[i].pending = 1;
        }
        __asm__ volatile("dsb sy\nsev\n" ::: "memory");
        uint64_t c0_cyc = 0, c0_us = 0, c0_cost = 0;
        int c0_rc = execute_on_current_cpu(&vms[0], t, (uint64_t)agent_bytecode_runner, 0, 1, &c0_cyc, &c0_us, &c0_cost);
        for (uint32_t i = 1; i < cnt; i++) while (!cpu_jobs[i].done) __asm__ volatile("yield");
        uart1_puts("{\"batch_cores\":"); uart1_put_dec(cnt);
        uart1_puts(",\"wall_us\":"); uart1_put_dec(timer_us() - wall0); uart1_puts(",\"results\":[");
        emit_json_body(&vms[0], 0, t, c0_rc, c0_cyc, c0_us, c0_cost, 0);
        for (uint32_t i = 1; i < cnt; i++) {
            uart1_putc(',');
            emit_json_body(&vms[i], i, t, cpu_jobs[i].rc, cpu_jobs[i].cycles, cpu_jobs[i].exec_us, cpu_jobs[i].cost_uusd, 0);
        }
        uart1_puts("]}\n"); return;
    }
    if (strncmp(line, "RUN_WASM ", 9) == 0) {
        char key[24]; int ki = 0; const char *p = line + 9;
        while (*p && *p != ' ' && ki < 23) key[ki++] = *p++;
        key[ki] = '\0'; while (*p == ' ') p++;
        int err = 200; tenant_t *t = billing_auth(key, &err);
        if (!t) { uart1_puts(err == 402 ? "{\"error\":\"PAYMENT_REQUIRED\",\"code\":402}\n" : "{\"error\":\"UNAUTHORIZED\",\"code\":401}\n"); return; }
        uint8_t *wasm_upload = (uint8_t *)0x45400000UL; uint32_t wlen = 0;
        while (p[0] && p[1] && wlen < WASM_BUF_MAX) {
            uint8_t hi = hex_nib(p[0]), lo = hex_nib(p[1]);
            if (hi == 0xFF || lo == 0xFF) break;
            wasm_upload[wlen++] = (uint8_t)((hi << 4) | lo); p += 2;
        }
        uint32_t target_cpu = next_rr_cpu; next_rr_cpu = (next_rr_cpu + 1) % online_count;
        sandbox_vm_t *vm = &vms[target_cpu];
        stage2_vm_reset_cow(vm); load_wasm_into_vm(vm, wasm_upload, wlen);
        uint64_t cyc = 0, us = 0, cost = 0;
        int rc = dispatch_vm_to_cpu(target_cpu, t, (uint64_t)agent_wasm_runner, 0, 1, &cyc, &us, &cost);
        emit_json_body(vm, target_cpu, t, rc, cyc, us, cost, 1); uart1_putc('\n'); return;
    }
    if (strncmp(line, "RUN ", 4) == 0) {
        char key[24]; int ki = 0; const char *p = line + 4;
        while (*p && *p != ' ' && ki < 23) key[ki++] = *p++;
        key[ki] = '\0'; while (*p == ' ') p++;
        int err = 200; tenant_t *t = billing_auth(key, &err);
        if (!t) { uart1_puts(err == 402 ? "{\"error\":\"PAYMENT_REQUIRED\",\"code\":402}\n" : "{\"error\":\"UNAUTHORIZED\",\"code\":401}\n"); return; }
        uint32_t target_cpu = next_rr_cpu; next_rr_cpu = (next_rr_cpu + 1) % online_count;
        sandbox_vm_t *vm = &vms[target_cpu];
        stage2_vm_reset_cow(vm); compile_script(p, (aegis_ring_t *)vm->ring_pa);
        uint64_t cyc = 0, us = 0, cost = 0;
        int rc = dispatch_vm_to_cpu(target_cpu, t, (uint64_t)agent_bytecode_runner, 0, 1, &cyc, &us, &cost);
        emit_json_body(vm, target_cpu, t, rc, cyc, us, cost, 0); uart1_putc('\n'); return;
    }
    uart1_puts("{\"error\":\"UNKNOWN_CMD\",\"code\":400}\n");
}

static void tcp_api_dispatch(char *line, char *out_buf, int out_max) {
    uart1_capture_start(out_buf, out_max);
    handle_api_line(line);
    (void)uart1_capture_stop();
}

static void run_cli_single(uint32_t vmid_idx, const char *name, uint64_t entry, tenant_t *t, int reset_cow) {
    uint64_t cyc = 0, us = 0, cost = 0;
    uart_puts("\n>>> Spawning [VMID "); uart_put_dec(vms[vmid_idx].vmid);
    uart_puts(" | "); uart_puts(t->name); uart_puts("]: "); uart_puts(name); uart_puts("\n");
    int rc = execute_on_current_cpu(&vms[vmid_idx], t, entry, reset_cow, 0, &cyc, &us, &cost);
    uart_puts("<<< Status: ");
    uart_puts(rc > 0 ? "CLEAN EXIT" : (rc == -3 ? "WATCHDOG" : (rc == -4 ? "FIREWALL BLOCKED" : "KILLED")));
    uart_puts(" | Exec: "); uart_put_dec(us); uart_puts(" us | CoW: "); uart_put_dec(vms[vmid_idx].cow_faults);
    uart_puts(" | Cost: "); uart_put_dec(cost); uart_puts(" uUSD\n");
}

static void print_banner(void) {
    uart_puts("\n==============================================================\n");
    uart_puts("  AegisHV v3.0 - Cloud Server Bare-Metal OS (GICv2/v3 + PCIe)\n");
    uart_puts("==============================================================\n");
    uart_puts("HW Discovery    : "); uart_puts(acpi_is_active() ? "ACPI+UEFI" : (g_hw.fdt_found ? "FDT" : "Default"));
    uart_puts(" | NVMe: "); uart_puts(nvme_is_ready() ? nvme_model_name() : "None"); uart_puts("\nEL Mode         : EL"); uart_put_dec(read_current_el());
    uart_puts(" | Interrupt Ctrl: GICv"); uart_put_dec((uint64_t)gic_get_version());
    uart_puts(" | Cores: "); uart_put_dec(online_count);
    uart_puts("\nNetwork NIC     : ");
    if (virtio_net_is_ready()) {
        uint8_t mac[6]; virtio_net_get_mac(mac);
        uart_puts(virtio_net_transport_name()); uart_puts(" READY ("); uart_put_mac(mac);
        uart_puts(") | TCP API :9001");
    } else uart_puts("Offline");
    uart_puts("\nUART1 Fallback  : "); uart_puts(uart1_is_ready() ? "ACTIVE :9000" : "Disabled");
    uart_puts("\n==============================================================\n");
}

static void print_menu(void) {
    uart_puts("\n[1] Safe AI  [5] Watchdog  [6] ELF64  [7] SSRF  [8] DNS  [9] Audit  [W] WASM  [N] NVMe Test\nAegisHV> ");
}

void hv_main(uint64_t boot_arg) {
    if (boot_arg && ((aegis_boot_info_t *)boot_arg)->magic == AEGIS_BOOT_MAGIC) {
        aegis_boot_info_t *bi = (aegis_boot_info_t *)boot_arg;
        fdt_init(bi->fdt_addr);
        acpi_init(bi->rsdp_addr);
    } else {
        fdt_init(boot_arg);
    }
    el2_mmu_init_tables(); el2_mmu_enable_cpu();
    pmm_init(); pmu_init(); gic_init_global(); gic_init_percpu(); stage2_init_cpu();
    uart_init_api(); pci_scan_ecam(); virtio_net_init(); net_fw_init_arp(); nvme_init(); billing_init();
    for (uint16_t i = 0; i < MAX_CPUS; i++) stage2_vm_create(&vms[i], (uint16_t)(i + 1));
    boot_secondary_cores(); print_banner(); print_menu();

    char *api_buf = (char *)0x45000000UL; int api_len = 0;
    while (1) {
        char ch;
        if (uart_try_getc(&ch)) {
            uart_putc(ch); uart_putc('\n');
            int err = 0; tenant_t *pro = billing_auth("sk-pro-001", &err), *ent = billing_auth("sk-ent-999", &err);
            if (ch == '1') run_cli_single(0, "Safe AI+MemFS", (uint64_t)agent_safe_workload, pro, 1);
            else if (ch == '5') run_cli_single(1, "Loop Watchdog", (uint64_t)agent_rogue_inf_loop, pro, 1);
            else if (ch == '6') {
                uint64_t entry = 0;
                if (elf_load_into_vm(&vms[0], sample_valid_elf64, sample_valid_elf64_len, &entry) == 0)
                    run_cli_single(0, "Dynamic ELF64", entry, ent, 1);
            }
            else if (ch == '7') run_cli_single(0, "SSRF Trap", (uint64_t)agent_rogue_ssrf, ent, 1);
            else if (ch == '8') run_cli_single(1, "Virtio DNS", (uint64_t)agent_safe_dns, ent, 1);
            else if (ch == '9') { audit_dump(); billing_dump(); }
            else if (ch == 'W' || ch == 'w') {
                stage2_vm_reset_cow(&vms[0]); load_wasm_into_vm(&vms[0], sample_fib_wasm, sizeof(sample_fib_wasm));
                run_cli_single(0, "WASM Fib(10)", (uint64_t)agent_wasm_runner, pro, 0);
            }
            else if (ch == 'N' || ch == 'n') {
                if (!nvme_is_ready()) uart_puts("  [NVMe] No PCIe NVMe SSD detected.\n");
                else {
                    char wblk[512], rblk[512]; memset(wblk, 0, 512); memset(rblk, 0, 512);
                    memcpy(wblk, "AEGIS_NVME_PERSIST_OK_2026", 27);
                    int wrc = nvme_write_sector(1, wblk), rrc = nvme_read_sector(1, rblk);
                    uart_puts("  [NVMe DB] Loaded="); uart_put_dec((uint64_t)billing_loaded_from_nvme()); uart_puts(" Saves="); uart_put_dec(billing_nvme_saves()); uart_puts("\n  [NVMe LBA=1] Write="); uart_put_dec((uint64_t)(wrc == 0));
                    uart_puts(" Read="); uart_put_dec((uint64_t)(rrc == 0));
                    uart_puts(" Data=\""); uart_puts(rblk); uart_puts("\"\n");
                }
            }
            print_menu();
        }
        net_fw_poll_tcp_api(tcp_api_dispatch);
        while (uart1_try_getc(&ch)) {
            if (ch == '\r') continue;
            if (ch == '\n') { api_buf[api_len] = '\0'; if (api_len > 0) handle_api_line(api_buf); api_len = 0; }
            else if (api_len < (int)999999) api_buf[api_len++] = ch;
        }
    }
}
