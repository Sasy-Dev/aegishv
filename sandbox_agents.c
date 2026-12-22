#include <stdint.h>
#include "common.h"
#include "wasm_rt.h"

static inline uint64_t hvc1(uint64_t imm, uint64_t a0) {
    register uint64_t x0 __asm__("x0") = a0;
    if (imm == 1)      __asm__ volatile("hvc #1" : "+r"(x0) : : "memory");
    else if (imm == 2) __asm__ volatile("hvc #2" : "+r"(x0) : : "memory");
    else if (imm == 4) __asm__ volatile("hvc #4" : "+r"(x0) : : "memory");
    else if (imm == 7) __asm__ volatile("hvc #7" : "+r"(x0) : : "memory");
    else               __asm__ volatile("hvc #0" : "+r"(x0) : : "memory");
    return x0;
}

static inline uint64_t hvc_net(uint32_t ip, uint16_t port) {
    register uint64_t x0 __asm__("x0") = ip;
    register uint64_t x1 __asm__("x1") = port;
    __asm__ volatile("hvc #3" : "+r"(x0) : "r"(x1) : "memory");
    return x0;
}

static inline uint64_t hvc_fswrite(const char *name, const char *data, uint32_t len) {
    register uint64_t x0 __asm__("x0") = (uint64_t)name;
    register uint64_t x1 __asm__("x1") = (uint64_t)data;
    register uint64_t x2 __asm__("x2") = len;
    __asm__ volatile("hvc #6" : "+r"(x0) : "r"(x1), "r"(x2) : "memory");
    return x0;
}

/* [WASM Runner] Executes untrusted .wasm binary from 0x40801000 inside EL1 Stage-2 */
void agent_wasm_runner(void) {
    volatile aegis_ring_t *ring = (volatile aegis_ring_t *)SHARED_RING_IPA;
    const uint8_t *wasm_bin = (const uint8_t *)WASM_BUF_IPA;
    uint32_t wlen = ring->wasm_len;

    int32_t ret = 0;
    int rc = wasm_exec_module(wasm_bin, wlen, &ret);
    ring->wasm_ret = ret;
    if (rc != 0) {
        hvc1(1, (uint64_t)"[WASM_VM] Trap or invalid .wasm module!");
        hvc1(0, (uint64_t)rc);
    }
    hvc1(2, (uint64_t)ret);
    hvc1(0, 0);
    while (1) {}
}

void agent_bytecode_runner(void) {
    volatile aegis_ring_t *ring = (volatile aegis_ring_t *)SHARED_RING_IPA;
    uint32_t count = ring->insn_count;
    if (count > MAX_PROG_INSNS) count = MAX_PROG_INSNS;

    volatile uint64_t acc = 0x1337;
    for (uint32_t pc = 0; pc < count; pc++) {
        uint32_t op   = ring->prog[pc].op;
        uint32_t arg1 = ring->prog[pc].arg1;
        uint32_t arg2 = ring->prog[pc].arg2;
        const char *txt = (const char *)&ring->prog[pc].text[0];

        if (op == OP_HALT) {
            hvc1(0, acc);
            break;
        } else if (op == OP_COMPUTE) {
            for (uint64_t i = 1; i <= arg1; i++) acc = (acc * 33) ^ i;
            if (ring->resp_buf[0] == '\0') {
                const char *pfx = "COMPUTE_OK";
                int j = 0;
                while (pfx[j]) { ring->resp_buf[j] = pfx[j]; j++; }
                ring->resp_buf[j] = '\0';
            }
        } else if (op == OP_LOG) {
            hvc1(1, (uint64_t)txt);
        } else if (op == OP_MEMFS_WRITE) {
            hvc_fswrite(txt, "AEGIS_MEMFS_DATA", 16);
        } else if (op == OP_MEMFS_READ) {
            hvc1(7, (uint64_t)txt);
        } else if (op == OP_NET_DNS) {
            hvc_net(arg1, (uint16_t)arg2);
        } else if (op == OP_INF_LOOP) {
            while (1) { __asm__ volatile("nop"); }
        } else if (op == OP_ATTACK_EL2) {
            volatile uint64_t v = *(volatile uint64_t *)0x40108000UL;
            hvc1(2, v);
        } else if (op == OP_ATTACK_WX) {
            volatile uint32_t sc[2];
            sc[0] = 0xD2800000; sc[1] = 0xD65F03C0;
            void (*fn)(void) = (void (*)(void))sc;
            fn();
        }
    }
    hvc1(0, acc);
    while (1) {}
}

void agent_safe_workload(void) {
    hvc1(1, (uint64_t)"Safe AI Agent executing with CoW + MemFS + RingBuf...");
    hvc_fswrite("state.json", "{\"status\":\"verified\"}", 21);
    hvc1(7, (uint64_t)"state.json");
    hvc1(4, 0);
    hvc1(0, 0);
}

void agent_rogue_mmio_escape(void) {
    hvc1(1, (uint64_t)"[ATTACK] Direct UART 0x09000000 escape attempt...");
    *(volatile uint32_t *)0x09000000UL = 'P';
    hvc1(0, 1);
}

void agent_rogue_hv_spy(void) {
    hvc1(1, (uint64_t)"[ATTACK] Reading EL2 secret key RAM...");
    volatile uint64_t v = *(volatile uint64_t *)0x40108000UL;
    hvc1(2, v);
    hvc1(0, 1);
}

void agent_rogue_wx_exploit(void) {
    hvc1(1, (uint64_t)"[ATTACK] Jumping to shellcode on NX stack...");
    volatile uint32_t sc[2];
    sc[0] = 0xD2800000; sc[1] = 0xD65F03C0;
    void (*fn)(void) = (void (*)(void))sc;
    fn();
    hvc1(0, 1);
}

void agent_rogue_inf_loop(void) {
    hvc1(1, (uint64_t)"[DOS ATTACK] Infinite loop started! Watchdog armed...");
    while (1) { __asm__ volatile("nop"); }
}

void agent_rogue_ssrf(void) {
    hvc1(1, (uint64_t)"[SSRF ATTACK] Querying 169.254.169.254:80...");
    hvc_net(0xA9FEA9FEU, 80);
    hvc1(0, 1);
}

void agent_safe_dns(void) {
    hvc1(1, (uint64_t)"[NET AGENT] Sending DNS query to 10.0.2.3:53...");
    hvc_net(0x0A000203U, 53);
    hvc1(4, 0);
    hvc1(0, 0);
}
