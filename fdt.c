#include "fdt.h"
#include "common.h"

hw_platform_t g_hw = {
    0, 0, 0x40000000UL, 0x08000000UL, 0x09000000UL,
    0x09040000UL, 0x08000000UL, 0x08010000UL, 0x080A0000UL, 0x4010000000ULL
};

static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static uint64_t be64(const uint8_t *p) { return ((uint64_t)be32(p)<<32)|be32(p+4); }
static int has_substr(const char *hay, uint32_t hlen, const char *needle) {
    uint32_t nlen = (uint32_t)strlen(needle);
    if (nlen > hlen) return 0;
    for (uint32_t i = 0; i <= hlen - nlen; i++) if (strncmp(hay + i, needle, nlen) == 0) return 1;
    return 0;
}

void fdt_init(uint64_t dtb_ptr) {
    uint64_t cand = dtb_ptr ? dtb_ptr : 0x40000000UL;
    const uint8_t *b = (const uint8_t *)cand;
    if (be32(b) != 0xD00DFEEDU) {
        b = (const uint8_t *)0x40000000UL;
        if (be32(b) != 0xD00DFEEDU) return;
        cand = 0x40000000UL;
    }
    g_hw.fdt_found = 1; g_hw.dtb_addr = cand;
    uint32_t p = be32(b + 8), off_str = be32(b + 12), tot = be32(b + 4);
    int depth = 0, uart_cnt = 0, is_uart=0, is_gicv3=0, is_gicv2=0, is_ecam=0, is_mem=0, has_reg=0;
    uint64_t r0 = 0, r1 = 0, r2 = 0;

    while (p + 4 <= tot) {
        uint32_t tok = be32(b + p); p += 4;
        if (tok == 1) {
            const char *name = (const char *)(b + p);
            is_uart = is_gicv3 = is_gicv2 = is_ecam = is_mem = has_reg = 0; r0 = r1 = r2 = 0;
            if (strncmp(name, "memory@", 7) == 0) is_mem = 1;
            p = (p + (uint32_t)strlen(name) + 4U) & ~3U; depth++;
        } else if (tok == 2) {
            if (has_reg) {
                if (is_uart) { if (uart_cnt == 0) g_hw.uart0_base = r0; else if (uart_cnt == 1) g_hw.uart1_base = r0; uart_cnt++; }
                else if (is_gicv3) { g_hw.gicd_base = r0; if (r2) g_hw.gicr_base = r2; }
                else if (is_gicv2) { g_hw.gicd_base = r0; if (r2) g_hw.gicc_base = r2; }
                else if (is_ecam)  { g_hw.ecam_base = r0; }
                else if (is_mem && r1 > 0) { g_hw.ram_base = r0; g_hw.ram_size = r1; }
            }
            if (--depth <= 0) break;
        } else if (tok == 3) {
            uint32_t plen = be32(b + p), noff = be32(b + p + 4); p += 8;
            const char *pname = (const char *)(b + off_str + noff); const uint8_t *pval = b + p;
            if (strcmp(pname, "compatible") == 0) {
                if (has_substr((const char *)pval, plen, "arm,pl011")) is_uart = 1;
                if (has_substr((const char *)pval, plen, "arm,gic-v3")) is_gicv3 = 1;
                if (has_substr((const char *)pval, plen, "arm,cortex-a15-gic")) is_gicv2 = 1;
                if (has_substr((const char *)pval, plen, "pci-host-ecam-generic")) is_ecam = 1;
            } else if (strcmp(pname, "reg") == 0 && plen >= 16) {
                has_reg = 1; r0 = be64(pval); r1 = be64(pval + 8);
                if (plen >= 24) r2 = be64(pval + 16);
            }
            p += (plen + 3U) & ~3U;
        } else if (tok == 9) break;
    }
}
