#include "acpi.h"
#include "fdt.h"
#include "common.h"

static int acpi_ok = 0;

static uint32_t u32_unaligned(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t u64_unaligned(const uint8_t *p) {
    return (uint64_t)u32_unaligned(p) | ((uint64_t)u32_unaligned(p + 4) << 32);
}

int acpi_is_active(void) { return acpi_ok; }

int acpi_init(uint64_t rsdp_addr) {
    if (!rsdp_addr) return -1;
    const uint8_t *rsdp = (const uint8_t *)rsdp_addr;
    if (strncmp((const char *)rsdp, "RSD PTR ", 8) != 0) return -2;

    uint8_t rev = rsdp[15];
    uint64_t xsdt_addr = (rev >= 2) ? u64_unaligned(rsdp + 24) : (uint64_t)u32_unaligned(rsdp + 16);
    if (!xsdt_addr) return -3;

    const uint8_t *xsdt = (const uint8_t *)xsdt_addr;
    uint32_t xsdt_len = u32_unaligned(xsdt + 4);
    int entry_sz = (strncmp((const char *)xsdt, "XSDT", 4) == 0) ? 8 : 4;

    acpi_ok = 1;
    for (uint32_t off = 36; off + (uint32_t)entry_sz <= xsdt_len; off += (uint32_t)entry_sz) {
        uint64_t tbl_addr = (entry_sz == 8) ? u64_unaligned(xsdt + off) : (uint64_t)u32_unaligned(xsdt + off);
        if (!tbl_addr) continue;
        const uint8_t *tbl = (const uint8_t *)tbl_addr;
        uint32_t tlen = u32_unaligned(tbl + 4);

        if (strncmp((const char *)tbl, "APIC", 4) == 0) { /* MADT */
            uint32_t p = 44;
            while (p + 2 <= tlen) {
                uint8_t type = tbl[p], len = tbl[p + 1];
                if (len < 2 || p + len > tlen) break;
                if (type == 0x0B && len >= 40) {        /* GICC */
                    uint64_t gicc = u64_unaligned(tbl + p + 32);
                    if (gicc) g_hw.gicc_base = gicc;
                } else if (type == 0x0C && len >= 16) { /* GICD */
                    uint64_t gicd = u64_unaligned(tbl + p + 8);
                    if (gicd) g_hw.gicd_base = gicd;
                } else if (type == 0x0E && len >= 12) { /* GICR */
                    uint64_t gicr = u64_unaligned(tbl + p + 4);
                    if (gicr) g_hw.gicr_base = gicr;
                }
                p += len;
            }
        } else if (strncmp((const char *)tbl, "MCFG", 4) == 0 && tlen >= 56) {
            uint64_t ecam = u64_unaligned(tbl + 44);
            if (ecam) g_hw.ecam_base = ecam;
        } else if (strncmp((const char *)tbl, "SPCR", 4) == 0 && tlen >= 52) {
            uint64_t uart = u64_unaligned(tbl + 44);
            if (uart) g_hw.uart0_base = uart;
        }
    }
    return 0;
}
