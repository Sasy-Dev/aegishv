#include "pci.h"
#include "fdt.h"
#include "common.h"

#define REG32(b, o) (*(volatile uint32_t *)((b) + (o)))
#define REG16(b, o) (*(volatile uint16_t *)((b) + (o)))

extern uint32_t el2_safe_read32(uint64_t addr);

uint64_t g_virtio_pci_cfg = 0;
uint64_t g_virtio_pci_bars[6] = {0};
uint64_t g_nvme_bar0 = 0;

static void assign_bars(uint64_t cfg, uint32_t *next_bar, uint64_t out_bars[6]) {
    for (int b = 0; b < 6; ) {
        uint32_t orig = REG32(cfg, 0x10 + b * 4);
        REG32(cfg, 0x10 + b * 4) = 0xFFFFFFFFU;
        uint32_t mask = REG32(cfg, 0x10 + b * 4);
        REG32(cfg, 0x10 + b * 4) = orig;
        if (mask == 0 || (mask & 1U)) { b++; continue; }
        uint32_t sz = (~(mask & ~0xFU)) + 1U;
        if (sz < 0x1000U) sz = 0x1000U;
        *next_bar = (*next_bar + sz - 1U) & ~(sz - 1U);
        REG32(cfg, 0x10 + b * 4) = *next_bar;
        if (out_bars) out_bars[b] = *next_bar;
        if ((mask & 6U) == 4U && b < 5) { REG32(cfg, 0x10 + (b + 1) * 4) = 0; b += 2; }
        else b++;
        *next_bar += sz;
    }
    REG16(cfg, 0x04) |= (1U << 1) | (1U << 2);
}

void pci_scan_ecam(void) {
    uint64_t ecam = g_hw.ecam_base;
    if (el2_safe_read32(ecam) == 0xFFFFFFFFU) {
        ecam = 0x3F000000ULL;
        if (el2_safe_read32(ecam) == 0xFFFFFFFFU) return;
    }
    uint32_t next_bar = 0x10000000U;
    for (uint32_t dev = 0; dev < 32; dev++) {
        uint64_t cfg = ecam + ((uint64_t)dev << 15);
        uint32_t id = REG32(cfg, 0x00);
        if (id == 0xFFFFFFFFU) continue;
        uint16_t vid = (uint16_t)(id & 0xFFFFU), did = (uint16_t)(id >> 16);
        uint32_t cls = REG32(cfg, 0x08) >> 8;

        if (vid == 0x1AF4U && (did == 0x1041U || did == 0x1000U) && !g_virtio_pci_cfg) {
            g_virtio_pci_cfg = cfg;
            assign_bars(cfg, &next_bar, g_virtio_pci_bars);
        } else if (cls == 0x010802U && !g_nvme_bar0) { /* NVMe PCIe Controller */
            uint64_t bars[6] = {0};
            assign_bars(cfg, &next_bar, bars);
            g_nvme_bar0 = bars[0];
        }
    }
}
