#ifndef FDT_H
#define FDT_H
#include <stdint.h>

typedef struct {
    int      fdt_found;
    uint64_t dtb_addr, ram_base, ram_size;
    uint64_t uart0_base, uart1_base;
    uint64_t gicd_base, gicc_base, gicr_base, ecam_base;
} hw_platform_t;

extern hw_platform_t g_hw;
void fdt_init(uint64_t dtb_ptr);
#endif
