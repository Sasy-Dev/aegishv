#include "gic_watchdog.h"
#include "fdt.h"
#include "common.h"

#define GICD_BASE        (g_hw.gicd_base)
#define GICC_BASE        (g_hw.gicc_base)
#define GICR_BASE        (g_hw.gicr_base)
#define GICR_STRIDE      0x00020000UL

#define GICD_CTLR        (*(volatile uint32_t *)(GICD_BASE + 0x000))
#define GICD_IGROUPR0    (*(volatile uint32_t *)(GICD_BASE + 0x080))
#define GICD_ISENABLER0  (*(volatile uint32_t *)(GICD_BASE + 0x100))
#define GICD_IPRIORITYR6 (*(volatile uint32_t *)(GICD_BASE + 0x418))
#define GICD_PIDR2       (*(volatile uint32_t *)(GICD_BASE + 0xFFE8))

#define GICC_CTLR        (*(volatile uint32_t *)(GICC_BASE + 0x000))
#define GICC_PMR         (*(volatile uint32_t *)(GICC_BASE + 0x004))
#define GICC_IAR         (*(volatile uint32_t *)(GICC_BASE + 0x00C))
#define GICC_EOIR        (*(volatile uint32_t *)(GICC_BASE + 0x010))
#define PPI_CNTHP_EL2    26U

static int gic_ver = 2;

int gic_get_version(void) { return gic_ver; }

void gic_init_global(void) {
    uint32_t rev = (GICD_PIDR2 >> 4) & 0xFU;
    gic_ver = (rev >= 3U) ? 3 : 2;
    if (gic_ver == 3) {
        GICD_CTLR = (1U << 4) | (1U << 1) | (1U << 0); /* ARE_NS | EnableGrp1NS | EnableGrp0 */
    } else {
        GICD_CTLR = 1;
    }
}

void gic_init_percpu(void) {
    if (gic_ver == 3) {
        uint64_t rbase = GICR_BASE + ((uint64_t)cpu_id() * GICR_STRIDE);
        volatile uint32_t *waker = (volatile uint32_t *)(rbase + 0x0014);
        *waker &= ~(1U << 1);
        while (*waker & (1U << 2)) {}

        uint64_t sgi = rbase + 0x10000UL;
        *(volatile uint32_t *)(sgi + 0x080) = 0xFFFFFFFFU; /* Group 1 Non-Secure */
        *(volatile uint32_t *)(sgi + 0x418) &= ~(0xFFU << 16);
        *(volatile uint32_t *)(sgi + 0x100) = (1U << PPI_CNTHP_EL2);

        uint64_t v = 0;
        __asm__ volatile("mrs %0, S3_4_C12_C9_5" : "=r"(v)); /* ICC_SRE_EL2 */
        v |= (1ULL << 0) | (1ULL << 3);
        __asm__ volatile("msr S3_4_C12_C9_5, %0\nisb\n" : : "r"(v));
        __asm__ volatile("msr S3_0_C12_C12_5, %0\n" : : "r"(1ULL)); /* ICC_SRE_EL1 */
        __asm__ volatile("msr S3_0_C4_C6_0, %0\n" : : "r"(0xFFULL)); /* ICC_PMR_EL1 */
        __asm__ volatile("msr S3_0_C12_C12_7, %0\nisb\n" : : "r"(1ULL)); /* ICC_IGRPEN1_EL1 */
    } else {
        GICD_IGROUPR0 = 0;
        GICD_IPRIORITYR6 &= ~(0xFFU << 16);
        GICD_ISENABLER0 = (1U << PPI_CNTHP_EL2);
        GICC_PMR = 0xFF;
        GICC_CTLR = 1;
    }
}

void watchdog_arm_ms(uint32_t ms) {
    uint64_t ticks = (timer_freq() / 1000ULL) * (uint64_t)ms;
    __asm__ volatile("msr cnthp_tval_el2, %0\nmov x0, #1\nmsr cnthp_ctl_el2, x0\nisb\n"
                     : : "r"(ticks) : "x0", "memory");
}

void watchdog_disarm(void) { __asm__ volatile("msr cnthp_ctl_el2, xzr\nisb\n" : : : "memory"); }

uint32_t gic_ack_irq(void) {
    if (gic_ver == 3) {
        uint64_t iar;
        __asm__ volatile("mrs %0, S3_0_C12_C12_0" : "=r"(iar));
        return (uint32_t)iar;
    }
    return GICC_IAR;
}

void gic_eoi_irq(uint32_t iar) {
    if (gic_ver == 3) {
        __asm__ volatile("msr S3_0_C12_C12_1, %0\nisb\n" : : "r"((uint64_t)iar));
    } else {
        GICC_EOIR = iar;
    }
}
