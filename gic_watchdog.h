#ifndef GIC_WATCHDOG_H
#define GIC_WATCHDOG_H
#include <stdint.h>

void gic_init_global(void);
void gic_init_percpu(void);
int  gic_get_version(void);
void watchdog_arm_ms(uint32_t ms);
void watchdog_disarm(void);
uint32_t gic_ack_irq(void);
void gic_eoi_irq(uint32_t iar);
#endif
