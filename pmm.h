#ifndef PMM_H
#define PMM_H

#include <stdint.h>

#define PMM_POOL_BASE  0x41000000UL
#define PMM_PAGE_SIZE  16384UL
#define PMM_MAX_PAGES  16384U

void pmm_init(void);
uint64_t pmm_alloc_page(void);
void pmm_free_page(uint64_t pa);
uint32_t pmm_used_count(void);
uint32_t pmm_free_count(void);

#endif
