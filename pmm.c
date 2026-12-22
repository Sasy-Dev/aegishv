#include "pmm.h"
#include "common.h"
#include "spinlock.h"

static uint8_t page_used[PMM_MAX_PAGES];
static uint32_t used_pages = 0;
static spinlock_t pmm_lock = {0};

void pmm_init(void) {
    memset(page_used, 0, sizeof(page_used));
    used_pages = 0;
}

uint64_t pmm_alloc_page(void) {
    spin_lock(&pmm_lock);
    for (uint32_t i = 0; i < PMM_MAX_PAGES; i++) {
        if (!page_used[i]) {
            page_used[i] = 1;
            used_pages++;
            spin_unlock(&pmm_lock);
            uint64_t pa = PMM_POOL_BASE + ((uint64_t)i * PMM_PAGE_SIZE);
            memset((void *)pa, 0, PMM_PAGE_SIZE);
            return pa;
        }
    }
    spin_unlock(&pmm_lock);
    return 0;
}

void pmm_free_page(uint64_t pa) {
    if (pa < PMM_POOL_BASE) return;
    uint64_t idx = (pa - PMM_POOL_BASE) / PMM_PAGE_SIZE;
    spin_lock(&pmm_lock);
    if (idx < PMM_MAX_PAGES && page_used[idx]) {
        page_used[idx] = 0;
        used_pages--;
    }
    spin_unlock(&pmm_lock);
}

uint32_t pmm_used_count(void) { return used_pages; }
uint32_t pmm_free_count(void) { return PMM_MAX_PAGES - used_pages; }
