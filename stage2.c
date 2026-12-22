#include "stage2.h"
#include "pmm.h"
#include "common.h"

#define S2_DESC_TABLE    0x3ULL
#define S2_DESC_PAGE     0x3ULL
#define S2_AF            (1ULL << 10)
#define S2_SH_INNER      (3ULL << 8)
#define S2_AP_RO         (1ULL << 6)
#define S2_AP_RW         (3ULL << 6)
#define S2_MEM_NORMAL_WB (0xFULL << 2)
#define S2_XN            (1ULL << 54)

extern void clean_dcache_range(uint64_t addr, uint64_t size);

static uint64_t el2_l1_table[512]     __attribute__((aligned(4096)));
static uint8_t  shared_zero_page[4096] __attribute__((aligned(4096)));

void el2_mmu_init_tables(void) {
    memset(el2_l1_table, 0, sizeof(el2_l1_table));
    memset(shared_zero_page, 0, sizeof(shared_zero_page));
    el2_l1_table[0] = 0x00000000ULL | (1ULL << 54) | (1ULL << 53) | (1ULL << 10) | 0x1ULL;
    el2_l1_table[1] = 0x40000000ULL | (1ULL << 10) | (3ULL << 8) | (1ULL << 2) | 0x1ULL;
    el2_l1_table[256] = 0x4000000000ULL | (1ULL << 54) | (1ULL << 53) | (1ULL << 10) | 0x1ULL;
}

void el2_mmu_enable_cpu(void) {
    uint64_t mair = 0x000000000000FF00ULL;
    uint64_t tcr  = (25ULL << 0) | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) |
                    (0ULL << 14) | (2ULL << 16) | (1ULL << 23) | (1ULL << 31);
    uint64_t ttbr = (uint64_t)el2_l1_table;
    uint64_t sctlr;
    __asm__ volatile(
        "msr mair_el2, %0\nmsr tcr_el2, %1\nmsr ttbr0_el2, %2\n"
        "tlbi alle2\ndsb sy\nisb\n"
        : : "r"(mair), "r"(tcr), "r"(ttbr) : "memory"
    );
    __asm__ volatile("mrs %0, sctlr_el2" : "=r"(sctlr));
    sctlr |= (1ULL << 0) | (1ULL << 2) | (1ULL << 12);
    __asm__ volatile("msr sctlr_el2, %0\nisb\n" : : "r"(sctlr) : "memory");
}

static uint64_t perm_to_bits(int perm) {
    uint64_t base = S2_DESC_PAGE | S2_AF | S2_SH_INNER | S2_MEM_NORMAL_WB;
    if (perm == S2_PERM_RX)    return base | S2_AP_RO;
    if (perm == S2_PERM_RO_NX) return base | S2_AP_RO | S2_XN;
    return base | S2_AP_RW | S2_XN;
}

void stage2_init_cpu(void) {
    uint64_t vtcr = (25ULL << 0)  | (1ULL << 6)  | (1ULL << 8) | (1ULL << 10) |
                    (3ULL  << 12) | (0ULL << 14) | (2ULL << 16) | (1ULL << 31);
    __asm__ volatile("msr vtcr_el2, %0\nisb\n" : : "r"(vtcr) : "memory");
}
int stage2_vm_create(sandbox_vm_t *vm, uint16_t vmid) {
    memset(vm, 0, sizeof(*vm));
    vm->vmid = vmid;
    vm->l1_table = (uint64_t *)pmm_alloc_page();
    vm->l2_table = (uint64_t *)pmm_alloc_page();
    vm->l3_slot_table = (uint64_t *)pmm_alloc_page();
    vm->l3_wasm_mem_table = (uint64_t *)pmm_alloc_page();
    vm->l3_ring_table = (uint64_t *)pmm_alloc_page();
    vm->ring_pa = pmm_alloc_page();
    vm->memfs_pa = pmm_alloc_page();
    if (!vm->l1_table || !vm->l2_table || !vm->l3_slot_table ||
        !vm->l3_wasm_mem_table || !vm->l3_ring_table || !vm->ring_pa || !vm->memfs_pa) return -1;

    for (int i = 0; i < WASM_BUF_PAGES; i++) {
        vm->wasm_pages[i] = pmm_alloc_page();
        if (!vm->wasm_pages[i]) return -1;
    }

    vm->l1_table[1] = ((uint64_t)vm->l2_table) | S2_DESC_TABLE;
    vm->l2_table[2] = ((uint64_t)vm->l3_slot_table) | S2_DESC_TABLE;
    vm->l2_table[3] = ((uint64_t)vm->l3_wasm_mem_table) | S2_DESC_TABLE;
    vm->l2_table[4] = ((uint64_t)vm->l3_ring_table) | S2_DESC_TABLE;

    for (uint64_t i = 0; i < SANDBOX_RX_PAGES; i++) {
        vm->l3_slot_table[i] = (SANDBOX_BASE + i * 4096ULL) | perm_to_bits(S2_PERM_RX);
    }
    vm->l3_ring_table[0] = vm->ring_pa | perm_to_bits(S2_PERM_RW_NX);
    for (int i = 0; i < WASM_BUF_PAGES; i++) {
        vm->l3_ring_table[1 + i] = vm->wasm_pages[i] | perm_to_bits(S2_PERM_RO_NX);
    }
    ((aegis_ring_t *)vm->ring_pa)->magic = SHARED_RING_MAGIC;
    clean_dcache_range(SANDBOX_BASE, SANDBOX_RX_SIZE);
    stage2_vm_reset_cow(vm);
    return 0;
}

void stage2_vm_reset_cow(sandbox_vm_t *vm) {
    for (int i = 0; i < COW_STACK_PAGES; i++) {
        if (vm->stack_cow_pages[i]) { pmm_free_page(vm->stack_cow_pages[i]); vm->stack_cow_pages[i] = 0; }
        vm->l3_slot_table[SANDBOX_RX_PAGES + i] = ((uint64_t)shared_zero_page) | perm_to_bits(S2_PERM_RO_NX);
    }
    for (int i = 0; i < WASM_MEM_PAGES; i++) {
        if (vm->wasm_mem_cow_pages[i]) { pmm_free_page(vm->wasm_mem_cow_pages[i]); vm->wasm_mem_cow_pages[i] = 0; }
        vm->l3_wasm_mem_table[i] = ((uint64_t)shared_zero_page) | perm_to_bits(S2_PERM_RO_NX);
    }
    vm->cow_faults = 0; vm->memfs_ops = 0; vm->net_ops = 0;
    memset((void *)vm->memfs_pa, 0, 4096);
}

void stage2_vm_clear_elf(sandbox_vm_t *vm) {
    for (uint32_t i = 0; i < vm->elf_page_count; i++) {
        if (vm->elf_pages[i]) { pmm_free_page(vm->elf_pages[i]); vm->elf_pages[i] = 0; }
    }
    vm->elf_page_count = 0;
    for (int i = 256; i < 272; i++) vm->l3_slot_table[i] = 0;
}

int stage2_map_4k(sandbox_vm_t *vm, uint64_t ipa, uint64_t pa, int perm) {
    if (ipa >= SANDBOX_BASE && ipa < (SANDBOX_BASE + 0x200000UL)) {
        vm->l3_slot_table[(ipa >> 12) & 0x1FF] = pa | perm_to_bits(perm);
        clean_dcache_range(pa, 4096);
        return 0;
    }
    return -1;
}

int stage2_handle_cow_fault(sandbox_vm_t *vm, uint64_t ipa) {
    if (ipa >= SANDBOX_RW_BASE && ipa < (SANDBOX_RW_BASE + SANDBOX_RW_SIZE)) {
        uint32_t slot = (uint32_t)((ipa - SANDBOX_RW_BASE) >> 12);
        if (slot >= COW_STACK_PAGES || vm->stack_cow_pages[slot]) return 0;
        uint64_t new_pa = pmm_alloc_page();
        if (!new_pa) return 0;
        vm->stack_cow_pages[slot] = new_pa;
        vm->l3_slot_table[SANDBOX_RX_PAGES + slot] = new_pa | perm_to_bits(S2_PERM_RW_NX);
        vm->cow_faults++;
        __asm__ volatile("tlbi vmalls12e1\ndsb sy\nisb\n" : : : "memory");
        return 1;
    }
    if (ipa >= WASM_MEM_IPA && ipa < (WASM_MEM_IPA + WASM_MEM_MAX)) {
        uint32_t slot = (uint32_t)((ipa - WASM_MEM_IPA) >> 12);
        if (slot >= WASM_MEM_PAGES || vm->wasm_mem_cow_pages[slot]) return 0;
        uint64_t new_pa = pmm_alloc_page();
        if (!new_pa) return 0;
        vm->wasm_mem_cow_pages[slot] = new_pa;
        vm->l3_wasm_mem_table[slot] = new_pa | perm_to_bits(S2_PERM_RW_NX);
        vm->cow_faults++;
        __asm__ volatile("tlbi vmalls12e1\ndsb sy\nisb\n" : : : "memory");
        return 1;
    }
    return 0;
}

void stage2_vm_activate(sandbox_vm_t *vm) {
    uint64_t vttbr = ((uint64_t)vm->l1_table) | (((uint64_t)vm->vmid & 0xFFULL) << 48);
    uint64_t hcr = (1ULL << 31) | (1ULL << 4) | (1ULL << 1) | (1ULL << 0);
    __asm__ volatile("msr vttbr_el2, %0\nmsr hcr_el2, %1\ntlbi vmalls12e1\ndsb sy\nisb\n"
                     : : "r"(vttbr), "r"(hcr) : "memory");
}

void stage2_vm_deactivate(void) {
    uint64_t hcr = (1ULL << 31) | (1ULL << 1);
    __asm__ volatile("msr hcr_el2, %0\ndsb sy\nisb\n" : : "r"(hcr) : "memory");
}
