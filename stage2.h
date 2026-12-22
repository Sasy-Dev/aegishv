#ifndef STAGE2_H
#define STAGE2_H

#include <stdint.h>

#define SANDBOX_BASE      0x40400000UL
#define SANDBOX_RX_PAGES  8
#define SANDBOX_RX_SIZE   0x00008000UL
#define SANDBOX_RW_BASE   0x40408000UL
#define SANDBOX_RW_SIZE   0x00008000UL
#define SANDBOX_TOTAL_SZ  0x00010000UL
#define SANDBOX_STACK_TOP 0x40410000UL
#define SANDBOX_ELF_BASE  0x40500000UL
#define SANDBOX_ELF_MAX   0x00010000UL

#define S2_PERM_RX        1
#define S2_PERM_RO_NX     2
#define S2_PERM_RW_NX     3

#define COW_STACK_PAGES   8
#define WASM_MEM_PAGES    256
#define WASM_BUF_PAGES    16
#define MEMFS_MAX_FILES   8

typedef struct {
    char name[24];
    uint32_t size, used;
    char data[224];
} memfs_file_t;

typedef struct {
    uint16_t vmid;
    uint64_t *l1_table, *l2_table, *l3_slot_table, *l3_wasm_mem_table, *l3_ring_table;
    uint64_t ring_pa;
    uint64_t wasm_pages[WASM_BUF_PAGES];
    uint64_t memfs_pa;
    uint64_t stack_cow_pages[COW_STACK_PAGES];
    uint64_t wasm_mem_cow_pages[WASM_MEM_PAGES];
    uint32_t cow_faults, memfs_ops, net_ops;
    uint64_t elf_pages[16];
    uint32_t elf_page_count;
} sandbox_vm_t;

void el2_mmu_init_tables(void);
void el2_mmu_enable_cpu(void);
void stage2_init_cpu(void);
int  stage2_vm_create(sandbox_vm_t *vm, uint16_t vmid);
void stage2_vm_reset_cow(sandbox_vm_t *vm);
void stage2_vm_clear_elf(sandbox_vm_t *vm);
int  stage2_map_4k(sandbox_vm_t *vm, uint64_t ipa, uint64_t pa, int perm);
int  stage2_handle_cow_fault(sandbox_vm_t *vm, uint64_t ipa);
void stage2_vm_activate(sandbox_vm_t *vm);
void stage2_vm_deactivate(void);

#endif
