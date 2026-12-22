#include "elf_loader.h"
#include "pmm.h"
#include "common.h"
#include "uart.h"
#include "pmu_audit.h"

#define ET_EXEC     2
#define EM_AARCH64  183
#define PT_LOAD     1
#define PF_X        1
#define PF_W        2

static uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

int elf_load_into_vm(sandbox_vm_t *vm, const uint8_t *buf, uint32_t len, uint64_t *out_entry) {
    if (len < 64) return -1;
    if (buf[0] != 0x7F || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') return -1;
    if (buf[4] != 2 || buf[5] != 1) return -2;

    uint16_t e_type = rd16(buf + 16), e_machine = rd16(buf + 18);
    uint64_t e_entry = rd64(buf + 24), e_phoff = rd64(buf + 32);
    uint16_t e_phentsz = rd16(buf + 54), e_phnum = rd16(buf + 56);

    if (e_type != ET_EXEC || e_machine != EM_AARCH64) return -3;
    stage2_vm_clear_elf(vm);

    for (uint16_t i = 0; i < e_phnum; i++) {
        uint64_t off = e_phoff + ((uint64_t)i * e_phentsz);
        if (off + 56 > len) return -4;

        uint32_t p_type = rd32(buf + off + 0), p_flags = rd32(buf + off + 4);
        uint64_t p_offset = rd64(buf + off + 8), p_vaddr = rd64(buf + off + 16);
        uint64_t p_filesz = rd64(buf + off + 32), p_memsz = rd64(buf + off + 40);

        if (p_type != PT_LOAD) continue;
        if ((p_flags & PF_W) && (p_flags & PF_X)) {
            uart_puts("  [ELF64 LOADER] REJECTED: Segment violates W^X (PF_W|PF_X)\n");
            audit_log(vm->vmid, EVT_ELF_REJECT, p_vaddr, p_flags);
            return -5;
        }
        if (p_vaddr < SANDBOX_ELF_BASE || (p_vaddr + p_memsz) > (SANDBOX_ELF_BASE + SANDBOX_ELF_MAX)) return -6;
        if (p_offset + p_filesz > len) return -7;

        int perm = (p_flags & PF_X) ? S2_PERM_RX : ((p_flags & PF_W) ? S2_PERM_RW_NX : S2_PERM_RO_NX);
        uint64_t page_start = p_vaddr & ~0xFFFULL;
        uint64_t page_end   = (p_vaddr + p_memsz + 0xFFFULL) & ~0xFFFULL;

        for (uint64_t cur = page_start; cur < page_end; cur += 4096ULL) {
            if (vm->elf_page_count >= 16) return -8;
            uint64_t pa = pmm_alloc_page();
            if (!pa) return -9;
            vm->elf_pages[vm->elf_page_count++] = pa;

            uint64_t seg_end = p_vaddr + p_filesz;
            uint64_t copy_start = (cur > p_vaddr) ? cur : p_vaddr;
            uint64_t copy_end   = ((cur + 4096ULL) < seg_end) ? (cur + 4096ULL) : seg_end;
            if (copy_end > copy_start) {
                memcpy((void *)(pa + (copy_start - cur)), buf + p_offset + (copy_start - p_vaddr), copy_end - copy_start);
            }
            stage2_map_4k(vm, cur, pa, perm);
        }
    }

    *out_entry = e_entry;
    audit_log(vm->vmid, EVT_ELF_LOAD, e_entry, len);
    return 0;
}

const uint8_t sample_valid_elf64[] = {
    0x7F,'E','L','F',2,1,1,0, 0,0,0,0,0,0,0,0, 0x02,0x00,0xB7,0x00, 0x01,0x00,0x00,0x00,
    0x00,0x00,0x50,0x40,0,0,0,0, 0x40,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,
    0x40,0,0x38,0,0x01,0, 0,0,0,0,0,0,
    0x01,0,0,0, 0x05,0,0,0, 0x80,0,0,0,0,0,0,0,
    0x00,0x00,0x50,0x40,0,0,0,0, 0x00,0x00,0x50,0x40,0,0,0,0,
    0x2C,0,0,0,0,0,0,0, 0x2C,0,0,0,0,0,0,0, 0,0x10,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,
    0x00,0xC0,0x80,0xD2, 0x00,0x10,0xA8,0xF2, 0xA1,0x88,0x89,0xD2, 0xC1,0xC8,0xA6,0xF2,
    0x81,0x46,0xC7,0xF2, 0xE1,0x69,0xE9,0xF2, 0x01,0x00,0x00,0xF9, 0x1F,0x08,0x00,0xB9,
    0x82,0x00,0x00,0xD4, 0xE0,0x03,0x1F,0xAA, 0x02,0x00,0x00,0xD4
};
const uint32_t sample_valid_elf64_len = sizeof(sample_valid_elf64);

const uint8_t sample_evil_wx_elf64[] = {
    0x7F,'E','L','F',2,1,1,0, 0,0,0,0,0,0,0,0, 0x02,0,0xB7,0, 1,0,0,0,
    0,0,0x50,0x40,0,0,0,0, 0x40,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,
    0x40,0,0x38,0,1,0, 0,0,0,0,0,0,
    1,0,0,0, 7,0,0,0, 0x80,0,0,0,0,0,0,0,
    0,0,0x50,0x40,0,0,0,0, 0,0,0x50,0x40,0,0,0,0, 4,0,0,0,0,0,0,0, 4,0,0,0,0,0,0,0,
    0,0x10,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0x02,0,0,0xD4
};
const uint32_t sample_evil_wx_elf64_len = sizeof(sample_evil_wx_elf64);
