#ifndef ELF_LOADER_H
#define ELF_LOADER_H

#include <stdint.h>
#include "stage2.h"

extern const uint8_t sample_valid_elf64[];
extern const uint32_t sample_valid_elf64_len;
extern const uint8_t sample_evil_wx_elf64[];
extern const uint32_t sample_evil_wx_elf64_len;

int elf_load_into_vm(sandbox_vm_t *vm, const uint8_t *elf_buf, uint32_t len, uint64_t *out_entry);

#endif
