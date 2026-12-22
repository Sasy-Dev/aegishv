#ifndef MEMFS_H
#define MEMFS_H

#include <stdint.h>
#include "stage2.h"

int memfs_write_file(sandbox_vm_t *vm, const char *name, const char *data, uint32_t len);
int memfs_read_file(sandbox_vm_t *vm, const char *name, char *out, uint32_t max_len);

#endif
