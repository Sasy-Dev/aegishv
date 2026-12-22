#include "memfs.h"
#include "common.h"

int memfs_write_file(sandbox_vm_t *vm, const char *name, const char *data, uint32_t len) {
    memfs_file_t *files = (memfs_file_t *)vm->memfs_pa;
    int free_idx = -1;
    for (int i = 0; i < MEMFS_MAX_FILES; i++) {
        if (files[i].used && strcmp(files[i].name, name) == 0) {
            free_idx = i;
            break;
        }
        if (!files[i].used && free_idx < 0) free_idx = i;
    }
    if (free_idx < 0) return -1;

    memset(&files[free_idx], 0, sizeof(memfs_file_t));
    files[free_idx].used = 1;
    for (int i = 0; i < 23 && name[i]; i++) files[free_idx].name[i] = name[i];
    if (len > 223) len = 223;
    memcpy(files[free_idx].data, data, len);
    files[free_idx].size = len;
    vm->memfs_ops++;
    return 0;
}

int memfs_read_file(sandbox_vm_t *vm, const char *name, char *out, uint32_t max_len) {
    memfs_file_t *files = (memfs_file_t *)vm->memfs_pa;
    for (int i = 0; i < MEMFS_MAX_FILES; i++) {
        if (files[i].used && strcmp(files[i].name, name) == 0) {
            uint32_t n = files[i].size;
            if (n >= max_len) n = max_len - 1;
            memcpy(out, files[i].data, n);
            out[n] = '\0';
            vm->memfs_ops++;
            return (int)n;
        }
    }
    return -1;
}
