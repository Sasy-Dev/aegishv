#ifndef NVME_H
#define NVME_H
#include <stdint.h>

int  nvme_init(void);
int  nvme_is_ready(void);
const char *nvme_model_name(void);
int  nvme_write_sector(uint64_t lba, const void *buf512);
int  nvme_read_sector(uint64_t lba, void *buf512);
#endif
