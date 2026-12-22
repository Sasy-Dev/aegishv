#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <stddef.h>

#define AEGIS_BOOT_MAGIC  0x414547424F4F5431ULL /* "AEGBOOT1" */
#define MAX_CPUS          4
#define SHARED_RING_IPA   0x40800000UL
#define WASM_BUF_IPA      0x40801000UL
#define WASM_BUF_MAX      0x00040000U
#define WASM_MEM_IPA      0x40600000UL
#define WASM_MEM_MAX      0x00200000U
#define SHARED_RING_MAGIC 0x41454753U
#define MAX_PROG_INSNS    23

typedef struct {
    uint64_t magic;
    uint64_t rsdp_addr;
    uint64_t fdt_addr;
    uint64_t ram_base;
    uint64_t ram_size;
} aegis_boot_info_t;

typedef enum {
    OP_HALT = 0, OP_COMPUTE = 1, OP_LOG = 2, OP_MEMFS_WRITE = 3,
    OP_MEMFS_READ = 4, OP_NET_DNS = 5, OP_INF_LOOP = 6,
    OP_ATTACK_EL2 = 7, OP_ATTACK_WX = 8
} aegis_op_t;

typedef struct { uint32_t op, arg1, arg2; char text[52]; } aegis_insn_t;

typedef struct {
    uint32_t magic, insn_count, resp_len, flags;
    aegis_insn_t prog[MAX_PROG_INSNS];
    uint32_t wasm_len;
    int32_t  wasm_ret;
    uint8_t  pad[40];
    char resp_buf[1536];
} aegis_ring_t;

void *memset(void *s, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int   strcmp(const char *a, const char *b);
int   strncmp(const char *a, const char *b, size_t n);
size_t strlen(const char *s);
uint64_t timer_freq(void);
uint64_t timer_ticks(void);
uint64_t timer_us(void);

static inline uint32_t cpu_id(void) {
    uint64_t v; __asm__ volatile("mrs %0, mpidr_el1" : "=r"(v)); return (uint32_t)(v & 0xFFU);
}
#endif
