#include "nvme.h"
#include "pci.h"
#include "pmm.h"
#include "common.h"
#include "spinlock.h"

#define NVME_REG32(o) (*(volatile uint32_t *)(nvme_bar + (o)))
#define NVME_REG64(o) (*(volatile uint64_t *)(nvme_bar + (o)))

typedef struct { uint32_t dw[16]; } __attribute__((packed)) nvme_sqe_t;
typedef struct { uint32_t dw[4]; }  __attribute__((packed)) nvme_cqe_t;

extern void clean_dcache_range(uint64_t addr, uint64_t size);

static uint64_t nvme_bar = 0;
static uint32_t dstrd_bytes = 4;
static int nvme_ready = 0;
static spinlock_t nvme_lock = {0};
static char model_str[44];

static nvme_sqe_t *asq = 0, *iosq = 0;
static nvme_cqe_t *acq = 0, *iocq = 0;
static uint8_t *dma_buf = 0;

static uint16_t asq_tail = 0, acq_head = 0, acq_phase = 1, cid_seq = 1;
static uint16_t iosq_tail = 0, iocq_head = 0, iocq_phase = 1;

static void sq_doorbell(uint16_t qid, uint16_t val) {
    NVME_REG32(0x1000UL + (2U * qid) * dstrd_bytes) = val;
}
static void cq_doorbell(uint16_t qid, uint16_t val) {
    NVME_REG32(0x1000UL + (2U * qid + 1U) * dstrd_bytes) = val;
}

static int submit_sync(nvme_sqe_t *sq, nvme_cqe_t *cq, uint16_t qid,
                       uint16_t *tail, uint16_t *head, uint16_t *phase, nvme_sqe_t *cmd) {
    uint16_t slot = *tail;
    cmd->dw[0] = (cmd->dw[0] & 0xFFFFU) | ((uint32_t)(cid_seq++) << 16);
    sq[slot] = *cmd;
    clean_dcache_range((uint64_t)&sq[slot], sizeof(nvme_sqe_t));
    *tail = (uint16_t)((slot + 1U) & 15U);
    __asm__ volatile("dsb sy" ::: "memory");
    sq_doorbell(qid, *tail);

    uint64_t t0 = timer_us();
    while ((timer_us() - t0) < 500000ULL) {
        __asm__ volatile("dc civac, %0\ndsb sy\n" : : "r"(&cq[*head]) : "memory");
        uint32_t dw3 = cq[*head].dw[3];
        if (((dw3 >> 16) & 1U) == *phase) {
            uint16_t st = (uint16_t)(dw3 >> 17);
            *head = (uint16_t)((*head + 1U) & 15U);
            if (*head == 0) *phase ^= 1U;
            cq_doorbell(qid, *head);
            return (st == 0) ? 0 : -2;
        }
        __asm__ volatile("yield");
    }
    return -1;
}

int nvme_init(void) {
    nvme_ready = 0;
    if (!g_nvme_bar0) return -1;
    nvme_bar = g_nvme_bar0;

    uint64_t cap = NVME_REG64(0x00);
    dstrd_bytes = 4U << ((uint32_t)(cap >> 32) & 0xFU);

    NVME_REG32(0x14) &= ~1U; /* CC.EN = 0 */
    uint64_t t0 = timer_us();
    while (NVME_REG32(0x1C) & 1U) { if ((timer_us() - t0) > 500000ULL) return -2; }

    asq = (nvme_sqe_t *)pmm_alloc_page(); acq = (nvme_cqe_t *)pmm_alloc_page();
    iosq = (nvme_sqe_t *)pmm_alloc_page(); iocq = (nvme_cqe_t *)pmm_alloc_page();
    dma_buf = (uint8_t *)pmm_alloc_page();
    if (!asq || !acq || !iosq || !iocq || !dma_buf) return -3;

    NVME_REG32(0x24) = (15U << 16) | 15U; /* AQA: 16 entries each */
    NVME_REG64(0x28) = (uint64_t)asq;
    NVME_REG64(0x30) = (uint64_t)acq;
    NVME_REG32(0x14) = (4U << 20) | (6U << 16) | 1U; /* IOCQES=16B, IOSQES=64B, EN=1 */

    t0 = timer_us();
    while (!(NVME_REG32(0x1C) & 1U)) { if ((timer_us() - t0) > 500000ULL) return -4; }

    nvme_sqe_t cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.dw[0] = 0x06; cmd.dw[6] = (uint32_t)(uint64_t)dma_buf;
    cmd.dw[7] = (uint32_t)((uint64_t)dma_buf >> 32); cmd.dw[10] = 1; /* Identify Controller */
    if (submit_sync(asq, acq, 0, &asq_tail, &acq_head, &acq_phase, &cmd) != 0) return -5;

    for (int i = 0; i < 40; i++) model_str[i] = (char)dma_buf[24 + i];
    model_str[40] = '\0';
    for (int i = 39; i >= 0 && model_str[i] == ' '; i--) model_str[i] = '\0';

    memset(&cmd, 0, sizeof(cmd));
    cmd.dw[0] = 0x05; cmd.dw[6] = (uint32_t)(uint64_t)iocq; cmd.dw[7] = (uint32_t)((uint64_t)iocq >> 32);
    cmd.dw[10] = (15U << 16) | 1U; cmd.dw[11] = 1U; /* Create IO CQ #1 */
    if (submit_sync(asq, acq, 0, &asq_tail, &acq_head, &acq_phase, &cmd) != 0) return -6;

    memset(&cmd, 0, sizeof(cmd));
    cmd.dw[0] = 0x01; cmd.dw[6] = (uint32_t)(uint64_t)iosq; cmd.dw[7] = (uint32_t)((uint64_t)iosq >> 32);
    cmd.dw[10] = (15U << 16) | 1U; cmd.dw[11] = (1U << 16) | 1U; /* Create IO SQ #1 */
    if (submit_sync(asq, acq, 0, &asq_tail, &acq_head, &acq_phase, &cmd) != 0) return -7;

    nvme_ready = 1;
    return 0;
}

int nvme_is_ready(void) { return nvme_ready; }
const char *nvme_model_name(void) { return model_str; }

int nvme_write_sector(uint64_t lba, const void *buf512) {
    if (!nvme_ready) return -1;
    spin_lock(&nvme_lock);
    memcpy(dma_buf, buf512, 512);
    clean_dcache_range((uint64_t)dma_buf, 512);
    nvme_sqe_t cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.dw[0] = 0x01; cmd.dw[1] = 1;
    cmd.dw[6] = (uint32_t)(uint64_t)dma_buf; cmd.dw[7] = (uint32_t)((uint64_t)dma_buf >> 32);
    cmd.dw[10] = (uint32_t)lba; cmd.dw[11] = (uint32_t)(lba >> 32); cmd.dw[12] = 0;
    int r = submit_sync(iosq, iocq, 1, &iosq_tail, &iocq_head, &iocq_phase, &cmd);
    spin_unlock(&nvme_lock);
    return r;
}

int nvme_read_sector(uint64_t lba, void *buf512) {
    if (!nvme_ready) return -1;
    spin_lock(&nvme_lock);
    nvme_sqe_t cmd; memset(&cmd, 0, sizeof(cmd));
    cmd.dw[0] = 0x02; cmd.dw[1] = 1;
    cmd.dw[6] = (uint32_t)(uint64_t)dma_buf; cmd.dw[7] = (uint32_t)((uint64_t)dma_buf >> 32);
    cmd.dw[10] = (uint32_t)lba; cmd.dw[11] = (uint32_t)(lba >> 32); cmd.dw[12] = 0;
    int rc = submit_sync(iosq, iocq, 1, &iosq_tail, &iocq_head, &iocq_phase, &cmd);
    if (rc == 0) {
        __asm__ volatile("dc civac, %0\ndsb sy\n" : : "r"(dma_buf) : "memory");
        memcpy(buf512, dma_buf, 512);
    }
    spin_unlock(&nvme_lock);
    return rc;
}
