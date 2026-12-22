#include "virtio_net.h"
#include "fdt.h"
#include "pci.h"
#include "common.h"
#include "spinlock.h"

#define VIRTIO_MMIO_BASE   0x0A000000UL
#define VIRTIO_MMIO_STRIDE 0x200UL
#define VIRTIO_MAGIC       0x74726976U
#define PCIE_ECAM_HIGH     (g_hw.ecam_base)
#define PCIE_ECAM_LOW      0x3F000000ULL
#define PCIE_MMIO_BASE     0x10000000U
#define QSIZE              16

#define REG32(b, o) (*(volatile uint32_t *)((b) + (o)))
#define REG16(b, o) (*(volatile uint16_t *)((b) + (o)))
#define REG8(b, o)  (*(volatile uint8_t  *)((b) + (o)))

extern uint32_t el2_safe_read32(uint64_t addr);

typedef struct { uint64_t addr; uint32_t len; uint16_t flags; uint16_t next; } __attribute__((packed)) vring_desc_t;
typedef struct { uint16_t flags; uint16_t idx; uint16_t ring[QSIZE]; } __attribute__((packed)) vring_avail_t;
typedef struct { uint32_t id; uint32_t len; } __attribute__((packed)) vring_used_elem_t;
typedef struct { uint16_t flags; uint16_t idx; vring_used_elem_t ring[QSIZE]; } __attribute__((packed)) vring_used_t;
typedef struct {
    vring_desc_t desc[QSIZE] __attribute__((aligned(16)));
    vring_avail_t avail      __attribute__((aligned(2)));
    uint8_t pad[4096];
    vring_used_t used        __attribute__((aligned(4)));
} __attribute__((aligned(4096))) virtqueue_mem_t;

static virtqueue_mem_t rx_q, tx_q;
static uint8_t rx_bufs[QSIZE][2048] __attribute__((aligned(16)));
static uint8_t tx_buf[2048]         __attribute__((aligned(16)));
static uint64_t mmio_base = 0, pci_common = 0, pci_notify = 0, pci_devcfg = 0;
static uint32_t pci_notify_mult = 0;
static uint16_t pci_rx_noff = 0, pci_tx_noff = 0;
static int is_pci = 0, net_ready = 0;
static uint8_t nic_mac[6];
static uint16_t rx_last_used = 0, tx_last_used = 0;
static spinlock_t nic_lock = {0};

static void notify_q(uint32_t qidx) {
    if (is_pci) {
        uint16_t noff = (qidx == 0) ? pci_rx_noff : pci_tx_noff;
        *(volatile uint16_t *)(pci_notify + (uint64_t)noff * pci_notify_mult) = (uint16_t)qidx;
    } else {
        REG32(mmio_base, 0x050) = qidx;
    }
}

static int init_virtio_pci_scan(uint64_t unused) {
    (void)unused;
    if (!g_virtio_pci_cfg) return -1;
    uint64_t cfg = g_virtio_pci_cfg;
    uint8_t cap = REG8(cfg, 0x34);
    while (cap != 0) {
        if (REG8(cfg, cap) == 0x09U) {
            uint8_t ctype = REG8(cfg, cap + 3), bar = REG8(cfg, cap + 4);
            uint32_t off = REG32(cfg, cap + 8);
            if (bar < 6 && g_virtio_pci_bars[bar]) {
                uint64_t addr = g_virtio_pci_bars[bar] + off;
                if (ctype == 1) pci_common = addr;
                else if (ctype == 2) { pci_notify = addr; pci_notify_mult = REG32(cfg, cap + 16); }
                else if (ctype == 4) pci_devcfg = addr;
            }
        }
        cap = REG8(cfg, cap + 1);
    }
    if (pci_common && pci_notify) { is_pci = 1; return 0; }
    return -1;
}

static void setup_queue(uint32_t qidx, virtqueue_mem_t *vq) {
    uint64_t d = (uint64_t)&vq->desc, a = (uint64_t)&vq->avail, u = (uint64_t)&vq->used;
    if (is_pci) {
        REG16(pci_common, 0x16) = (uint16_t)qidx;
        REG16(pci_common, 0x18) = QSIZE;
        REG32(pci_common, 0x20) = (uint32_t)d; REG32(pci_common, 0x24) = (uint32_t)(d >> 32);
        REG32(pci_common, 0x28) = (uint32_t)a; REG32(pci_common, 0x2C) = (uint32_t)(a >> 32);
        REG32(pci_common, 0x30) = (uint32_t)u; REG32(pci_common, 0x34) = (uint32_t)(u >> 32);
        if (qidx == 0) pci_rx_noff = REG16(pci_common, 0x1E);
        else           pci_tx_noff = REG16(pci_common, 0x1E);
        REG16(pci_common, 0x1C) = 1;
    } else {
        REG32(mmio_base, 0x030) = qidx; REG32(mmio_base, 0x038) = QSIZE;
        REG32(mmio_base, 0x080) = (uint32_t)d; REG32(mmio_base, 0x084) = (uint32_t)(d >> 32);
        REG32(mmio_base, 0x090) = (uint32_t)a; REG32(mmio_base, 0x094) = (uint32_t)(a >> 32);
        REG32(mmio_base, 0x0A0) = (uint32_t)u; REG32(mmio_base, 0x0A4) = (uint32_t)(u >> 32);
        REG32(mmio_base, 0x044) = 1;
    }
}

int virtio_net_init(void) {
    net_ready = 0; is_pci = 0; mmio_base = 0; pci_common = 0;
    for (int i = 0; i < 32; i++) {
        uint64_t b = VIRTIO_MMIO_BASE + ((uint64_t)i * VIRTIO_MMIO_STRIDE);
        if (REG32(b, 0x000) == VIRTIO_MAGIC && REG32(b, 0x004) == 2 && REG32(b, 0x008) == 1) {
            mmio_base = b; break;
        }
    }
    if (!mmio_base && init_virtio_pci_scan(PCIE_ECAM_HIGH) != 0) {
        if (init_virtio_pci_scan(PCIE_ECAM_LOW) != 0) return -1;
    }

    if (is_pci) {
        REG8(pci_common, 0x14) = 0; __asm__ volatile("dsb sy" ::: "memory");
        REG8(pci_common, 0x14) = 1 | 2;
        REG32(pci_common, 0x00) = 0; uint32_t f0 = REG32(pci_common, 0x04);
        REG32(pci_common, 0x08) = 0; REG32(pci_common, 0x0C) = f0 & (1U << 5);
        REG32(pci_common, 0x00) = 1; uint32_t f1 = REG32(pci_common, 0x04);
        REG32(pci_common, 0x08) = 1; REG32(pci_common, 0x0C) = f1 & (1U << 0);
        REG8(pci_common, 0x14) = 1 | 2 | 8;
        if (!(REG8(pci_common, 0x14) & 8)) return -2;
        for (int i = 0; i < 6; i++) nic_mac[i] = pci_devcfg ? REG8(pci_devcfg, i) : (uint8_t)(0x52 + i);
    } else {
        REG32(mmio_base, 0x070) = 0; __asm__ volatile("dsb sy" ::: "memory");
        REG32(mmio_base, 0x070) = 1 | 2;
        REG32(mmio_base, 0x014) = 0; uint32_t f0 = REG32(mmio_base, 0x010);
        REG32(mmio_base, 0x024) = 0; REG32(mmio_base, 0x020) = f0 & (1U << 5);
        REG32(mmio_base, 0x014) = 1; uint32_t f1 = REG32(mmio_base, 0x010);
        REG32(mmio_base, 0x024) = 1; REG32(mmio_base, 0x020) = f1 & (1U << 0);
        REG32(mmio_base, 0x070) = 1 | 2 | 8;
        if (!(REG32(mmio_base, 0x070) & 8)) return -2;
        for (int i = 0; i < 6; i++) nic_mac[i] = REG8(mmio_base, 0x100 + i);
    }

    memset(&rx_q, 0, sizeof(rx_q)); memset(&tx_q, 0, sizeof(tx_q));
    setup_queue(0, &rx_q); setup_queue(1, &tx_q);
    for (uint16_t i = 0; i < QSIZE; i++) {
        rx_q.desc[i].addr = (uint64_t)rx_bufs[i]; rx_q.desc[i].len = 2048;
        rx_q.desc[i].flags = 2; rx_q.avail.ring[i] = i;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    rx_q.avail.idx = QSIZE;

    if (is_pci) REG8(pci_common, 0x14) = 1 | 2 | 8 | 4;
    else        REG32(mmio_base, 0x070) = 1 | 2 | 8 | 4;
    __asm__ volatile("dsb sy" ::: "memory");
    notify_q(0);
    net_ready = 1;
    return 0;
}

int virtio_net_is_ready(void) { return net_ready; }
const char *virtio_net_transport_name(void) { return is_pci ? "Virtio-PCI (ECAM)" : "Virtio-MMIO"; }
void virtio_net_get_mac(uint8_t *out_mac) { memcpy(out_mac, nic_mac, 6); }

int virtio_net_tx(const uint8_t *frame, uint16_t len) {
    if (!net_ready || len > 1514) return -1;
    spin_lock(&nic_lock);
    memset(tx_buf, 0, 12); memcpy(tx_buf + 12, frame, len);
    tx_q.desc[0].addr = (uint64_t)tx_buf; tx_q.desc[0].len = 12U + len; tx_q.desc[0].flags = 0;
    tx_q.avail.ring[tx_q.avail.idx % QSIZE] = 0;
    __asm__ volatile("dsb sy" ::: "memory");
    tx_q.avail.idx++;
    __asm__ volatile("dsb sy" ::: "memory");
    notify_q(1);

    uint64_t start = timer_us();
    while (tx_q.used.idx == tx_last_used) {
        if ((timer_us() - start) > 200000ULL) { spin_unlock(&nic_lock); return -2; }
        __asm__ volatile("yield");
    }
    tx_last_used = tx_q.used.idx;
    spin_unlock(&nic_lock);
    return 0;
}

int virtio_net_rx(uint8_t *out_frame, uint16_t max_len, uint16_t *out_len) {
    if (!net_ready) return 0;
    spin_lock(&nic_lock);
    __asm__ volatile("dsb sy" ::: "memory");
    if (rx_q.used.idx == rx_last_used) { spin_unlock(&nic_lock); return 0; }

    uint16_t slot = rx_last_used % QSIZE;
    uint32_t id = rx_q.used.ring[slot].id, total = rx_q.used.ring[slot].len;
    rx_last_used++;
    int got = 0;
    if (total > 12) {
        uint16_t plen = (uint16_t)(total - 12);
        if (plen > max_len) plen = max_len;
        memcpy(out_frame, rx_bufs[id] + 12, plen); *out_len = plen; got = 1;
    }
    rx_q.avail.ring[rx_q.avail.idx % QSIZE] = (uint16_t)id;
    __asm__ volatile("dsb sy" ::: "memory");
    rx_q.avail.idx++;
    __asm__ volatile("dsb sy" ::: "memory");
    notify_q(0);
    spin_unlock(&nic_lock);
    return got;
}
