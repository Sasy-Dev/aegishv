#ifndef PCI_H
#define PCI_H
#include <stdint.h>

extern uint64_t g_virtio_pci_cfg;
extern uint64_t g_virtio_pci_bars[6];
extern uint64_t g_nvme_bar0;

void pci_scan_ecam(void);
#endif
