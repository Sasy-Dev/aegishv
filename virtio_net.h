#ifndef VIRTIO_NET_H
#define VIRTIO_NET_H
#include <stdint.h>

int  virtio_net_init(void);
int  virtio_net_is_ready(void);
const char *virtio_net_transport_name(void);
void virtio_net_get_mac(uint8_t *out_mac);
int  virtio_net_tx(const uint8_t *frame, uint16_t len);
int  virtio_net_rx(uint8_t *out_frame, uint16_t max_len, uint16_t *out_len);
#endif
