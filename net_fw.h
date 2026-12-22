#ifndef NET_FW_H
#define NET_FW_H
#include <stdint.h>
#include "stage2.h"

void net_fw_init_arp(void);
void net_fw_poll_tcp_api(void (*api_handler)(char *line, char *out_buf, int out_max));
int  net_fw_handle_dns_query(sandbox_vm_t *vm, uint32_t dst_ip, uint16_t dst_port, int quiet);
int  net_fw_handle_http_proxy(sandbox_vm_t *vm, const char *url, int quiet);
#endif
