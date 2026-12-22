#include "net_fw.h"
#include "virtio_net.h"
#include "common.h"
#include "uart.h"
#include "pmu_audit.h"

#define GUEST_IP 0x0A00020FU /* 10.0.2.15 */
#define GW_IP    0x0A000202U /* 10.0.2.2 */
#define DNS_IP   0x0A000203U /* 10.0.2.3 */

static uint8_t gw_mac[6] = {0x52, 0x55, 0x0A, 0x00, 0x02, 0x02};
static int gw_mac_known = 0;

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint16_t rd16(const uint8_t *p) { return ((uint16_t)p[0] << 8) | p[1]; }
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t ip_checksum(const uint8_t *hdr, int len) {
    uint32_t sum = 0;
    for (int i = 0; i < len; i += 2) sum += rd16(hdr + i);
    while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum);
}

static uint16_t l4_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto, const uint8_t *seg, int len) {
    uint32_t sum = (src_ip >> 16) + (src_ip & 0xFFFFU) + (dst_ip >> 16) + (dst_ip & 0xFFFFU) + proto + (uint32_t)len;
    for (int i = 0; i + 1 < len; i += 2) sum += rd16(seg + i);
    if (len & 1) sum += ((uint32_t)seg[len - 1] << 8);
    while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum);
}

static void handle_arp_pkt(const uint8_t *rx, uint16_t len) {
    if (len < 42 || rd16(rx + 12) != 0x0806) return;
    uint16_t op = rd16(rx + 20);
    if (op == 2 && rd32(rx + 28) == GW_IP) {
        memcpy(gw_mac, rx + 22, 6); gw_mac_known = 1;
    } else if (op == 1 && rd32(rx + 38) == GUEST_IP) {
        uint8_t my_mac[6], rep[42];
        virtio_net_get_mac(my_mac);
        memcpy(rep, rx + 22, 6); memcpy(rep + 6, my_mac, 6);
        wr16(rep + 12, 0x0806); wr16(rep + 14, 1); wr16(rep + 16, 0x0800);
        rep[18] = 6; rep[19] = 4; wr16(rep + 20, 2);
        memcpy(rep + 22, my_mac, 6); wr32(rep + 28, GUEST_IP);
        memcpy(rep + 32, rx + 22, 6); wr32(rep + 38, rd32(rx + 28));
        virtio_net_tx(rep, 42);
    }
}

void net_fw_init_arp(void) {
    if (!virtio_net_is_ready()) return;
    uint8_t my_mac[6], pkt[42];
    virtio_net_get_mac(my_mac);
    memset(pkt, 0, sizeof(pkt));
    memset(pkt, 0xFF, 6); memcpy(pkt + 6, my_mac, 6);
    wr16(pkt + 12, 0x0806); wr16(pkt + 14, 1); wr16(pkt + 16, 0x0800);
    pkt[18] = 6; pkt[19] = 4; wr16(pkt + 20, 1);
    memcpy(pkt + 22, my_mac, 6); wr32(pkt + 28, GUEST_IP); wr32(pkt + 38, GW_IP);
    virtio_net_tx(pkt, 42);
}

static int fw_allow_egress(uint32_t ip, uint16_t port, const char **reason) {
    if ((ip >> 16) == 0xA9FEU) { *reason = "Cloud Metadata SSRF (169.254.0.0/16)"; return 0; }
    if ((ip >> 24) == 127U)    { *reason = "Localhost Loopback SSRF"; return 0; }
    if ((ip >> 16) == 0xC0A8U) { *reason = "Private LAN (192.168.0.0/16)"; return 0; }
    if (ip == DNS_IP && port == 53)      { *reason = "QEMU DNS Resolver"; return 1; }
    if (ip == 0x08080808U && port == 53) { *reason = "Public DNS 8.8.8.8"; return 1; }
    if (ip == 0x01010101U && port == 53) { *reason = "Public DNS 1.1.1.1"; return 1; }
    *reason = "Not in Zero-Trust Allowlist";
    return 0;
}
static void send_tcp_seg(const uint8_t *dst_mac, uint32_t dst_ip, uint16_t dst_port,
                         uint32_t seq, uint32_t ack, uint8_t flags, const uint8_t *data, int dlen) {
    uint8_t my_mac[6], frm[1514];
    virtio_net_get_mac(my_mac);
    if (dlen > 1400) dlen = 1400;
    int tcp_len = 20 + dlen;
    memcpy(frm, dst_mac, 6); memcpy(frm + 6, my_mac, 6); wr16(frm + 12, 0x0800);
    memset(frm + 14, 0, 20 + tcp_len);
    frm[14] = 0x45; wr16(frm + 16, (uint16_t)(20 + tcp_len)); wr16(frm + 18, 0x1111);
    frm[22] = 64; frm[23] = 6; wr32(frm + 26, GUEST_IP); wr32(frm + 30, dst_ip);
    wr16(frm + 24, ip_checksum(frm + 14, 20));
    uint8_t *tcp = frm + 34;
    wr16(tcp + 0, 9001); wr16(tcp + 2, dst_port);
    wr32(tcp + 4, seq); wr32(tcp + 8, ack);
    tcp[12] = 0x50; tcp[13] = flags; wr16(tcp + 14, 65535);
    if (dlen > 0) memcpy(tcp + 20, data, (size_t)dlen);
    wr16(tcp + 16, l4_checksum(GUEST_IP, dst_ip, 6, tcp, tcp_len));
    virtio_net_tx(frm, (uint16_t)(34 + tcp_len));
}

void net_fw_poll_tcp_api(void (*api_handler)(char *line, char *out_buf, int out_max)) {
    char *tcp_rx = (char *)0x45100000UL; static char tcp_tx[8192];
    static int rx_len = 0, tcp_state = 0;
    static uint32_t cli_ip = 0, seq_num = 1000, cli_ack = 0;
    static uint16_t cli_port = 0;
    static uint8_t cli_mac[6];

    uint8_t pkt[2048]; uint16_t plen = 0;
    while (virtio_net_rx(pkt, sizeof(pkt), &plen)) {
        if (plen >= 42 && rd16(pkt + 12) == 0x0806) { handle_arp_pkt(pkt, plen); continue; }
        if (plen < 54 || rd16(pkt + 12) != 0x0800 || pkt[23] != 6) continue;
        int ip_hlen = (pkt[14] & 0xF) * 4;
        if (plen < (uint16_t)(14 + ip_hlen + 20)) continue;
        const uint8_t *tcp = pkt + 14 + ip_hlen;
        if (rd16(tcp + 2) != 9001) continue;

        uint8_t flags = tcp[13];
        uint32_t cseq = rd32(tcp + 4);
        int tcp_hlen = ((tcp[12] >> 4) & 0xF) * 4;
        int ip_tot = rd16(pkt + 16);
        int dlen = ip_tot - ip_hlen - tcp_hlen;
        const uint8_t *data = tcp + tcp_hlen;

        if (flags & 0x02) { /* SYN */
            memcpy(cli_mac, pkt + 6, 6); cli_ip = rd32(pkt + 26); cli_port = rd16(tcp + 0);
            seq_num = 1000; cli_ack = cseq + 1; rx_len = 0; tcp_state = 1;
            send_tcp_seg(cli_mac, cli_ip, cli_port, seq_num, cli_ack, 0x12, 0, 0); /* SYN+ACK */
            seq_num++;
        } else if (flags & 0x04) { tcp_state = 0; rx_len = 0; }
        else if (tcp_state >= 1 && dlen > 0 && cseq == cli_ack) {
            tcp_state = 2;
            for (int i = 0; i < dlen && rx_len < (int)999999; i++) {
                if (data[i] != '\r') tcp_rx[rx_len++] = (char)data[i];
            }
            cli_ack += (uint32_t)dlen;
            send_tcp_seg(cli_mac, cli_ip, cli_port, seq_num, cli_ack, 0x10, 0, 0); /* ACK */
            if (rx_len > 0 && tcp_rx[rx_len - 1] == '\n') {
                tcp_rx[rx_len - 1] = '\0';
                api_handler(tcp_rx, tcp_tx, sizeof(tcp_tx));
                int tlen = (int)strlen(tcp_tx), off = 0;
                while (off < tlen) {
                    int ch = (tlen - off > 1300) ? 1300 : (tlen - off);
                    send_tcp_seg(cli_mac, cli_ip, cli_port, seq_num, cli_ack, 0x18, (const uint8_t *)(tcp_tx + off), ch);
                    seq_num += (uint32_t)ch; off += ch;
                }
                send_tcp_seg(cli_mac, cli_ip, cli_port, seq_num, cli_ack, 0x11, 0, 0); /* FIN+ACK */
                seq_num++; rx_len = 0; tcp_state = 0;
            }
        } else if (flags & 0x01) { /* FIN */
            cli_ack = cseq + 1;
            send_tcp_seg(cli_mac, cli_ip, cli_port, seq_num, cli_ack, 0x10, 0, 0);
            tcp_state = 0; rx_len = 0;
        }
    }
}

static void send_udp_pkt(uint32_t dst_ip, uint16_t src_port, uint16_t dst_port, const uint8_t *pay, int plen) {
    uint8_t my_mac[6], frm[1514];
    virtio_net_get_mac(my_mac);
    if (plen > 1450) plen = 1450;
    memcpy(frm, gw_mac, 6); memcpy(frm + 6, my_mac, 6); wr16(frm + 12, 0x0800);
    memset(frm + 14, 0, 28 + plen);
    frm[14] = 0x45; wr16(frm + 16, (uint16_t)(28 + plen)); wr16(frm + 18, 0x4242);
    frm[22] = 64; frm[23] = 17; wr32(frm + 26, GUEST_IP); wr32(frm + 30, dst_ip);
    wr16(frm + 24, ip_checksum(frm + 14, 20));
    wr16(frm + 34, src_port); wr16(frm + 36, dst_port); wr16(frm + 38, (uint16_t)(8 + plen));
    memcpy(frm + 42, pay, (size_t)plen);
    virtio_net_tx(frm, (uint16_t)(42 + plen));
}

int net_fw_handle_dns_query(sandbox_vm_t *vm, uint32_t dst_ip, uint16_t dst_port, int quiet) {
    const char *reason = "";
    if (!fw_allow_egress(dst_ip, dst_port, &reason)) {
        if (!quiet) { uart_puts("  [EL2 FIREWALL DENY] "); uart_put_ip(dst_ip); uart_puts("\n"); }
        audit_log(vm->vmid, EVT_NET_DENY, dst_ip, dst_port);
        return -4;
    }
    vm->net_ops++; audit_log(vm->vmid, EVT_NET_ALLOW, dst_ip, dst_port);
    aegis_ring_t *ring = (aegis_ring_t *)vm->ring_pa;
    if (!virtio_net_is_ready()) { memcpy(ring->resp_buf, "NET_FW_OK_NO_NIC", 17); return 0; }
    if (!gw_mac_known) net_fw_init_arp();

    static const uint8_t dns_q[29] = {
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0,0,0,0,0,0,
        7,'e','x','a','m','p','l','e', 3,'c','o','m', 0, 0,1, 0,1
    };
    send_udp_pkt(dst_ip, 54321, dst_port, dns_q, 29);

    uint8_t rx[2048]; uint16_t rx_len = 0; uint64_t t0 = timer_us();
    while ((timer_us() - t0) < 400000ULL) {
        if (virtio_net_rx(rx, sizeof(rx), &rx_len)) {
            if (rx_len >= 42 && rd16(rx + 12) == 0x0806) { handle_arp_pkt(rx, rx_len); continue; }
            if (rx_len >= 54 && rd16(rx + 12) == 0x0800 && rx[23] == 17 && rd16(rx + 36) == 54321) {
                memcpy(ring->resp_buf, "DNS_REPLY_OK", 13);
                return 0;
            }
        }
    }
    memcpy(ring->resp_buf, "DNS_TX_SENT_OFFLINE", 20);
    return 0;
}

static int url_allowed(const char *url) {
    if (strncmp(url, "https://httpbin.org/", 20) == 0)  return 1;
    if (strncmp(url, "https://api.github.com/", 23) == 0) return 1;
    if (strncmp(url, "https://example.com/", 20) == 0)    return 1;
    if (strncmp(url, "https://api.openai.com/", 23) == 0) return 1;
    return 0; /* Blocks localhost, 169.254.169.254, 192.168.*, http://, etc. */
}

int net_fw_handle_http_proxy(sandbox_vm_t *vm, const char *url, int quiet) {
    if (!url_allowed(url)) {
        if (!quiet) { uart_puts("  [EL2 HTTPS FIREWALL DENY] "); uart_puts(url); uart_puts("\n"); }
        audit_log(vm->vmid, EVT_NET_DENY, 0x48545450ULL, 443);
        return -4;
    }
    vm->net_ops++; audit_log(vm->vmid, EVT_NET_ALLOW, 0x48545450ULL, 443);
    aegis_ring_t *ring = (aegis_ring_t *)vm->ring_pa;
    if (!virtio_net_is_ready()) { memcpy(ring->resp_buf, "HTTPS_ALLOW_NO_NIC", 19); return 18; }
    if (!gw_mac_known) net_fw_init_arp();

    int ulen = (int)strlen(url);
    if (ulen > 256) ulen = 256;
    send_udp_pkt(GW_IP, 54322, 9002, (const uint8_t *)url, ulen);

    uint8_t rx[2048]; uint16_t rx_len = 0; uint64_t t0 = timer_us();
    while ((timer_us() - t0) < 2500000ULL) {
        if (virtio_net_rx(rx, sizeof(rx), &rx_len)) {
            if (rx_len >= 42 && rd16(rx + 12) == 0x0806) { handle_arp_pkt(rx, rx_len); continue; }
            if (rx_len >= 42 && rd16(rx + 12) == 0x0800 && rx[23] == 17 && rd16(rx + 36) == 54322) {
                int pay_len = (int)rx_len - 42;
                if (pay_len > 1400) pay_len = 1400;
                memcpy(ring->resp_buf, rx + 42, (size_t)pay_len);
                ring->resp_buf[pay_len] = '\0';
                ring->resp_len = (uint32_t)pay_len;
                return pay_len;
            }
        }
    }
    memcpy(ring->resp_buf, "HTTPS_PROXY_TIMEOUT", 20);
    return 19;
}
