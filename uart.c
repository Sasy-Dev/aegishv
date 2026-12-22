#include "uart.h"
#include "fdt.h"
#define UART0_BASE (g_hw.uart0_base)
#define UART1_BASE (g_hw.uart1_base)
#define U_DR(b)    (*(volatile uint32_t *)((b) + 0x00))
#define U_FR(b)    (*(volatile uint32_t *)((b) + 0x18))
#define FR_TXFF    (1U << 5)
#define FR_RXFE    (1U << 4)

extern uint32_t el2_safe_read32(uint64_t addr);
static int uart1_present = 0;
static char *cap_buf = 0;
static int cap_pos = 0, cap_max = 0;

void uart_init_api(void) { uart1_present = (el2_safe_read32(UART1_BASE + 0xFE0UL) == 0x11U); }
int uart1_is_ready(void) { return uart1_present; }
void uart1_capture_start(char *buf, int max_len) { cap_buf = buf; cap_pos = 0; cap_max = max_len; }
int uart1_capture_stop(void) {
    if (cap_buf && cap_pos < cap_max) cap_buf[cap_pos] = '\0';
    int n = cap_pos; cap_buf = 0; cap_pos = 0; return n;
}

void uart_putc(char c) {
    if (c == '\n') { while (U_FR(UART0_BASE) & FR_TXFF) {} U_DR(UART0_BASE) = '\r'; }
    while (U_FR(UART0_BASE) & FR_TXFF) {} U_DR(UART0_BASE) = (uint32_t)c;
}
int uart_try_getc(char *out) {
    if (U_FR(UART0_BASE) & FR_RXFE) return 0;
    *out = (char)(U_DR(UART0_BASE) & 0xFF); return 1;
}
char uart_getc(void) { while (U_FR(UART0_BASE) & FR_RXFE) {} return (char)(U_DR(UART0_BASE) & 0xFF); }
void uart_puts(const char *s) { while (*s) uart_putc(*s++); }
void uart_put_hex(uint64_t val) {
    const char *hex = "0123456789ABCDEF"; uart_puts("0x");
    for (int i = 60; i >= 0; i -= 4) uart_putc(hex[(val >> i) & 0xF]);
}
void uart_put_dec(uint64_t val) {
    char buf[24]; int idx = 0;
    if (val == 0) { uart_putc('0'); return; }
    while (val > 0) { buf[idx++] = (char)('0' + (val % 10)); val /= 10; }
    while (idx > 0) uart_putc(buf[--idx]);
}
void uart_put_ip(uint32_t ip) {
    uart_put_dec((ip >> 24) & 0xFF); uart_putc('.'); uart_put_dec((ip >> 16) & 0xFF); uart_putc('.');
    uart_put_dec((ip >> 8) & 0xFF); uart_putc('.'); uart_put_dec(ip & 0xFF);
}
void uart_put_mac(const uint8_t *mac) {
    const char *hex = "0123456789ABCDEF";
    for (int i = 0; i < 6; i++) {
        uart_putc(hex[(mac[i] >> 4) & 0xF]); uart_putc(hex[mac[i] & 0xF]);
        if (i < 5) uart_putc(':');
    }
}
void uart1_putc(char c) {
    if (cap_buf) { if (cap_pos < cap_max - 1) cap_buf[cap_pos++] = c; return; }
    if (!uart1_present) return;
    while (U_FR(UART1_BASE) & FR_TXFF) {} U_DR(UART1_BASE) = (uint32_t)c;
}
void uart1_puts(const char *s) { while (*s) uart1_putc(*s++); }
void uart1_put_dec(uint64_t val) {
    char buf[24]; int idx = 0;
    if (val == 0) { uart1_putc('0'); return; }
    while (val > 0) { buf[idx++] = (char)('0' + (val % 10)); val /= 10; }
    while (idx > 0) uart1_putc(buf[--idx]);
}
int uart1_try_getc(char *out) {
    if (!uart1_present || (U_FR(UART1_BASE) & FR_RXFE)) return 0;
    *out = (char)(U_DR(UART1_BASE) & 0xFF); return 1;
}
