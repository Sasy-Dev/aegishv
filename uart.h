#ifndef UART_H
#define UART_H
#include <stdint.h>

void uart_init_api(void);
int  uart1_is_ready(void);
void uart1_capture_start(char *buf, int max_len);
int  uart1_capture_stop(void);

void uart_putc(char c);
int  uart_try_getc(char *out);
char uart_getc(void);
void uart_puts(const char *s);
void uart_put_hex(uint64_t val);
void uart_put_dec(uint64_t val);
void uart_put_ip(uint32_t ip);
void uart_put_mac(const uint8_t *mac);

void uart1_putc(char c);
void uart1_puts(const char *s);
void uart1_put_dec(uint64_t val);
int  uart1_try_getc(char *out);
#endif
