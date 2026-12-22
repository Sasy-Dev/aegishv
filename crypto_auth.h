#ifndef CRYPTO_AUTH_H
#define CRYPTO_AUTH_H
#include <stdint.h>
void sha256(const uint8_t *msg, uint32_t len, uint8_t out[32]);
void hmac_sha256(const uint8_t *key, uint32_t klen, const uint8_t *msg, uint32_t mlen, uint8_t out[32]);
int  hmac_verify_hex(const char *secret, const char *ts_str, const char *payload, const char *hex_sig);
#endif
