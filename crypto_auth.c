#include "crypto_auth.h"
#include "common.h"

static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64], a, b, c, d, e, f, g, h;
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|blk[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=st[0]; b=st[1]; c=st[2]; d=st[3]; e=st[4]; f=st[5]; g=st[6]; h=st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (rotr(e,6)^rotr(e,11)^rotr(e,25)) + ((e&f)^((~e)&g)) + K[i] + w[i];
        uint32_t t2 = (rotr(a,2)^rotr(a,13)^rotr(a,22)) + ((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

void sha256(const uint8_t *msg, uint32_t len, uint8_t out[32]) {
    uint32_t st[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t blk[64]; uint32_t off = 0;
    while (off + 64 <= len) { sha256_transform(st, msg + off); off += 64; }
    memset(blk, 0, 64); uint32_t rem = len - off;
    if (rem) memcpy(blk, msg + off, rem);
    blk[rem] = 0x80;
    if (rem >= 56) { sha256_transform(st, blk); memset(blk, 0, 64); }
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) blk[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_transform(st, blk);
    for (int i = 0; i < 8; i++) {
        out[i*4]=(uint8_t)(st[i]>>24); out[i*4+1]=(uint8_t)(st[i]>>16);
        out[i*4+2]=(uint8_t)(st[i]>>8); out[i*4+3]=(uint8_t)st[i];
    }
}

void hmac_sha256(const uint8_t *key, uint32_t klen, const uint8_t *msg, uint32_t mlen, uint8_t out[32]) {
    uint8_t k0[64], ipad[64], opad[64], inner[32], obuf[96];
    uint8_t *tmp = (uint8_t *)0x45200000UL;
    memset(k0, 0, 64);
    if (klen > 64) sha256(key, klen, k0); else memcpy(k0, key, klen);
    for (int i = 0; i < 64; i++) { ipad[i] = k0[i] ^ 0x36; opad[i] = k0[i] ^ 0x5c; }
    memcpy(tmp, ipad, 64);
    if (mlen > 1000000U) mlen = (uint32_t)(1000000U);
    memcpy(tmp + 64, msg, mlen); sha256(tmp, 64 + mlen, inner);
    memcpy(obuf, opad, 64); memcpy(obuf + 64, inner, 32); sha256(obuf, 96, out);
}

static int hexval(char c) {
    if (c>='0'&&c<='9') return c-'0'; if (c>='a'&&c<='f') return c-'a'+10; if (c>='A'&&c<='F') return c-'A'+10;
    return -1;
}

int hmac_verify_hex(const char *secret, const char *ts_str, const char *payload, const char *hex_sig) {
    if (strlen(hex_sig) != 64) return 0;
    uint8_t sig_bytes[32], calc[32];
    for (int i = 0; i < 32; i++) {
        int hi = hexval(hex_sig[i*2]), lo = hexval(hex_sig[i*2+1]);
        if (hi < 0 || lo < 0) return 0;
        sig_bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    uint8_t *msg = (uint8_t *)0x45300000UL;
    uint32_t tlen = (uint32_t)strlen(ts_str), plen = (uint32_t)strlen(payload);
    if (tlen + 1 + plen > 1000000U) return 0;
    memcpy(msg, ts_str, tlen); msg[tlen] = ':'; memcpy(msg + tlen + 1, payload, plen);
    hmac_sha256((const uint8_t *)secret, (uint32_t)strlen(secret), msg, tlen + 1 + plen, calc);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(sig_bytes[i] ^ calc[i]);
    return diff == 0;
}
