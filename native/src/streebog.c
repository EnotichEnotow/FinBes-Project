/* ГОСТ Р 34.11-2012 «Стрибог» и HMAC по Р 50.1.113-2016. */
#include <stdlib.h>
#include <string.h>

#include "gost_tables.h"
#include "gostc.h"

typedef struct {
    uint8_t h[64], N[64], sigma[64];
    int out_len;            /* 32 или 64 */
} streebog_ctx;

/* Сложение по модулю 2^512, байты в порядке little-endian (как в эталоне) */
static void add512(uint8_t a[64], const uint8_t b[64]) {
    unsigned carry = 0;
    for (int i = 0; i < 64; i++) {
        carry = (unsigned)a[i] + b[i] + (carry >> 8);
        a[i] = (uint8_t)carry;
    }
}

/* Преобразование LPS через предвычисленные таблицы */
static void lps(uint8_t out[64], const uint8_t in[64]) {
    uint8_t tmp[64];
    for (int i = 0; i < 8; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v ^= STREEBOG_T[j][in[i + 8 * j]];
        for (int b = 0; b < 8; b++) tmp[8 * i + b] = (uint8_t)(v >> (8 * b));
    }
    memcpy(out, tmp, 64);
}

static void xor512(uint8_t out[64], const uint8_t a[64], const uint8_t b[64]) {
    for (int i = 0; i < 64; i++) out[i] = a[i] ^ b[i];
}

/* Функция сжатия g_N(h, m) */
static void g(uint8_t h[64], const uint8_t N[64], const uint8_t m[64]) {
    uint8_t K[64], st[64];
    xor512(K, h, N);
    lps(K, K);
    xor512(st, K, m);
    for (int i = 0; i < 12; i++) {
        lps(st, st);
        xor512(K, K, STREEBOG_C[i]);
        lps(K, K);
        xor512(st, st, K);
    }
    for (int i = 0; i < 64; i++) h[i] ^= st[i] ^ m[i];
}

static void streebog(const uint8_t *msg, size_t len, uint8_t *out, int out_len) {
    static const uint8_t V512[64] = {0x00, 0x02};   /* 512 в little-endian */
    static const uint8_t V0[64] = {0};
    streebog_ctx c;
    memset(&c, 0, sizeof c);
    memset(c.h, out_len == 32 ? 0x01 : 0x00, 64);
    size_t full = len / 64;
    for (size_t i = 0; i < full; i++) {
        g(c.h, c.N, msg + 64 * i);
        add512(c.N, V512);
        add512(c.sigma, msg + 64 * i);
    }
    size_t rest = len - 64 * full;
    uint8_t m[64] = {0}, bits[64] = {0};
    memcpy(m, msg + 64 * full, rest);
    m[rest] = 0x01;                                  /* дополнение 0..0 1 || M */
    bits[0] = (uint8_t)((rest * 8) & 0xff);
    bits[1] = (uint8_t)(((rest * 8) >> 8) & 0xff);
    g(c.h, c.N, m);
    add512(c.N, bits);
    add512(c.sigma, m);
    g(c.h, V0, c.N);
    g(c.h, V0, c.sigma);
    memcpy(out, c.h + (64 - out_len), (size_t)out_len);
}

void gostc_streebog256(const uint8_t *msg, size_t len, uint8_t out[32]) { streebog(msg, len, out, 32); }
void gostc_streebog512(const uint8_t *msg, size_t len, uint8_t out[64]) { streebog(msg, len, out, 64); }

/* HMAC_GOSTR3411_2012_256: блок 64 байта, ipad 0x36, opad 0x5c */
void gostc_hmac256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint8_t k0[64] = {0}, inner[32];
    if (key_len > 64) gostc_streebog256(key, key_len, k0);
    else memcpy(k0, key, key_len);

    uint8_t *buf = (uint8_t *)malloc(64 + len);
    for (int i = 0; i < 64; i++) buf[i] = k0[i] ^ 0x36;
    memcpy(buf + 64, msg, len);
    gostc_streebog256(buf, 64 + len, inner);
    free(buf);

    uint8_t obuf[96];
    for (int i = 0; i < 64; i++) obuf[i] = k0[i] ^ 0x5c;
    memcpy(obuf + 64, inner, 32);
    gostc_streebog256(obuf, 96, out);
    memset(k0, 0, sizeof k0);
}
