/* ГОСТ Р 34.12-2015 «Кузнечик» и режимы ГОСТ Р 34.13-2015: CTR и MAC (OMAC). */
#include <string.h>

#include "gost_tables.h"
#include "gostc.h"

typedef struct { uint8_t k[10][16]; } kuz_keys;

/* R: сдвиг на байт и линейная комбинация в GF(2^8) (байт 0 — старший, как в стандарте) */
static void kuz_r(uint8_t d[16]) {
    uint8_t r[16];
    uint8_t a0 = 0;
    for (int i = 0; i < 16; i++) {
        r[i] = d[(i + 15) & 15];
        a0 ^= KUZ_GF[i][r[i]];
    }
    r[0] = a0;
    memcpy(d, r, 16);
}

static void kuz_r_inv(uint8_t d[16]) {
    uint8_t r[16];
    uint8_t a15 = 0;
    for (int i = 15; i >= 0; i--) {
        r[(i + 15) & 15] = d[i];
        a15 ^= KUZ_GF[i][d[i]];
    }
    r[15] = a15;
    memcpy(d, r, 16);
}

static void kuz_l(uint8_t d[16])     { for (int i = 0; i < 16; i++) kuz_r(d); }
static void kuz_l_inv(uint8_t d[16]) { for (int i = 0; i < 16; i++) kuz_r_inv(d); }
static void kuz_s(uint8_t d[16])     { for (int i = 0; i < 16; i++) d[i] = KUZ_PI[d[i]]; }
static void kuz_s_inv(uint8_t d[16]) { for (int i = 0; i < 16; i++) d[i] = KUZ_PI_INV[d[i]]; }
static void xor16(uint8_t *a, const uint8_t *b) { for (int i = 0; i < 16; i++) a[i] ^= b[i]; }

/* Развёртывание ключа: 10 раундовых ключей, 32 итерации сети Фейстеля */
static void kuz_expand(kuz_keys *ks, const uint8_t key[32]) {
    uint8_t k1[16], k2[16], c[16], t[16];
    memcpy(k1, key, 16);
    memcpy(k2, key + 16, 16);
    memcpy(ks->k[0], k1, 16);
    memcpy(ks->k[1], k2, 16);
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 8; j++) {
            memset(c, 0, 16);
            c[15] = (uint8_t)(i * 8 + j + 1);
            kuz_l(c);                              /* C_i = L(Vec_128(i)) */
            memcpy(t, k1, 16);
            xor16(t, c);
            kuz_s(t);
            kuz_l(t);
            xor16(t, k2);
            memcpy(k2, k1, 16);
            memcpy(k1, t, 16);
        }
        memcpy(ks->k[2 + 2 * i], k1, 16);
        memcpy(ks->k[3 + 2 * i], k2, 16);
    }
    memset(k1, 0, 16); memset(k2, 0, 16); memset(t, 0, 16);
}

static void kuz_enc(const kuz_keys *ks, const uint8_t in[16], uint8_t out[16]) {
    uint8_t b[16];
    memcpy(b, in, 16);
    for (int i = 0; i < 9; i++) {
        xor16(b, ks->k[i]);
        kuz_s(b);
        kuz_l(b);
    }
    xor16(b, ks->k[9]);
    memcpy(out, b, 16);
}

static void kuz_dec(const kuz_keys *ks, const uint8_t in[16], uint8_t out[16]) {
    uint8_t b[16];
    memcpy(b, in, 16);
    xor16(b, ks->k[9]);
    for (int i = 8; i >= 0; i--) {
        kuz_l_inv(b);
        kuz_s_inv(b);
        xor16(b, ks->k[i]);
    }
    memcpy(out, b, 16);
}

void gostc_kuz_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    kuz_keys ks; kuz_expand(&ks, key); kuz_enc(&ks, in, out); memset(&ks, 0, sizeof ks);
}

void gostc_kuz_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    kuz_keys ks; kuz_expand(&ks, key); kuz_dec(&ks, in, out); memset(&ks, 0, sizeof ks);
}

/* Режим гаммирования: CTR_1 = IV || 0^64, далее +1 по модулю 2^128 (big-endian) */
void gostc_kuz_ctr(const uint8_t key[32], const uint8_t iv[8], const uint8_t *in, size_t len, uint8_t *out) {
    kuz_keys ks;
    uint8_t ctr[16] = {0}, gamma[16];
    kuz_expand(&ks, key);
    memcpy(ctr, iv, 8);
    for (size_t off = 0; off < len; off += 16) {
        kuz_enc(&ks, ctr, gamma);
        size_t n = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < n; i++) out[off + i] = in[off + i] ^ gamma[i];
        for (int i = 15; i >= 0; i--) if (++ctr[i] != 0) break;
    }
    memset(&ks, 0, sizeof ks); memset(gamma, 0, 16);
}

/* Сдвиг влево на 1 бит с приведением по B_128 = 0x87 */
static void mac_shift(uint8_t out[16], const uint8_t in[16]) {
    uint8_t msb = in[0] >> 7;
    for (int i = 0; i < 15; i++) out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    out[15] = (uint8_t)(in[15] << 1);
    if (msb) out[15] ^= 0x87;
}

/* Имитовставка ГОСТ Р 34.13-2015 (MAC, аналог CMAC): ключи K1, K2 из R = E_K(0) */
void gostc_kuz_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]) {
    kuz_keys ks;
    uint8_t zero[16] = {0}, r[16], k1[16], k2[16], c[16] = {0}, last[16];
    kuz_expand(&ks, key);
    kuz_enc(&ks, zero, r);
    mac_shift(k1, r);
    mac_shift(k2, k1);
    size_t nblocks = len == 0 ? 1 : (len + 15) / 16;
    int complete = len != 0 && len % 16 == 0;
    for (size_t i = 0; i + 1 < nblocks; i++) {
        xor16(c, msg + 16 * i);
        kuz_enc(&ks, c, c);
    }
    size_t rest = len - 16 * (nblocks - 1);
    memset(last, 0, 16);
    memcpy(last, msg + 16 * (nblocks - 1), rest);
    if (complete) {
        xor16(last, k1);
    } else {
        last[rest] = 0x80;                          /* процедура дополнения № 3 */
        xor16(last, k2);
    }
    xor16(c, last);
    kuz_enc(&ks, c, tag);
    memset(&ks, 0, sizeof ks); memset(k1, 0, 16); memset(k2, 0, 16);
}
