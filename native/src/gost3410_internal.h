/* Внутренние типы и функции ГОСТ Р 34.10-2012 (не экспортируются из библиотеки). */
#ifndef GOST3410_INTERNAL_H
#define GOST3410_INTERNAL_H
#include <stddef.h>
#include <stdint.h>

typedef uint32_t bn[8];                      /* 256-битное число, младший лимб первый */

typedef struct {
    bn n;                                    /* модуль */
    bn r2;                                   /* R^2 mod n, R = 2^256 */
    bn one;                                  /* R mod n — единица в форме Монтгомери */
    uint32_t ninv;                           /* -n^{-1} mod 2^32 */
} modulus;

typedef struct { bn X, Y, Z; int inf; } point;   /* якобиевы координаты, форма Монтгомери */

typedef struct {
    modulus p, q;                            /* модуль поля и порядок подгруппы */
    bn a, b;                                 /* коэффициенты кривой (Монтгомери) */
    point g;                                 /* базовая точка P */
} curve;

void bn_from_be(bn r, const uint8_t b[32]);
void bn_to_be(uint8_t b[32], const bn a);
void mod_init(modulus *m, const uint8_t n_be[32]);
void mod_add(bn r, const bn a, const bn b, const modulus *m);
void mod_sub(bn r, const bn a, const bn b, const modulus *m);
void mont_mul(bn r, const bn a, const bn b, const modulus *m);
void to_mont(bn r, const bn a, const modulus *m);
void from_mont(bn r, const bn a, const modulus *m);

int curve_init_hex(curve *c, const char *p, const char *a, const char *b, const char *q,
                   const char *gx, const char *gy);
const curve *curve_param_set_b(void);
void pt_mul(point *r, const bn k, const point *p, const curve *c);
int  pt_affine(bn x, bn y, const point *p, const curve *c);
int  pt_load(point *p, const uint8_t pub[64], const curve *c);

int gost3410_public_key(const curve *c, const uint8_t priv[32], uint8_t pub[64]);
int gost3410_sign(const curve *c, const uint8_t priv[32], const uint8_t digest[32],
                  const uint8_t rand_k[32], uint8_t sig[64]);
int gost3410_verify(const curve *c, const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]);
int gost3410_vko(const curve *c, const uint8_t priv[32], const uint8_t peer[64],
                 const uint8_t *ukm, size_t ukm_len, uint8_t out[32]);
#endif
