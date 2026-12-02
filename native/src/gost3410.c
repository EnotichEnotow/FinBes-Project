/* ГОСТ Р 34.10-2012 (256 бит): длинная арифметика, точки кривой, подпись, ВКО.
 *
 * Числа — 8 «лимбов» по 32 бита (младший лимб первый). Умножение по модулю —
 * методом Монтгомери (CIOS), обращение — по малой теореме Ферма. Точки —
 * в якобиевых координатах. Код переносимый (C99, без __int128), собирается
 * gcc/clang/MinGW/MSVC.
 *
 * Учебная реализация: время работы зависит от битов скаляра (нет защиты от
 * атак по времени). Для промышленного применения — сертифицированные СКЗИ.
 */
#include <string.h>

#include "gostc.h"
#include "gost3410_internal.h"

/* ---------------------------------------------------------------- числа */
void bn_from_be(bn r, const uint8_t b[32]) {
    for (int i = 0; i < 8; i++)
        r[i] = ((uint32_t)b[31 - 4 * i]) | ((uint32_t)b[30 - 4 * i] << 8) |
               ((uint32_t)b[29 - 4 * i] << 16) | ((uint32_t)b[28 - 4 * i] << 24);
}

void bn_to_be(uint8_t b[32], const bn a) {
    for (int i = 0; i < 8; i++) {
        b[31 - 4 * i] = (uint8_t)a[i];
        b[30 - 4 * i] = (uint8_t)(a[i] >> 8);
        b[29 - 4 * i] = (uint8_t)(a[i] >> 16);
        b[28 - 4 * i] = (uint8_t)(a[i] >> 24);
    }
}

static int bn_cmp(const bn a, const bn b) {
    for (int i = 7; i >= 0; i--) {
        if (a[i] > b[i]) return 1;
        if (a[i] < b[i]) return -1;
    }
    return 0;
}

static int bn_is_zero(const bn a) {
    uint32_t x = 0;
    for (int i = 0; i < 8; i++) x |= a[i];
    return x == 0;
}

static uint32_t bn_add(bn r, const bn a, const bn b) {
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) { c += (uint64_t)a[i] + b[i]; r[i] = (uint32_t)c; c >>= 32; }
    return (uint32_t)c;
}

static uint32_t bn_sub(bn r, const bn a, const bn b) {
    int64_t c = 0;
    for (int i = 0; i < 8; i++) { c += (int64_t)a[i] - b[i]; r[i] = (uint32_t)c; c >>= 32; }
    return (uint32_t)(c & 1);
}

static int bn_bit(const bn a, int i) { return (a[i >> 5] >> (i & 31)) & 1; }

/* ---------------------------------------------------------------- модуль и Монтгомери */
void mod_init(modulus *m, const uint8_t n_be[32]) {
    bn_from_be(m->n, n_be);
    uint32_t x = 1, n0 = m->n[0];                    /* n0^{-1} mod 2^32 итерацией Ньютона */
    for (int i = 0; i < 5; i++) x *= 2 - n0 * x;
    m->ninv = (uint32_t)(0u - x);
    bn zero = {0};
    bn_sub(m->one, zero, m->n);                      /* R mod n = 2^256 - n (n > 2^255) */
    memcpy(m->r2, m->one, sizeof(bn));
    for (int i = 0; i < 256; i++) mod_add(m->r2, m->r2, m->r2, m);   /* R^2 mod n */
}

void mod_add(bn r, const bn a, const bn b, const modulus *m) {
    uint32_t c = bn_add(r, a, b);
    if (c || bn_cmp(r, m->n) >= 0) bn_sub(r, r, m->n);
}

void mod_sub(bn r, const bn a, const bn b, const modulus *m) {
    if (bn_sub(r, a, b)) bn_add(r, r, m->n);
}

void mont_mul(bn r, const bn a, const bn b, const modulus *m) {
    uint32_t t[10] = {0};
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 8; j++) {
            c = (uint64_t)t[j] + (uint64_t)a[j] * b[i] + (c >> 32);
            t[j] = (uint32_t)c;
        }
        c = (uint64_t)t[8] + (c >> 32);
        t[8] = (uint32_t)c;
        t[9] = (uint32_t)(c >> 32);
        uint32_t mm = t[0] * m->ninv;
        c = (uint64_t)t[0] + (uint64_t)mm * m->n[0];
        for (int j = 1; j < 8; j++) {
            c = (uint64_t)t[j] + (uint64_t)mm * m->n[j] + (c >> 32);
            t[j - 1] = (uint32_t)c;
        }
        c = (uint64_t)t[8] + (c >> 32);
        t[7] = (uint32_t)c;
        t[8] = t[9] + (uint32_t)(c >> 32);
    }
    bn res;
    memcpy(res, t, sizeof(bn));
    if (t[8] || bn_cmp(res, m->n) >= 0) bn_sub(res, res, m->n);
    memcpy(r, res, sizeof(bn));
}

void to_mont(bn r, const bn a, const modulus *m) { mont_mul(r, a, m->r2, m); }

void from_mont(bn r, const bn a, const modulus *m) {
    bn one = {1};
    mont_mul(r, a, one, m);
}

/* a^e, a — в форме Монтгомери, e — обычное число */
static void mont_pow(bn r, const bn a, const bn e, const modulus *m) {
    bn x;
    memcpy(x, m->one, sizeof(bn));
    for (int i = 255; i >= 0; i--) {
        mont_mul(x, x, x, m);
        if (bn_bit(e, i)) mont_mul(x, x, a, m);
    }
    memcpy(r, x, sizeof(bn));
}

static void mont_inv(bn r, const bn a, const modulus *m) {
    bn e, two = {2};
    bn_sub(e, m->n, two);                            /* n - 2 */
    mont_pow(r, a, e, m);
}

/* Привести 256-битное число по модулю n (n > 2^255, достаточно одного вычитания) */
static void mod_reduce(bn r, const bn a, const modulus *m) {
    memcpy(r, a, sizeof(bn));
    if (bn_cmp(r, m->n) >= 0) bn_sub(r, r, m->n);
}

/* (a * b) mod n для обычных чисел */
static void mod_mul_plain(bn r, const bn a, const bn b, const modulus *m) {
    bn t;
    mont_mul(t, a, b, m);
    mont_mul(r, t, m->r2, m);
}

/* ---------------------------------------------------------------- кривая */
static int curve_init(curve *c, const uint8_t p[32], const uint8_t a[32], const uint8_t b[32],
                      const uint8_t q[32], const uint8_t gx[32], const uint8_t gy[32]) {
    bn t;
    mod_init(&c->p, p);
    mod_init(&c->q, q);
    bn_from_be(t, a); to_mont(c->a, t, &c->p);
    bn_from_be(t, b); to_mont(c->b, t, &c->p);
    bn_from_be(t, gx); to_mont(c->g.X, t, &c->p);
    bn_from_be(t, gy); to_mont(c->g.Y, t, &c->p);
    memcpy(c->g.Z, c->p.one, sizeof(bn));
    c->g.inf = 0;
    return 0;
}

int curve_init_hex(curve *c, const char *p, const char *a, const char *b, const char *q,
                   const char *gx, const char *gy) {
    uint8_t P[32], A[32], B[32], Q[32], X[32], Y[32];
    const char *src[6] = {p, a, b, q, gx, gy};
    uint8_t *dst[6] = {P, A, B, Q, X, Y};
    for (int k = 0; k < 6; k++) {
        for (int i = 0; i < 32; i++) {
            unsigned v;
            char hx[3] = {src[k][2 * i], src[k][2 * i + 1], 0};
            v = 0;
            for (int j = 0; j < 2; j++) {
                char ch = hx[j];
                v = v * 16 + (unsigned)(ch >= 'a' ? ch - 'a' + 10 : ch >= 'A' ? ch - 'A' + 10 : ch - '0');
            }
            dst[k][i] = (uint8_t)v;
        }
    }
    return curve_init(c, P, A, B, Q, X, Y);
}

/* id-tc26-gost-3410-2012-256-paramSetB (= CryptoPro-A) */
static curve CURVE_B;
static int curve_b_ready = 0;

const curve *curve_param_set_b(void) {
    if (!curve_b_ready) {
        curve_init_hex(&CURVE_B,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd94",
            "00000000000000000000000000000000000000000000000000000000000000a6",
            "ffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14");
        curve_b_ready = 1;
    }
    return &CURVE_B;
}

/* Удвоение (общая формула dbl-2007-bl, любое a) */
static void pt_dbl(point *r, const point *p, const curve *c) {
    const modulus *m = &c->p;
    if (p->inf || bn_is_zero(p->Y)) { r->inf = 1; return; }
    bn XX, YY, YYYY, ZZ, S, M, T, t1, t2;
    mont_mul(XX, p->X, p->X, m);
    mont_mul(YY, p->Y, p->Y, m);
    mont_mul(YYYY, YY, YY, m);
    mont_mul(ZZ, p->Z, p->Z, m);
    mod_add(t1, p->X, YY, m); mont_mul(t1, t1, t1, m); mod_sub(t1, t1, XX, m); mod_sub(t1, t1, YYYY, m);
    mod_add(S, t1, t1, m);                                           /* S = 2((X+YY)^2 - XX - YYYY) */
    mont_mul(t2, ZZ, ZZ, m); mont_mul(t2, t2, c->a, m);
    mod_add(M, XX, XX, m); mod_add(M, M, XX, m); mod_add(M, M, t2, m);  /* M = 3XX + a ZZ^2 */
    mont_mul(T, M, M, m); mod_sub(T, T, S, m); mod_sub(T, T, S, m);    /* T = M^2 - 2S */
    point out;
    mod_add(t1, p->Y, p->Z, m); mont_mul(t1, t1, t1, m); mod_sub(t1, t1, YY, m); mod_sub(out.Z, t1, ZZ, m);
    memcpy(out.X, T, sizeof(bn));
    mod_sub(t1, S, T, m); mont_mul(t1, M, t1, m);
    mod_add(t2, YYYY, YYYY, m); mod_add(t2, t2, t2, m); mod_add(t2, t2, t2, m);
    mod_sub(out.Y, t1, t2, m);
    out.inf = 0;
    *r = out;
}

/* Сложение (add-2007-bl) */
static void pt_add(point *r, const point *p, const point *q, const curve *c) {
    const modulus *m = &c->p;
    if (p->inf) { *r = *q; return; }
    if (q->inf) { *r = *p; return; }
    bn Z1Z1, Z2Z2, U1, U2, S1, S2, H, I, J, R, V, t;
    mont_mul(Z1Z1, p->Z, p->Z, m);
    mont_mul(Z2Z2, q->Z, q->Z, m);
    mont_mul(U1, p->X, Z2Z2, m);
    mont_mul(U2, q->X, Z1Z1, m);
    mont_mul(t, q->Z, Z2Z2, m); mont_mul(S1, p->Y, t, m);
    mont_mul(t, p->Z, Z1Z1, m); mont_mul(S2, q->Y, t, m);
    mod_sub(H, U2, U1, m);
    mod_sub(R, S2, S1, m);
    if (bn_is_zero(H)) {
        if (bn_is_zero(R)) { pt_dbl(r, p, c); return; }
        r->inf = 1; return;
    }
    point out;
    mod_add(I, H, H, m); mont_mul(I, I, I, m);
    mont_mul(J, H, I, m);
    mod_add(R, R, R, m);
    mont_mul(V, U1, I, m);
    mont_mul(out.X, R, R, m); mod_sub(out.X, out.X, J, m); mod_sub(out.X, out.X, V, m); mod_sub(out.X, out.X, V, m);
    mod_sub(t, V, out.X, m); mont_mul(t, R, t, m);
    bn s1j; mont_mul(s1j, S1, J, m); mod_add(s1j, s1j, s1j, m);
    mod_sub(out.Y, t, s1j, m);
    mod_add(t, p->Z, q->Z, m); mont_mul(t, t, t, m); mod_sub(t, t, Z1Z1, m); mod_sub(t, t, Z2Z2, m);
    mont_mul(out.Z, t, H, m);
    out.inf = 0;
    *r = out;
}

void pt_mul(point *r, const bn k, const point *p, const curve *c) {
    point acc; acc.inf = 1;
    for (int i = 255; i >= 0; i--) {
        pt_dbl(&acc, &acc, c);
        if (bn_bit(k, i)) pt_add(&acc, &acc, p, c);
    }
    *r = acc;
}

/* k1*P + k2*Q одним проходом (приём Шамира) */
static void pt_mul2(point *r, const bn k1, const point *p, const bn k2, const point *q, const curve *c) {
    point pq, acc; acc.inf = 1;
    pt_add(&pq, p, q, c);
    for (int i = 255; i >= 0; i--) {
        pt_dbl(&acc, &acc, c);
        int b1 = bn_bit(k1, i), b2 = bn_bit(k2, i);
        if (b1 && b2) pt_add(&acc, &acc, &pq, c);
        else if (b1) pt_add(&acc, &acc, p, c);
        else if (b2) pt_add(&acc, &acc, q, c);
    }
    *r = acc;
}

/* В аффинные координаты (обычная форма, не Монтгомери) */
int pt_affine(bn x, bn y, const point *p, const curve *c) {
    const modulus *m = &c->p;
    if (p->inf) return GOSTC_ERR_POINT;
    bn zi, zi2, zi3, t;
    mont_inv(zi, p->Z, m);
    mont_mul(zi2, zi, zi, m);
    mont_mul(zi3, zi2, zi, m);
    mont_mul(t, p->X, zi2, m); from_mont(x, t, m);
    mont_mul(t, p->Y, zi3, m); from_mont(y, t, m);
    return 0;
}

/* Загрузить открытый ключ X||Y и проверить, что точка лежит на кривой */
int pt_load(point *p, const uint8_t pub[64], const curve *c) {
    const modulus *m = &c->p;
    bn x, y, xm, ym, lhs, rhs, t;
    bn_from_be(x, pub);
    bn_from_be(y, pub + 32);
    if (bn_cmp(x, m->n) >= 0 || bn_cmp(y, m->n) >= 0) return GOSTC_ERR_POINT;
    to_mont(xm, x, m); to_mont(ym, y, m);
    mont_mul(lhs, ym, ym, m);                                    /* y^2 */
    mont_mul(rhs, xm, xm, m); mont_mul(rhs, rhs, xm, m);         /* x^3 */
    mont_mul(t, c->a, xm, m); mod_add(rhs, rhs, t, m);           /* + a x */
    mod_add(rhs, rhs, c->b, m);                                  /* + b */
    if (bn_cmp(lhs, rhs) != 0) return GOSTC_ERR_POINT;
    memcpy(p->X, xm, sizeof(bn)); memcpy(p->Y, ym, sizeof(bn));
    memcpy(p->Z, m->one, sizeof(bn));
    p->inf = 0;
    return 0;
}

/* ---------------------------------------------------------------- операции ГОСТ Р 34.10-2012 */
int gost3410_public_key(const curve *c, const uint8_t priv[32], uint8_t pub[64]) {
    bn d, x, y;
    point Q;
    bn_from_be(d, priv);
    if (bn_is_zero(d) || bn_cmp(d, c->q.n) >= 0) return GOSTC_ERR_PARAM;
    pt_mul(&Q, d, &c->g, c);
    if (pt_affine(x, y, &Q, c)) return GOSTC_ERR_POINT;
    bn_to_be(pub, x); bn_to_be(pub + 32, y);
    memset(d, 0, sizeof d);
    return 0;
}

static void digest_to_e(bn e, const uint8_t digest[32], const curve *c) {
    bn a;
    bn_from_be(a, digest);
    mod_reduce(e, a, &c->q);
    if (bn_is_zero(e)) { memset(e, 0, sizeof(bn)); e[0] = 1; }
}

int gost3410_sign(const curve *c, const uint8_t priv[32], const uint8_t digest[32],
                  const uint8_t rand_k[32], uint8_t sig[64]) {
    const modulus *q = &c->q;
    bn d, e, k, x, y, r, s, t1, t2;
    point C;
    bn_from_be(d, priv);
    bn_from_be(k, rand_k);
    if (bn_is_zero(d) || bn_cmp(d, q->n) >= 0) return GOSTC_ERR_PARAM;
    if (bn_is_zero(k) || bn_cmp(k, q->n) >= 0) return GOSTC_ERR_PARAM;
    digest_to_e(e, digest, c);
    pt_mul(&C, k, &c->g, c);                       /* C = kP */
    if (pt_affine(x, y, &C, c)) return GOSTC_ERR_RETRY;
    mod_reduce(r, x, q);                           /* r = x_C mod q */
    if (bn_is_zero(r)) return GOSTC_ERR_RETRY;
    mod_mul_plain(t1, r, d, q);
    mod_mul_plain(t2, k, e, q);
    mod_add(s, t1, t2, q);                         /* s = (r d + k e) mod q */
    if (bn_is_zero(s)) return GOSTC_ERR_RETRY;
    bn_to_be(sig, r); bn_to_be(sig + 32, s);
    memset(d, 0, sizeof d); memset(k, 0, sizeof k);
    return 0;
}

int gost3410_verify(const curve *c, const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]) {
    const modulus *q = &c->q;
    bn r, s, e, em, vm, v, z1, z2, t, x, y, R;
    point Qp, C;
    bn_from_be(r, sig);
    bn_from_be(s, sig + 32);
    if (bn_is_zero(r) || bn_is_zero(s) || bn_cmp(r, q->n) >= 0 || bn_cmp(s, q->n) >= 0) return 0;
    if (pt_load(&Qp, pub, c)) return 0;
    digest_to_e(e, digest, c);
    to_mont(em, e, q); mont_inv(vm, em, q); from_mont(v, vm, q);   /* v = e^{-1} mod q */
    mod_mul_plain(z1, s, v, q);                                    /* z1 = s v */
    mod_mul_plain(t, r, v, q);
    bn zero = {0};
    mod_sub(z2, zero, t, q);                                       /* z2 = -r v */
    pt_mul2(&C, z1, &c->g, z2, &Qp, c);
    if (pt_affine(x, y, &C, c)) return 0;
    mod_reduce(R, x, q);
    return bn_cmp(R, r) == 0;
}

int gost3410_vko(const curve *c, const uint8_t priv[32], const uint8_t peer[64],
                 const uint8_t *ukm, size_t ukm_len, uint8_t out[32]) {
    bn d, u, k, x, y;
    point Qp, K;
    uint8_t ub[32] = {0}, xy[64];
    if (ukm_len > 32) return GOSTC_ERR_PARAM;
    bn_from_be(d, priv);
    if (bn_is_zero(d) || bn_cmp(d, c->q.n) >= 0) return GOSTC_ERR_PARAM;
    if (pt_load(&Qp, peer, c)) return GOSTC_ERR_POINT;
    memcpy(ub + 32 - ukm_len, ukm, ukm_len);
    bn_from_be(u, ub);
    mod_reduce(u, u, &c->q);
    if (bn_is_zero(u)) u[0] = 1;
    mod_mul_plain(k, u, d, &c->q);                 /* k = UKM * d mod q */
    if (bn_is_zero(k)) return GOSTC_ERR_PARAM;
    pt_mul(&K, k, &Qp, c);
    if (pt_affine(x, y, &K, c)) return GOSTC_ERR_POINT;
    bn_to_be(xy, x); bn_to_be(xy + 32, y);
    gostc_streebog256(xy, 64, out);
    memset(d, 0, sizeof d); memset(k, 0, sizeof k);
    return 0;
}

/* ---------------------------------------------------------------- экспорт для кривой paramSetB */
int gostc_public_key(const uint8_t priv[32], uint8_t pub[64]) {
    return gost3410_public_key(curve_param_set_b(), priv, pub);
}
int gostc_sign(const uint8_t priv[32], const uint8_t digest[32], const uint8_t rand_k[32], uint8_t sig[64]) {
    return gost3410_sign(curve_param_set_b(), priv, digest, rand_k, sig);
}
int gostc_verify(const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]) {
    return gost3410_verify(curve_param_set_b(), pub, digest, sig);
}
int gostc_vko256(const uint8_t priv[32], const uint8_t peer_pub[64], const uint8_t *ukm, size_t ukm_len, uint8_t out[32]) {
    return gost3410_vko(curve_param_set_b(), priv, peer_pub, ukm, ukm_len, out);
}
