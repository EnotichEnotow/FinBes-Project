/* Самопроверка по контрольным примерам из текстов стандартов. */
#include <stdio.h>
#include <string.h>

#include "gost3410_internal.h"
#include "gostc.h"

static void unhex(uint8_t *out, const char *hex) {
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + j];
            v = v * 16 + (unsigned)(c >= 'a' ? c - 'a' + 10 : c >= 'A' ? c - 'A' + 10 : c - '0');
        }
        out[i] = (uint8_t)v;
    }
}

static int check(const char *name, const uint8_t *got, const char *want_hex, size_t n, int verbose) {
    uint8_t want[128];
    unhex(want, want_hex);
    int ok = memcmp(got, want, n) == 0;
    if (verbose) printf("  [%s] %s\n", ok ? "OK" : "FAIL", name);
    return ok ? 0 : 1;
}

int gostc_version(void) {
    curve_param_set_b();      /* инициализировать параметры кривой до многопоточного использования */
    return 100;               /* 1.0.0 */
}

static int run(int verbose) {
    int fail = 0;
    uint8_t out[64], buf[64];
    const char *m1 = "012345678901234567890123456789012345678901234567890123456789012";

    /* ГОСТ Р 34.11-2012, пример 1 */
    gostc_streebog256((const uint8_t *)m1, 63, out);
    fail += check("Стрибог-256, ГОСТ Р 34.11-2012 пример 1", out,
                  "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500", 32, verbose);
    gostc_streebog512((const uint8_t *)m1, 63, out);
    fail += check("Стрибог-512, ГОСТ Р 34.11-2012 пример 1", out,
                  "1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa"
                  "00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48", 64, verbose);

    /* Р 50.1.113-2016, HMAC_GOSTR3411_2012_256 */
    uint8_t key32[32];
    for (int i = 0; i < 32; i++) key32[i] = (uint8_t)i;
    unhex(buf, "0126bdb87800af214341456563780100");
    gostc_hmac256(key32, 32, buf, 16, out);
    fail += check("HMAC-Стрибог-256, Р 50.1.113-2016", out,
                  "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9", 32, verbose);

    /* ГОСТ Р 34.12-2015, пример А.1 */
    uint8_t k[32], pt[64], ct[64];
    unhex(k, "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    unhex(pt, "1122334455667700ffeeddccbbaa9988");
    gostc_kuz_encrypt_block(k, pt, ct);
    fail += check("Кузнечик, зашифрование, ГОСТ Р 34.12-2015 А.1", ct, "7f679d90bebc24305a468d42b9d4edcd", 16, verbose);
    gostc_kuz_decrypt_block(k, ct, out);
    fail += check("Кузнечик, расшифрование", out, "1122334455667700ffeeddccbbaa9988", 16, verbose);

    /* ГОСТ Р 34.13-2015, примеры для «Кузнечика»: CTR и MAC */
    unhex(pt, "1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a"
              "112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011");
    uint8_t iv[8];
    unhex(iv, "1234567890abcef0");
    gostc_kuz_ctr(k, iv, pt, 64, ct);
    fail += check("Кузнечик-CTR, ГОСТ Р 34.13-2015", ct,
                  "f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee4"
                  "a5eae88be6356ed3d5e877f13564a3a5cb91fab1f20cbab6d1c6d15820bdba73", 64, verbose);
    gostc_kuz_mac(k, pt, 64, out);
    fail += check("Кузнечик-MAC (имитовставка), ГОСТ Р 34.13-2015", out, "336f4d296059fbe3", 8, verbose);

    /* ГОСТ Р 34.10-2012, пример А.1 (тестовая кривая из приложения стандарта) */
    curve tc;
    curve_init_hex(&tc,
        "8000000000000000000000000000000000000000000000000000000000000431",
        "0000000000000000000000000000000000000000000000000000000000000007",
        "5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e",
        "8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3",
        "0000000000000000000000000000000000000000000000000000000000000002",
        "08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8");
    uint8_t d[32], kk[32], e[32], pub[64], sig[64];
    unhex(d, "7a929ade789bb9be10ed359dd39a72c11b60961f49397eee1d19ce9891ec3b28");
    unhex(kk, "77105c9b20bcd3122823c8cf6fcc7b956de33814e95b7fe64fed924594dceab3");
    unhex(e, "2dfbc1b372d89a1188c09c52e0eec61fce52032ab1022e8e67ece6672b043ee5");
    gost3410_public_key(&tc, d, pub);
    fail += check("ГОСТ Р 34.10-2012 А.1: открытый ключ", pub,
                  "7f2b49e270db6d90d8595bec458b50c58585ba1d4e9b788f6689dbd8e56fd80b"
                  "26f1b489d6701dd185c8413a977b3cbbaf64d1c593d26627dffb101a87ff77da", 64, verbose);
    gost3410_sign(&tc, d, e, kk, sig);
    fail += check("ГОСТ Р 34.10-2012 А.1: подпись (r, s)", sig,
                  "41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493"
                  "01456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40", 64, verbose);
    int v = gost3410_verify(&tc, pub, e, sig);
    sig[63] ^= 1;
    int v_bad = gost3410_verify(&tc, pub, e, sig);
    if (verbose) printf("  [%s] ГОСТ Р 34.10-2012 А.1: проверка подписи (верная / испорченная)\n", (v && !v_bad) ? "OK" : "FAIL");
    fail += (v && !v_bad) ? 0 : 1;

    /* ВКО на рабочей кривой: общий ключ одинаков у обеих сторон */
    const curve *cb = curve_param_set_b();
    uint8_t a_priv[32], b_priv[32], a_pub[64], b_pub[64], ukm[8], s1[32], s2[32];
    unhex(a_priv, "1fdd8c3be2c2e3a1c4c8d3f2a9b0e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6");
    unhex(b_priv, "2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819");
    unhex(ukm, "0102030405060708");
    gost3410_public_key(cb, a_priv, a_pub);
    gost3410_public_key(cb, b_priv, b_pub);
    gost3410_vko(cb, a_priv, b_pub, ukm, 8, s1);
    gost3410_vko(cb, b_priv, a_pub, ukm, 8, s2);
    if (verbose) printf("  [%s] ВКО ГОСТ Р 34.10-2012: общий ключ совпадает у сторон\n", memcmp(s1, s2, 32) == 0 ? "OK" : "FAIL");
    fail += memcmp(s1, s2, 32) == 0 ? 0 : 1;
    return fail;
}

int gostc_selftest(void) { return run(0); }

#ifdef GOSTC_SELFTEST_MAIN
int main(void) {
    printf("gostc: самопроверка по контрольным примерам стандартов\n");
    int f = run(1);
    printf(f ? "ОШИБОК: %d\n" : "Все проверки пройдены\n", f);
    return f;
}
#endif
