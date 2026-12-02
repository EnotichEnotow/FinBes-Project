/*
 * gostc — российская криптография на C для прототипа «Мост рисков».
 *
 *   ГОСТ Р 34.11-2012  «Стрибог-256/512»       — хеш-функция
 *   Р 50.1.113-2016    HMAC_GOSTR3411_2012_256, KDF_GOSTR3411_2012_256
 *   ГОСТ Р 34.12-2015  «Кузнечик»               — блочный шифр 128/256
 *   ГОСТ Р 34.13-2015  режимы CTR (гаммирование) и MAC (имитовставка, OMAC)
 *   ГОСТ Р 34.10-2012  подпись и ВКО (выработка общего ключа), 256 бит,
 *                      кривая id-tc26-gost-3410-2012-256-paramSetB
 *
 * Соглашения о байтах совпадают с Python-библиотекой gostcrypto, поэтому
 * ключи, подписи и шифротексты совместимы в обе стороны (проверено тестами).
 *
 * ВНИМАНИЕ: учебная реализация. Не сертифицирована ФСБ, не защищена от атак
 * по побочным каналам (время выполнения зависит от секретного ключа).
 * В промышленной системе используются сертифицированные СКЗИ.
 *
 * Все функции возвращают 0 при успехе (кроме gostc_verify: 1 — подпись верна).
 */
#ifndef GOSTC_H
#define GOSTC_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#  define GOSTC_API __declspec(dllexport)
#else
#  define GOSTC_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define GOSTC_OK            0
#define GOSTC_ERR_PARAM    -1   /* неверный аргумент (ключ вне диапазона и т.п.) */
#define GOSTC_ERR_POINT    -2   /* точка не лежит на кривой */
#define GOSTC_ERR_RETRY    -3   /* r или s получились нулевыми — взять другое k */

GOSTC_API int  gostc_version(void);
GOSTC_API int  gostc_selftest(void);   /* 0 — все контрольные примеры стандартов сошлись */

/* ---- ГОСТ Р 34.11-2012 и Р 50.1.113-2016 ---- */
GOSTC_API void gostc_streebog256(const uint8_t *msg, size_t len, uint8_t out[32]);
GOSTC_API void gostc_streebog512(const uint8_t *msg, size_t len, uint8_t out[64]);
GOSTC_API void gostc_hmac256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len, uint8_t out[32]);

/* ---- ГОСТ Р 34.12-2015 / 34.13-2015 «Кузнечик» ---- */
GOSTC_API void gostc_kuz_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
GOSTC_API void gostc_kuz_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
/* CTR: синхропосылка 8 байт, счётчик = IV || 0^64; шифрование = расшифрование */
GOSTC_API void gostc_kuz_ctr(const uint8_t key[32], const uint8_t iv[8], const uint8_t *in, size_t len, uint8_t *out);
/* Имитовставка (OMAC/CMAC по ГОСТ Р 34.13-2015), 16 байт */
GOSTC_API void gostc_kuz_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]);

/* ---- ГОСТ Р 34.10-2012, 256 бит. Числа — big-endian, открытый ключ = X || Y ---- */
GOSTC_API int  gostc_public_key(const uint8_t priv[32], uint8_t pub[64]);
/* rand_k — случайное число 1 <= k < q от вызывающего (например, os.urandom) */
GOSTC_API int  gostc_sign(const uint8_t priv[32], const uint8_t digest[32], const uint8_t rand_k[32], uint8_t sig[64]);
GOSTC_API int  gostc_verify(const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]);
/* ВКО: K = (UKM * d mod q) * Q_peer, результат — Стрибог-256(X || Y) */
GOSTC_API int  gostc_vko256(const uint8_t priv[32], const uint8_t peer_pub[64], const uint8_t *ukm, size_t ukm_len, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
#endif /* GOSTC_H */
