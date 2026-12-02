"""ГОСТ-криптография для «Моста рисков».

Используемые российские стандарты:

* ГОСТ Р 34.12-2015 «Кузнечик» — блочный шифр (128 бит блок, 256 бит ключ);
* ГОСТ Р 34.13-2015 — режимы: CTR (гаммирование) для шифрования и
  OMAC (имитовставка) для контроля целостности. Связка CTR + OMAC — та же,
  что в наборе TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC (RFC 9189);
* ГОСТ Р 34.11-2012 «Стрибог-256» — хеш-функция;
* Р 50.1.113-2016 — HMAC_GOSTR3411_2012_256 и KDF_GOSTR3411_2012_256;
* ГОСТ Р 34.10-2012 (256 бит, кривая id-tc26-gost-3410-2012-256-paramSetB) —
  электронная подпись и выработка общего ключа ВКО (по схеме RFC 7836, п. 4.3.1).

Два «движка» с одинаковым результатом (совместимы байт в байт, проверено тестами):

* **C** — собственная библиотека gostc (папка native/, обёртка gostc_native.py);
  используется по умолчанию, если библиотека собрана и прошла самопроверку;
* **Python** — библиотека gostcrypto (запасной вариант).

Выбор: переменная окружения RB_CRYPTO = auto (по умолчанию) | c | python.

Это учебный прототип: в промышленной системе те же алгоритмы выполняются
сертифицированным ФСБ средством криптозащиты (СКЗИ: КриптоПро CSP, ViPNet и др.),
а ключи хранятся в защищённых носителях/HSM.
"""
from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass

CURVE_NAME = "id-tc26-gost-3410-2012-256-paramSetB"
_Q = 0xffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893

_MODE = os.environ.get("RB_CRYPTO", "auto").lower()
_native = None
if _MODE in ("auto", "c"):
    try:
        from . import gostc_native as _native
    except ImportError as _e:
        if _MODE == "c":
            raise
        _native = None
BACKEND = "C (gostc)" if _native else "Python (gostcrypto)"

if _native is None:
    from gostcrypto import gostcipher, gosthash, gosthmac, gostsignature
    _CURVE = gostsignature.CURVES_R_1323565_1_024_2019[CURVE_NAME]


class CryptoError(Exception):
    """Любая ошибка проверки: подпись, имитовставка, сертификат, повтор."""


# ------------------------------------------------------------------ утилиты
def b64(b: bytes) -> str:
    return base64.b64encode(bytes(b)).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def canonical(obj) -> bytes:
    """Каноническая сериализация JSON для подписи (порядок ключей фиксирован)."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _sig_engine():
    return gostsignature.new(gostsignature.MODE_256, _CURVE)


def backend() -> str:
    """Какой движок криптографии используется сейчас."""
    return BACKEND


# ------------------------------------------------------------------ Стрибог, HMAC, KDF
def streebog256(data: bytes) -> bytes:
    if _native:
        return _native.streebog256(data)
    h = gosthash.new("streebog256", data=bytearray(data))
    return bytes(h.digest())


def hmac_streebog(key: bytes, data: bytes) -> bytes:
    if _native:
        return _native.hmac256(key, data)
    h = gosthmac.new("HMAC_GOSTR3411_2012_256", bytearray(key), data=bytearray(data))
    return bytes(h.digest())


def kdf256(key: bytes, label: bytes, seed: bytes) -> bytes:
    """KDF_GOSTR3411_2012_256 (Р 50.1.113-2016): HMAC(K, 0x01 | label | 0x00 | seed | 0x01 0x00)."""
    return hmac_streebog(key, b"\x01" + label + b"\x00" + seed + b"\x01\x00")


# ------------------------------------------------------------------ ГОСТ Р 34.10-2012
@dataclass
class KeyPair:
    private: bytes   # 32 байта
    public: bytes    # 64 байта (x || y)

    @staticmethod
    def generate() -> "KeyPair":
        while True:
            d = int.from_bytes(os.urandom(32), "big") % _Q
            if d > 0:
                break
        priv = d.to_bytes(32, "big")
        if _native:
            return KeyPair(priv, _native.public_key(priv))
        pub = bytes(_sig_engine().public_key_generate(bytearray(priv)))
        return KeyPair(priv, pub)

    def to_json(self) -> dict:
        return {"private": b64(self.private), "public": b64(self.public)}

    @staticmethod
    def from_json(d: dict) -> "KeyPair":
        return KeyPair(unb64(d["private"]), unb64(d["public"]))


def sign(private: bytes, data: bytes) -> bytes:
    """Подпись ГОСТ Р 34.10-2012 от хеша Стрибог-256 сообщения."""
    if _native:
        return _native.sign_digest(private, streebog256(data))
    return bytes(_sig_engine().sign(bytearray(private), bytearray(streebog256(data))))


def verify(public: bytes, data: bytes, signature: bytes) -> bool:
    if _native:
        return _native.verify_digest(public, streebog256(data), signature)
    try:
        return bool(_sig_engine().verify(bytearray(public), bytearray(streebog256(data)), bytearray(signature)))
    except Exception:
        return False


def vko(private: bytes, peer_public: bytes, ukm: bytes) -> bytes:
    """Выработка общего ключа ВКО ГОСТ Р 34.10-2012 (аналог ECDH), 256 бит.

    K = (UKM · d mod q) · Q_peer;  KEK = Стрибог-256(x || y).
    Кофактор кривой paramSetB равен 1.
    """
    if _native:
        try:
            return _native.vko(private, peer_public, ukm)
        except ValueError as e:
            raise CryptoError(str(e))
    eng = _sig_engine()
    d = int.from_bytes(private, "big")
    u = int.from_bytes(ukm, "big") or 1
    k = (u * d) % _Q
    x, y = int.from_bytes(peer_public[:32], "big"), int.from_bytes(peer_public[32:], "big")
    px, py = eng._mul_point(k, x, y)
    return streebog256(px.to_bytes(32, "big") + py.to_bytes(32, "big"))


# ------------------------------------------------------------------ Кузнечик CTR + OMAC
@dataclass
class SessionKeys:
    enc: bytes
    mac: bytes

    @staticmethod
    def derive(shared: bytes, context: bytes) -> "SessionKeys":
        return SessionKeys(kdf256(shared, b"riskbridge enc", context), kdf256(shared, b"riskbridge mac", context))


def _omac(key: bytes, data: bytes) -> bytes:
    if _native:
        return _native.kuz_mac(key, data)
    m = gostcipher.new("kuznechik", bytearray(key), gostcipher.MODE_MAC)
    m.update(bytearray(data))
    return bytes(m.digest(16))


def seal(keys: SessionKeys, plaintext: bytes, aad: bytes) -> dict:
    """Зашифровать (Кузнечик-CTR) и выработать имитовставку (Кузнечик-OMAC) по схеме
    encrypt-then-MAC. aad — открытые, но защищённые от подмены данные (заголовок)."""
    iv = os.urandom(8)  # для CTR «Кузнечика» синхропосылка — половина блока
    ct = _ctr(keys.enc, iv, plaintext)
    tag = _omac(keys.mac, len(aad).to_bytes(4, "big") + aad + iv + ct)
    return {"iv": b64(iv), "ct": b64(ct), "tag": b64(tag)}


def open_sealed(keys: SessionKeys, box: dict, aad: bytes) -> bytes:
    iv, ct, tag = unb64(box["iv"]), unb64(box["ct"]), unb64(box["tag"])
    expected = _omac(keys.mac, len(aad).to_bytes(4, "big") + aad + iv + ct)
    if not _consteq(expected, tag):
        raise CryptoError("имитовставка не сошлась: сообщение изменено или ключ неверный")
    return _ctr(keys.enc, iv, ct)


def _ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    """«Кузнечик» в режиме гаммирования: зашифрование и расшифрование совпадают."""
    if _native:
        return _native.kuz_ctr(key, iv, data)
    c = gostcipher.new("kuznechik", bytearray(key), gostcipher.MODE_CTR, init_vect=bytearray(iv))
    return bytes(c.encrypt(bytearray(data)))


def _consteq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0


# ------------------------------------------------------------------ сертификаты и УЦ
class CertificateAuthority:
    """Учебный удостоверяющий центр Моста. В реальности — аккредитованный УЦ."""

    def __init__(self, name: str = "УЦ Моста рисков (тестовый)", keys: KeyPair | None = None):
        self.name = name
        self.keys = keys or KeyPair.generate()
        self._serial = 0

    def issue(self, subject: str, role: str, public: bytes, days: int = 365) -> dict:
        self._serial += 1
        now = int(time.time())
        body = {
            "serial": f"{self._serial:04d}", "subject": subject, "role": role,
            "public_key": b64(public), "issuer": self.name,
            "algorithm": "GOST R 34.10-2012 256 / " + CURVE_NAME,
            "not_before": now - 60, "not_after": now + days * 86400,
        }
        return {"body": body, "signature": b64(sign(self.keys.private, canonical(body)))}


_VERIFIED_CERTS: dict[bytes, float] = {}   # хеш(сертификат + ключ УЦ) → время проверки


def check_certificate(cert: dict, ca_public: bytes, role: str | None = None) -> bytes:
    """Проверить сертификат: подпись УЦ, срок действия, роль. Вернуть открытый ключ субъекта.

    Подпись УЦ под сертификатом проверяется один раз, затем результат кешируется
    по хешу Стрибог от сертификата (аналог возобновления сессии в TLS). Срок и роль
    проверяются при каждом обращении; изменённый сертификат даёт другой хеш и
    проверяется заново."""
    body = cert.get("body", {})
    fp = streebog256(canonical(cert) + bytes(ca_public))
    if fp not in _VERIFIED_CERTS:
        if not verify(ca_public, canonical(body), unb64(cert.get("signature", ""))):
            raise CryptoError(f"сертификат «{body.get('subject')}» подписан не доверенным УЦ")
        _VERIFIED_CERTS[fp] = time.time()
    now = time.time()
    if not (body["not_before"] <= now <= body["not_after"]):
        raise CryptoError("сертификат просрочен")
    if role and body.get("role") != role:
        raise CryptoError(f"сертификат выдан для роли «{body.get('role')}», ожидалась «{role}»")
    return unb64(body["public_key"])
