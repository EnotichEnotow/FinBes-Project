"""Обёртка ctypes над C-библиотекой gostc (native/src).

Библиотека ищется в src/riskbridge/_native/: gostc.dll (Windows), libgostc.so (Linux),
libgostc.dylib (macOS). Пересобрать: python native/build.py
"""
from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

_DIR = Path(__file__).resolve().parent / "_native"
_NAMES = {"win32": ["gostc.dll"], "darwin": ["libgostc.dylib"]}.get(sys.platform, ["libgostc.so"])

_u8p = ctypes.c_char_p
_sz = ctypes.c_size_t


class NativeUnavailable(ImportError):
    pass


def _load():
    last = None
    for name in _NAMES:
        p = _DIR / name
        if p.exists():
            try:
                return ctypes.CDLL(str(p))
            except OSError as e:          # например, библиотека собрана под другую архитектуру
                last = e
    raise NativeUnavailable(f"C-библиотека gostc не найдена или не загрузилась в {_DIR} ({last})")


_lib = _load()
_sig = {
    "gostc_version": ([], ctypes.c_int),
    "gostc_selftest": ([], ctypes.c_int),
    "gostc_streebog256": ([_u8p, _sz, _u8p], None),
    "gostc_streebog512": ([_u8p, _sz, _u8p], None),
    "gostc_hmac256": ([_u8p, _sz, _u8p, _sz, _u8p], None),
    "gostc_kuz_encrypt_block": ([_u8p, _u8p, _u8p], None),
    "gostc_kuz_decrypt_block": ([_u8p, _u8p, _u8p], None),
    "gostc_kuz_ctr": ([_u8p, _u8p, _u8p, _sz, _u8p], None),
    "gostc_kuz_mac": ([_u8p, _u8p, _sz, _u8p], None),
    "gostc_public_key": ([_u8p, _u8p], ctypes.c_int),
    "gostc_sign": ([_u8p, _u8p, _u8p, _u8p], ctypes.c_int),
    "gostc_verify": ([_u8p, _u8p, _u8p], ctypes.c_int),
    "gostc_vko256": ([_u8p, _u8p, _u8p, _sz, _u8p], ctypes.c_int),
}
for _n, (_a, _r) in _sig.items():
    f = getattr(_lib, _n)
    f.argtypes, f.restype = _a, _r

VERSION = _lib.gostc_version()          # также инициализирует параметры кривой
if os.environ.get("RB_SKIP_SELFTEST") != "1" and _lib.gostc_selftest() != 0:
    raise NativeUnavailable("C-библиотека gostc не прошла самопроверку по контрольным примерам ГОСТ")

# порядок подгруппы q кривой id-tc26-gost-3410-2012-256-paramSetB
Q = 0xffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893
ERR_RETRY = -3


def _buf(n: int):
    return ctypes.create_string_buffer(n)


def streebog256(data: bytes) -> bytes:
    out = _buf(32)
    _lib.gostc_streebog256(bytes(data), len(data), out)
    return out.raw


def streebog512(data: bytes) -> bytes:
    out = _buf(64)
    _lib.gostc_streebog512(bytes(data), len(data), out)
    return out.raw


def hmac256(key: bytes, data: bytes) -> bytes:
    out = _buf(32)
    _lib.gostc_hmac256(bytes(key), len(key), bytes(data), len(data), out)
    return out.raw


def kuz_encrypt_block(key: bytes, block: bytes) -> bytes:
    out = _buf(16)
    _lib.gostc_kuz_encrypt_block(bytes(key), bytes(block), out)
    return out.raw


def kuz_ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    out = _buf(max(len(data), 1))
    _lib.gostc_kuz_ctr(bytes(key), bytes(iv), bytes(data), len(data), out)
    return out.raw[:len(data)]


def kuz_mac(key: bytes, data: bytes) -> bytes:
    out = _buf(16)
    _lib.gostc_kuz_mac(bytes(key), bytes(data), len(data), out)
    return out.raw


def public_key(private: bytes) -> bytes:
    out = _buf(64)
    if _lib.gostc_public_key(bytes(private), out) != 0:
        raise ValueError("неверный закрытый ключ")
    return out.raw


def sign_digest(private: bytes, digest: bytes) -> bytes:
    out = _buf(64)
    while True:
        k = int.from_bytes(os.urandom(32), "big") % Q
        if k == 0:
            continue
        rc = _lib.gostc_sign(bytes(private), bytes(digest), k.to_bytes(32, "big"), out)
        if rc == 0:
            return out.raw
        if rc != ERR_RETRY:
            raise ValueError(f"ошибка подписи gostc: {rc}")


def verify_digest(public: bytes, digest: bytes, signature: bytes) -> bool:
    if len(public) != 64 or len(signature) != 64:
        return False
    return _lib.gostc_verify(bytes(public), bytes(digest), bytes(signature)) == 1


def vko(private: bytes, peer_public: bytes, ukm: bytes) -> bytes:
    out = _buf(32)
    rc = _lib.gostc_vko256(bytes(private), bytes(peer_public), bytes(ukm), len(ukm), out)
    if rc != 0:
        raise ValueError("ВКО: неверный ключ или точка не на кривой")
    return out.raw
