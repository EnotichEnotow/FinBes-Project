"""Сверка C-библиотеки gostc с эталонной Python-реализацией gostcrypto.

Проверяется совместимость «байт в байт»: хеши, HMAC, шифрование, имитовставка,
открытые ключи, ВКО, а также что подпись, сделанная на C, проверяется в Python
и наоборот. Если C-библиотека не собрана под эту платформу, тесты пропускаются.
"""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

native = pytest.importorskip("riskbridge.gostc_native", reason="C-библиотека gostc не собрана (python native/build.py)")
from gostcrypto import gostcipher, gosthash, gosthmac, gostsignature  # noqa: E402

CURVE = gostsignature.CURVES_R_1323565_1_024_2019["id-tc26-gost-3410-2012-256-paramSetB"]
PY = gostsignature.new(gostsignature.MODE_256, CURVE)
Q = CURVE["q"]


def rnd(n):
    return os.urandom(n)


def test_selftest_passes():
    assert native._lib.gostc_selftest() == 0


@pytest.mark.parametrize("n", [0, 1, 31, 32, 63, 64, 65, 127, 128, 129, 200, 1000])
def test_streebog_matches(n):
    m = rnd(n)
    assert native.streebog256(m) == bytes(gosthash.new("streebog256", data=bytearray(m)).digest())
    assert native.streebog512(m) == bytes(gosthash.new("streebog512", data=bytearray(m)).digest())


def _hmac_by_definition(k, m):
    """HMAC по определению (Р 50.1.113-2016): H((K ^ opad) || H((K ^ ipad) || m)), блок 64 байта."""
    H = lambda x: bytes(gosthash.new("streebog256", data=bytearray(x)).digest())  # noqa: E731
    k0 = (H(k) if len(k) > 64 else k).ljust(64, b"\0")
    return H(bytes(a ^ 0x5C for a in k0) + H(bytes(a ^ 0x36 for a in k0) + m))


@pytest.mark.parametrize("klen,n", [(32, 0), (32, 16), (16, 100), (64, 64), (80, 10)])
def test_hmac_matches(klen, n):
    k, m = rnd(klen), rnd(n)
    assert native.hmac256(k, m) == _hmac_by_definition(k, m)
    if klen <= 64:                                  # gostcrypto не принимает ключи длиннее блока
        ref = gosthmac.new("HMAC_GOSTR3411_2012_256", bytearray(k))
        ref.update(bytearray(m))                    # (у new(data=b"") есть ошибка на пустом сообщении)
        assert native.hmac256(k, m) == bytes(ref.digest())


@pytest.mark.parametrize("n", [0, 1, 15, 16, 17, 33, 64, 250, 1000])
def test_ctr_matches(n):
    k, iv, m = rnd(32), rnd(8), rnd(n)
    ref = bytes(gostcipher.new("kuznechik", bytearray(k), gostcipher.MODE_CTR, init_vect=bytearray(iv)).encrypt(bytearray(m)))
    assert native.kuz_ctr(k, iv, m) == ref
    assert native.kuz_ctr(k, iv, native.kuz_ctr(k, iv, m)) == m


def _mac_by_definition(k, m):
    """Имитовставка по ГОСТ Р 34.13-2015, п. 5.6, поверх эталонного блочного шифра."""
    E = lambda b: bytes(gostcipher.new("kuznechik", bytearray(k), gostcipher.MODE_ECB).encrypt(bytearray(b)))  # noqa: E731

    def shift(b):
        v = (int.from_bytes(b, "big") << 1) & ((1 << 128) - 1)
        return (v ^ (0x87 if b[0] & 0x80 else 0)).to_bytes(16, "big")
    k1 = shift(E(bytes(16)))
    k2 = shift(k1)
    blocks = [m[i:i + 16] for i in range(0, len(m), 16)] or [b""]
    c = bytes(16)
    for b in blocks[:-1]:
        c = E(bytes(x ^ y for x, y in zip(c, b)))
    last = blocks[-1]
    if len(last) == 16:
        last = bytes(x ^ y for x, y in zip(last, k1))
    else:
        last = bytes(x ^ y for x, y in zip((last + b"\x80").ljust(16, b"\0"), k2))
    return E(bytes(x ^ y for x, y in zip(c, last)))


@pytest.mark.parametrize("n", [1, 15, 16, 17, 31, 32, 33, 48, 100, 513])
def test_mac_matches(n):
    k, m = rnd(32), rnd(n)
    assert native.kuz_mac(k, m) == _mac_by_definition(k, m)
    if n >= 16:                                     # gostcrypto падает на сообщениях короче блока
        ref = gostcipher.new("kuznechik", bytearray(k), gostcipher.MODE_MAC)
        ref.update(bytearray(m))
        assert native.kuz_mac(k, m) == bytes(ref.digest(16))


def _priv():
    return (int.from_bytes(rnd(32), "big") % (Q - 1) + 1).to_bytes(32, "big")


def test_public_key_matches():
    for _ in range(5):
        d = _priv()
        assert native.public_key(d) == bytes(PY.public_key_generate(bytearray(d)))


def test_signatures_cross_verify():
    for _ in range(5):
        d = _priv()
        pub = native.public_key(d)
        h = rnd(32)
        sig_c = native.sign_digest(d, h)
        assert PY.verify(bytearray(pub), bytearray(h), bytearray(sig_c))          # C → Python
        sig_py = bytes(PY.sign(bytearray(d), bytearray(h)))
        assert native.verify_digest(pub, h, sig_py)                               # Python → C
        bad = bytearray(sig_c); bad[5] ^= 1
        assert not native.verify_digest(pub, h, bytes(bad))
        assert not native.verify_digest(pub, rnd(32), sig_c)


def test_deterministic_sign_equals_python():
    d, h = _priv(), rnd(32)
    k = (int.from_bytes(rnd(32), "big") % (Q - 1) + 1).to_bytes(32, "big")
    import ctypes
    out = ctypes.create_string_buffer(64)
    assert native._lib.gostc_sign(d, h, k, out) == 0
    assert out.raw == bytes(PY.sign(bytearray(d), bytearray(h), bytearray(k)))


def test_vko_matches_python_formula():
    a, b = _priv(), _priv()
    ukm = rnd(8)
    pa, pb = native.public_key(a), native.public_key(b)
    shared = native.vko(a, pb, ukm)
    assert shared == native.vko(b, pa, ukm)
    k = (int.from_bytes(ukm, "big") * int.from_bytes(a, "big")) % Q
    x, y = PY._mul_point(k, int.from_bytes(pb[:32], "big"), int.from_bytes(pb[32:], "big"))
    ref = bytes(gosthash.new("streebog256", data=bytearray(x.to_bytes(32, "big") + y.to_bytes(32, "big"))).digest())
    assert shared == ref


def test_point_not_on_curve_rejected():
    d = _priv()
    pub = bytearray(native.public_key(d))
    pub[63] ^= 1                                    # точка больше не на кривой
    with pytest.raises(ValueError):
        native.vko(d, bytes(pub), b"\x01" * 8)
    assert not native.verify_digest(bytes(pub), rnd(32), b"\x01" * 64)
