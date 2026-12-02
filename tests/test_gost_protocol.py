"""Тесты ГОСТ-криптографии и протокола RB/1. Запуск: python -m pytest -q"""
import copy
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gostcrypto import gostcipher  # noqa: E402

from riskbridge import gostsec as G  # noqa: E402
from riskbridge.protocol import (AuditLog, Identity, ReplayCache, bank_read_response, build_request,  # noqa: E402
                                 operator_build_response, operator_open_request, route_token)


# ---------------------------------------------------------------- контрольные примеры стандартов
def test_kuznyechik_test_vector_gost_34_12_2015():
    """ГОСТ Р 34.12-2015, приложение А.1: зашифрование одного блока."""
    key = bytearray.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
    c = gostcipher.new("kuznechik", key, gostcipher.MODE_ECB, pad_mode=gostcipher.PAD_MODE_1)
    out = bytes(c.encrypt(bytearray.fromhex("1122334455667700ffeeddccbbaa9988"))).hex()
    assert out == "7f679d90bebc24305a468d42b9d4edcd"


def test_streebog256_test_vector_gost_34_11_2012():
    """ГОСТ Р 34.11-2012, пример 1 (сообщение '0123…012', 63 байта)."""
    m = b"012345678901234567890123456789012345678901234567890123456789012"
    assert G.streebog256(m).hex() == "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"


# ---------------------------------------------------------------- примитивы
def test_signature_and_vko():
    a, b = G.KeyPair.generate(), G.KeyPair.generate()
    s = G.sign(a.private, b"msg")
    assert G.verify(a.public, b"msg", s) and not G.verify(a.public, b"msg!", s) and not G.verify(b.public, b"msg", s)
    ukm = b"\x01" * 8
    assert G.vko(a.private, b.public, ukm) == G.vko(b.private, a.public, ukm)
    assert G.vko(a.private, b.public, ukm) != G.vko(a.private, b.public, b"\x02" * 8)


def test_seal_detects_tampering_and_wrong_aad():
    k = G.SessionKeys.derive(b"k" * 32, b"ctx")
    box = G.seal(k, b"secret flags", b"header")
    assert G.open_sealed(k, box, b"header") == b"secret flags"
    with pytest.raises(G.CryptoError):
        G.open_sealed(k, box, b"header2")
    bad = dict(box, ct=G.b64(bytes([G.unb64(box["ct"])[0] ^ 1]) + G.unb64(box["ct"])[1:]))
    with pytest.raises(G.CryptoError):
        G.open_sealed(k, bad, b"header")


# ---------------------------------------------------------------- протокол
@pytest.fixture(scope="module")
def pki():
    ca = G.CertificateAuthority()

    def ident(n, r):
        kp = G.KeyPair.generate()
        return Identity(n, r, kp, ca.issue(n, r, kp.public))
    return ca, ident("Банк-Б", "bank"), ident("Оператор-А", "operator"), ident("Оператор-В", "operator")


SIG = {"call_active_now": 1, "unknown_call_30m": 1, "unknown_call_minutes_30m": 25.0, "caller_risk": 1,
       "unknown_calls_24h": 2, "sim_swap_7d": 0, "call_forwarding_on": 0}


def test_full_roundtrip(pki):
    ca, bank, op, _ = pki
    msg, pend = build_request(bank, op.cert, ca.keys.public, "tok", "CNS-1")
    assert "tok" not in G.unb64(msg["payload"]["ct"]).decode("latin1")   # тело зашифровано
    body, keys = operator_open_request(op, msg, ca.keys.public, ReplayCache())
    assert body["route_token"] == "tok"
    resp = operator_build_response(op, msg["header"], keys, SIG)
    assert bank_read_response(resp, pend, ca.keys.public) == {"covered": True, **SIG}


def test_wrong_operator_cannot_decrypt(pki):
    ca, bank, op, op2 = pki
    msg, _ = build_request(bank, op.cert, ca.keys.public, "tok", "CNS-1")
    msg2 = copy.deepcopy(msg)
    msg2["header"]["operator"] = op2.name          # подмена адресата ломает подпись банка
    with pytest.raises(G.CryptoError):
        operator_open_request(op2, msg2, ca.keys.public, ReplayCache())


def test_replay_and_stale_rejected(pki):
    ca, bank, op, _ = pki
    rc = ReplayCache()
    msg, _ = build_request(bank, op.cert, ca.keys.public, "tok", "CNS-1")
    operator_open_request(op, msg, ca.keys.public, rc)
    with pytest.raises(G.CryptoError, match="replay"):
        operator_open_request(op, msg, ca.keys.public, rc)
    rc.check({"ts": int(time.time()), "bank": "b", "nonce": "n1"})
    with pytest.raises(G.CryptoError, match="устарел"):
        rc.check({"ts": int(time.time()) - 3600, "bank": "b", "nonce": "n2"})


def test_tampered_response_rejected(pki):
    ca, bank, op, _ = pki
    msg, pend = build_request(bank, op.cert, ca.keys.public, "tok", "CNS-1")
    _, keys = operator_open_request(op, msg, ca.keys.public, ReplayCache())
    resp = operator_build_response(op, msg["header"], keys, SIG)
    resp["header"]["covered"] = False                       # Мост пытается «обнулить» ответ
    with pytest.raises(G.CryptoError):
        bank_read_response(resp, pend, ca.keys.public)


def test_foreign_ca_rejected(pki):
    ca, _, op, _ = pki
    rogue = G.CertificateAuthority("Поддельный УЦ")
    kp = G.KeyPair.generate()
    fake_bank = Identity("Банк-Б", "bank", kp, rogue.issue("Банк-Б", "bank", kp.public))
    msg, _ = build_request(fake_bank, op.cert, ca.keys.public, "tok", "CNS-1")
    with pytest.raises(G.CryptoError, match="не доверенным УЦ"):
        operator_open_request(op, msg, ca.keys.public, ReplayCache())


def test_role_enforced(pki):
    ca, bank, _, _ = pki
    with pytest.raises(G.CryptoError, match="роли"):
        G.check_certificate(bank.cert, ca.keys.public, role="operator")


def test_route_token_stable_and_keyed():
    k1, k2 = b"a" * 32, b"b" * 32
    assert route_token(k1, "+7 900 111-22-33") == route_token(k1, "89001112233")
    assert route_token(k1, "+79001112233") != route_token(k2, "+79001112233")


def test_audit_chain_detects_edit():
    log = AuditLog()
    for i in range(5):
        log.append(event="query", request_id=f"R{i}", bank="Банк-Б")
    assert AuditLog.verify_chain(log.records) == (True, None)
    recs = copy.deepcopy(log.records)
    recs[2]["bank"] = "Другой банк"
    assert AuditLog.verify_chain(recs) == (False, 3)
