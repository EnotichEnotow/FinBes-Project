"""Протокол «Мост рисков» RB/1: защищённые сообщения банк ↔ Мост ↔ оператор.

Схема защиты — на уровне сообщений (как в СМЭВ, где каждое сообщение подписано),
поэтому она не зависит от транспорта. В промышленной версии транспорт
дополнительно защищается TLS на ГОСТ-алгоритмах через сертифицированное СКЗИ.

Кто что видит
-------------
* Банк: свой запрос и расшифрованный ответ оператора (7 флагов).
* Мост: только заголовок — какой банк, какой оператор, маршрутный токен
  абонента, номер согласия, время. Тело запроса и ответ зашифрованы
  «Кузнечиком» на ключе, которого у Моста нет.
* Оператор: маршрутный токен (по нему он находит своего абонента), цель
  запроса. Сумму, получателя и данные счёта оператор НЕ получает.

Как защищён запрос
------------------
1. Банк получает у Моста сертификат оператора абонента и проверяет подпись УЦ.
2. Банк вырабатывает одноразовую ключевую пару и общий ключ ВКО с открытым
   ключом оператора (ГОСТ Р 34.10-2012), из него по KDF на Стрибоге — ключи
   шифрования и имитовставки (в каждом запросе новые: прямая секретность).
3. Тело шифруется «Кузнечиком» (CTR), имитовставка — «Кузнечик»-OMAC,
   заголовок защищён от подмены как связанные данные (AAD).
4. Весь запрос подписывается ключом банка (ГОСТ Р 34.10-2012) — Мост и оператор
   проверяют, что он от настоящего банка-участника (взаимная аутентификация).
5. Метка времени + случайный nonce защищают от повторной отправки (replay).
6. Ответ оператора зашифрован на тех же сеансовых ключах и подписан ключом
   оператора — банк может доказать, откуда получил флаги.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .gostsec import (CertificateAuthority, CryptoError, KeyPair, SessionKeys, b64, canonical,
                      check_certificate, hmac_streebog, open_sealed, seal, sign, streebog256, unb64,
                      verify, vko)

VERSION = "RB/1"
MAX_SKEW_SECONDS = 60          # допустимое расхождение часов / «возраст» запроса
SIGNAL_FIELDS = ["call_active_now", "unknown_call_30m", "unknown_call_minutes_30m", "caller_risk",
                 "unknown_calls_24h", "sim_swap_7d", "call_forwarding_on"]


# ------------------------------------------------------------------ участники и ключи
@dataclass
class Identity:
    name: str
    role: str                  # bank | bridge | operator
    keys: KeyPair
    cert: dict

    def to_json(self) -> dict:
        return {"name": self.name, "role": self.role, "keys": self.keys.to_json(), "cert": self.cert}

    @staticmethod
    def from_json(d: dict) -> "Identity":
        return Identity(d["name"], d["role"], KeyPair.from_json(d["keys"]), d["cert"])


def create_pki(directory: Path, banks=("Банк-Б",), operators=("Оператор-А",)) -> dict:
    """Создать учебную инфраструктуру ключей: УЦ, Мост, банки, операторы.

    Ключ маршрутных токенов (route_key) выдаётся ТОЛЬКО банкам и операторам:
    Мост его не знает и поэтому не может по токену подобрать номер телефона.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    ca = CertificateAuthority()
    route_key = os.urandom(32)

    def ident(name, role):
        kp = KeyPair.generate()
        return Identity(name, role, kp, ca.issue(name, role, kp.public))

    files = {"ca": {"name": ca.name, "public": b64(ca.keys.public)}}
    bridge = ident("Мост рисков", "bridge")
    files["bridge"] = {"identity": bridge.to_json()}
    for b in banks:
        files[f"bank:{b}"] = {"identity": ident(b, "bank").to_json(), "route_key": b64(route_key)}
    for o in operators:
        files[f"operator:{o}"] = {"identity": ident(o, "operator").to_json(), "route_key": b64(route_key)}
    for k, v in files.items():
        safe = k.replace(":", "_")
        (directory / f"{safe}.json").write_text(json.dumps(v, ensure_ascii=False, indent=1), encoding="utf-8")
    return files


def load_pki(directory: Path, key: str) -> dict:
    return json.loads((Path(directory) / f"{key.replace(':', '_')}.json").read_text(encoding="utf-8"))


def route_token(route_key: bytes, msisdn: str) -> str:
    """Маршрутный токен абонента: HMAC на Стрибоге от 10 цифр номера."""
    digits = "".join(ch for ch in msisdn if ch.isdigit())[-10:]
    return hmac_streebog(route_key, digits.encode()).hex()[:40]


# ------------------------------------------------------------------ запрос (банк)
@dataclass
class PendingRequest:
    """То, что банк хранит у себя до получения ответа (одноразовые ключи)."""
    request_id: str
    keys: SessionKeys
    header: dict
    operator_public: bytes
    created: float = field(default_factory=time.time)


def build_request(bank: Identity, operator_cert: dict, ca_public: bytes, token: str,
                  consent_id: str, purpose: str = "transfer_check") -> tuple[dict, PendingRequest]:
    op_pub = check_certificate(operator_cert, ca_public, role="operator")
    eph = KeyPair.generate()
    ukm = os.urandom(8)
    header = {
        "version": VERSION,
        "request_id": "RB-" + uuid.uuid4().hex[:12],
        "ts": int(time.time()),
        "nonce": b64(os.urandom(16)),
        "bank": bank.name,
        "operator": operator_cert["body"]["subject"],
        "route_token": token,
        "consent_id": consent_id,
        "purpose": purpose,
        "ephemeral_public": b64(eph.public),
        "ukm": b64(ukm),
        "cipher": "GOST R 34.12-2015 Kuznyechik-CTR + OMAC; VKO GOST R 34.10-2012; KDF Streebog-256",
    }
    shared = vko(eph.private, op_pub, ukm)
    keys = SessionKeys.derive(shared, streebog256(canonical(header)))
    body = {"route_token": token, "purpose": purpose, "request_id": header["request_id"], "ts": header["ts"]}
    payload = seal(keys, canonical(body), aad=canonical(header))
    msg = {"header": header, "payload": payload, "bank_cert": bank.cert}
    msg["signature"] = b64(sign(bank.keys.private, canonical({"header": header, "payload": payload})))
    return msg, PendingRequest(header["request_id"], keys, header, op_pub)


def check_request_signature(msg: dict, ca_public: bytes) -> str:
    """Проверка, которую делают и Мост, и оператор: сертификат банка + подпись запроса."""
    bank_pub = check_certificate(msg["bank_cert"], ca_public, role="bank")
    if msg["bank_cert"]["body"]["subject"] != msg["header"]["bank"]:
        raise CryptoError("имя банка в заголовке не совпадает с сертификатом")
    if not verify(bank_pub, canonical({"header": msg["header"], "payload": msg["payload"]}), unb64(msg["signature"])):
        raise CryptoError("подпись банка неверна: запрос изменён в пути или подделан")
    return msg["header"]["bank"]


# ------------------------------------------------------------------ обработка (оператор)
class ReplayCache:
    def __init__(self):
        self._seen: dict[str, float] = {}

    def check(self, header: dict) -> None:
        now = time.time()
        if abs(now - header["ts"]) > MAX_SKEW_SECONDS:
            raise CryptoError("запрос устарел или из будущего (метка времени вне окна 60 с)")
        key = header["bank"] + "|" + header["nonce"]
        if key in self._seen:
            raise CryptoError("повторная отправка (replay): этот nonce уже использовался")
        self._seen = {k: t for k, t in self._seen.items() if now - t < 2 * MAX_SKEW_SECONDS}
        self._seen[key] = now


def operator_open_request(op: Identity, msg: dict, ca_public: bytes, replay: ReplayCache) -> tuple[dict, SessionKeys]:
    check_request_signature(msg, ca_public)
    header = msg["header"]
    if header["operator"] != op.name:
        raise CryptoError("запрос адресован другому оператору")
    replay.check(header)
    shared = vko(op.keys.private, unb64(header["ephemeral_public"]), unb64(header["ukm"]))
    keys = SessionKeys.derive(shared, streebog256(canonical(header)))
    body = json.loads(open_sealed(keys, msg["payload"], aad=canonical(header)))
    if body["route_token"] != header["route_token"] or body["request_id"] != header["request_id"]:
        raise CryptoError("тело запроса не соответствует заголовку")
    return body, keys


def operator_build_response(op: Identity, request_header: dict, keys: SessionKeys, signals: dict | None) -> dict:
    rh = {"request_id": request_header["request_id"], "operator": op.name, "ts": int(time.time()),
          "covered": signals is not None, "request_hash": streebog256(canonical(request_header)).hex()}
    content = {k: signals[k] for k in SIGNAL_FIELDS} if signals else {}
    payload = seal(keys, canonical(content), aad=canonical(rh))
    resp = {"header": rh, "payload": payload, "operator_cert": op.cert}
    resp["signature"] = b64(sign(op.keys.private, canonical({"header": rh, "payload": payload})))
    return resp


# ------------------------------------------------------------------ чтение ответа (банк)
def bank_read_response(resp: dict, pending: PendingRequest, ca_public: bytes) -> dict:
    op_pub = check_certificate(resp["operator_cert"], ca_public, role="operator")
    if op_pub != pending.operator_public:
        raise CryptoError("ответ подписан не тем оператором, которому адресован запрос")
    if not verify(op_pub, canonical({"header": resp["header"], "payload": resp["payload"]}), unb64(resp["signature"])):
        raise CryptoError("подпись оператора неверна: ответ изменён в пути")
    rh = resp["header"]
    if rh["request_id"] != pending.request_id or rh["request_hash"] != streebog256(canonical(pending.header)).hex():
        raise CryptoError("ответ относится к другому запросу")
    content = json.loads(open_sealed(pending.keys, resp["payload"], aad=canonical(rh)))
    return {"covered": rh["covered"], **content}


# ------------------------------------------------------------------ журнал аудита Моста
class AuditLog:
    """Журнал с цепочкой хешей (Стрибог): любое изменение прошлой записи обнаруживается.
    Это форензик-свойство: журнал можно предъявить при разборе спора или расследовании."""

    def __init__(self):
        self.records: list[dict] = []

    def append(self, **fields) -> dict:
        prev = self.records[-1]["hash"] if self.records else "0" * 64
        rec = {"n": len(self.records) + 1, "time": time.strftime("%Y-%m-%d %H:%M:%S"), **fields, "prev": prev}
        rec["hash"] = streebog256(canonical({k: v for k, v in rec.items() if k != "hash"})).hex()
        self.records.append(rec)
        return rec

    @staticmethod
    def verify_chain(records: list[dict]) -> tuple[bool, int | None]:
        prev = "0" * 64
        for r in records:
            body = {k: v for k, v in r.items() if k != "hash"}
            if r["prev"] != prev or streebog256(canonical(body)).hex() != r["hash"]:
                return False, r["n"]
            prev = r["hash"]
        return True, None
