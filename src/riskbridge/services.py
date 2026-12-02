"""Три HTTP-сервиса «Моста рисков»: банк, Мост, оператор связи (FastAPI).

Запуск по отдельности (из корня проекта, PYTHONPATH=src, RB_PKI=pki):
    uvicorn --factory riskbridge.services:create_operator_app --port 8003
    uvicorn --factory riskbridge.services:create_bridge_app   --port 8002
    uvicorn --factory riskbridge.services:create_bank_app     --port 8001
Проще всего — скриптом run_network_demo.py, который поднимает все три,
прогоняет сценарии и атаки и останавливает их.

Эндпоинты с префиксом /test/ — служебные «рычаги» для демонстрации
(начать звонок, заменить SIM, включить «злонамеренный» Мост). В реальной
системе их нет.
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import requests
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from . import data as D
from . import economics as E
from . import model as M
from .bridge import CallEvent, OperatorNode, SubscriberState, client_message, decide
from .gostsec import CryptoError, b64, canonical, check_certificate, sign, unb64, verify
from .protocol import (AuditLog, Identity, ReplayCache, bank_read_response, build_request, check_request_signature,
                       load_pki, operator_build_response, operator_open_request, route_token)

PKI = Path(os.environ.get("RB_PKI", "pki"))
BRIDGE_URL = os.environ.get("RB_BRIDGE_URL", "http://127.0.0.1:8002")
OPERATOR_URL = os.environ.get("RB_OPERATOR_URL", "http://127.0.0.1:8003")
RATE_LIMIT_PER_HOUR = int(os.environ.get("RB_RATE_LIMIT", "20"))


# ---- модели запросов (на уровне модуля, чтобы FastAPI их видел)
class Sub(BaseModel):
    msisdn: str


class Call(BaseModel):
    msisdn: str
    minutes_ago: float = 0
    minutes: float | None = None          # None — звонок идёт сейчас
    caller_category: str = "regular"
    in_contacts_history: bool = False


class Swap(BaseModel):
    msisdn: str
    days_ago: float = 1


class Client(BaseModel):
    client_id: str
    msisdn: str
    age: int
    avg_amount: float
    tenure_years: float = 5
    trusted_person: bool = False
    consent_id: str | None = None      # только для тестов: согласие уже есть


class Transfer(BaseModel):
    model_config = ConfigDict(json_schema_extra={
        "examples": [{"client_id": "anna", "amount": 40000, "hour": 14, "session_minutes": 6}]
    })
    client_id: str
    amount: float
    new_recipient: int = 1
    recipient_type: int = 0           # 0 физлицо, 1 юрлицо, 2 свой счёт
    hour: int | None = None
    tx_24h: int = 1
    new_device_72h: int = 0
    remote_access_app: int = 0
    recipient_in_drop_db: int = 0
    session_minutes: float = 3.0
    channel_mobile: int = 1


def _ca_public() -> bytes:
    return unb64(load_pki(PKI, "ca")["public"])


def _post(url: str, payload: dict, timeout: float = 3.0) -> dict:
    try:
        r = requests.post(url, json=payload, timeout=timeout)
    except requests.RequestException as e:          # узел недоступен или не ответил вовремя
        raise HTTPException(503, f"узел {url.split('/v1')[0]} недоступен: {type(e).__name__}")
    if r.status_code >= 400:
        detail = r.json().get("detail", r.text) if r.headers.get("content-type", "").startswith("application/json") else r.text
        raise HTTPException(r.status_code, detail)
    return r.json()


def _deny(code: int, err: Exception | str):
    raise HTTPException(code, str(err))


# ======================================================================= ОПЕРАТОР
def create_operator_app(name: str = "Оператор-А") -> FastAPI:
    app = FastAPI(title=f"{name}: узел оператора связи")
    cfg = load_pki(PKI, f"operator:{name}")
    me = Identity.from_json(cfg["identity"])
    route_key = unb64(cfg["route_key"])
    ca_pub = _ca_public()
    replay = ReplayCache()
    subs: dict[str, SubscriberState] = {}     # route_token → состояние абонента (биллинг)
    node = OperatorNode(name, route_key)       # переиспользуем расчёт флагов из bridge.py
    seen_requests: list[dict] = []             # что оператор увидел (для демонстрации)

    def state(msisdn: str) -> SubscriberState:
        t = route_token(route_key, msisdn)
        if t not in subs:
            subs[t] = SubscriberState()
            node._subs[t] = subs[t]
        return subs[t]

    @app.get("/health")
    def health():
        return {"ok": True, "service": name}

    @app.post("/v1/risk-signals")
    def risk_signals(msg: dict):
        try:
            body, keys = operator_open_request(me, msg, ca_pub, replay)
        except CryptoError as e:
            _deny(401, e)
        token = body["route_token"]
        seen_requests.append({"request_id": body["request_id"], "видит оператор": body})
        signals = None
        if token in subs:
            resp = node.answer(token, datetime.now(), body["request_id"])
            signals = resp.features()
        return operator_build_response(me, msg["header"], keys, signals)

    @app.post("/admin/sync")
    def sync():
        """Сообщить Мосту маршрутные токены своих абонентов (аналог БДПН)."""
        tokens = sorted(subs)
        body = {"operator": name, "url": OPERATOR_URL, "tokens": tokens, "ts": int(time.time())}
        return _post(f"{BRIDGE_URL}/v1/operators/register",
                     {"body": body, "cert": me.cert, "signature": b64(sign(me.keys.private, canonical(body)))})

    # ---- служебные рычаги для демонстрации



    @app.post("/test/subscriber")
    def t_sub(s: Sub):
        state(s.msisdn)
        return {"ok": True}

    @app.post("/test/call")
    def t_call(c: Call):
        st = state(c.msisdn)
        st.calls.append(CallEvent(datetime.now() - timedelta(minutes=c.minutes_ago), c.minutes,
                                  c.caller_category, c.in_contacts_history))
        return {"ok": True, "calls": len(st.calls)}

    @app.post("/test/sim_swap")
    def t_swap(s: Swap):
        state(s.msisdn).last_sim_swap = datetime.now() - timedelta(days=s.days_ago)
        return {"ok": True}

    @app.get("/test/seen")
    def t_seen():
        return seen_requests

    return app


# ======================================================================= МОСТ
def create_bridge_app() -> FastAPI:
    app = FastAPI(title="Мост рисков: маршрутизатор запросов")
    me = Identity.from_json(load_pki(PKI, "bridge")["identity"])
    ca_pub = _ca_public()
    operators: dict[str, dict] = {}          # имя → {cert, url}
    routes: dict[str, str] = {}              # route_token → оператор
    consents: dict[str, dict] = {}           # consent_id → {route_token, bank, expires, revoked}
    rate: dict[str, list[float]] = {}
    audit = AuditLog()
    seen: list[dict] = []
    mitm = {"enabled": False}

    @app.get("/health")
    def health():
        return {"ok": True, "service": me.name}

    @app.post("/v1/operators/register")
    def register(req: dict):
        try:
            pub = check_certificate(req["cert"], ca_pub, role="operator")
            if not verify(pub, canonical(req["body"]), unb64(req["signature"])):
                raise CryptoError("подпись оператора неверна")
        except CryptoError as e:
            _deny(401, e)
        name = req["body"]["operator"]
        operators[name] = {"cert": req["cert"], "url": req["body"]["url"]}
        for t in req["body"]["tokens"]:
            routes[t] = name
        audit.append(event="operator_register", operator=name, tokens=len(req["body"]["tokens"]))
        return {"ok": True, "routes": len(routes)}

    @app.post("/v1/consents")
    def add_consent(req: dict):
        """Банк регистрирует согласие клиента (подписанное ключом банка)."""
        try:
            pub = check_certificate(req["bank_cert"], ca_pub, role="bank")
            if not verify(pub, canonical(req["consent"]), unb64(req["signature"])):
                raise CryptoError("подпись банка под согласием неверна")
        except CryptoError as e:
            _deny(401, e)
        c = req["consent"]
        consents[c["consent_id"]] = {"route_token": c["route_token"], "bank": req["bank_cert"]["body"]["subject"],
                                     "expires": c["expires"], "revoked": False}
        audit.append(event="consent_add", consent_id=c["consent_id"], bank=consents[c["consent_id"]]["bank"])
        return {"ok": True}

    @app.post("/v1/consents/revoke")
    def revoke(req: dict):
        cid = req.get("consent_id")
        if cid in consents:
            consents[cid]["revoked"] = True
            audit.append(event="consent_revoke", consent_id=cid)
        return {"ok": True}

    @app.get("/v1/route/{token}")
    def route(token: str):
        op = routes.get(token)
        if not op:
            _deny(404, "абонент не обслуживается подключёнными операторами")
        return {"operator": op, "cert": operators[op]["cert"]}

    @app.post("/v1/risk-signals")
    def risk_signals(msg: dict):
        h = msg.get("header", {})
        try:
            bank = check_request_signature(msg, ca_pub)          # взаимная аутентификация банка
        except CryptoError as e:
            audit.append(event="reject", reason=str(e), request_id=h.get("request_id"))
            _deny(401, e)
        c = consents.get(h["consent_id"])
        if not c or c["revoked"] or c["bank"] != bank or c["route_token"] != h["route_token"] or c["expires"] < time.time():
            audit.append(event="reject", reason="нет действующего согласия", request_id=h["request_id"], bank=bank)
            _deny(403, "нет действующего согласия клиента на запрос к оператору")
        now = time.time()
        q = [t for t in rate.get(h["route_token"], []) if now - t < 3600]
        if len(q) >= RATE_LIMIT_PER_HOUR:
            audit.append(event="reject", reason="превышен лимит запросов по абоненту", request_id=h["request_id"], bank=bank)
            _deny(429, f"превышен лимит {RATE_LIMIT_PER_HOUR} запросов в час по одному абоненту (защита от слежки)")
        rate[h["route_token"]] = q + [now]
        op = routes.get(h["route_token"])
        if op != h["operator"]:
            _deny(404, "оператор в запросе не совпадает с маршрутом")
        seen.append({"request_id": h["request_id"], "заголовок": h,
                     "тело (зашифровано)": msg["payload"]["ct"][:48] + "…"})
        fwd = msg
        if mitm["enabled"]:                               # демонстрация атаки «человек посередине»
            ct = bytearray(unb64(msg["payload"]["ct"]))
            ct[0] ^= 0x01
            fwd = {**msg, "payload": {**msg["payload"], "ct": b64(bytes(ct))}}
        t0 = time.perf_counter()
        try:
            resp = _post(f"{operators[op]['url']}/v1/risk-signals", fwd)
        except HTTPException as e:
            audit.append(event="operator_reject", request_id=h["request_id"], bank=bank, operator=op, reason=e.detail)
            raise
        audit.append(event="query", request_id=h["request_id"], bank=bank, operator=op,
                     consent_id=h["consent_id"], purpose=h["purpose"],
                     operator_ms=round(1000 * (time.perf_counter() - t0)))
        return resp

    @app.get("/v1/audit")
    def get_audit():
        ok, bad = AuditLog.verify_chain(audit.records)
        return {"chain_ok": ok, "first_bad": bad, "records": audit.records}

    @app.get("/test/seen")
    def t_seen():
        return seen

    @app.post("/test/mitm")
    def t_mitm(req: dict):
        mitm["enabled"] = bool(req.get("enabled"))
        return mitm

    return app


# ======================================================================= БАНК
def _train_models(seed: int = 42):
    """Обучить модели и подобрать пороги политики API — те же, что в разделе 5а ноутбука."""
    df = D.generate(seed=seed)
    tr, va = df[df.month == 1], df[df.month == 2]
    fitted, pv = {}, {}
    for kind in ("bank", "bridge"):
        cols = M.features(kind)
        fitted[kind] = (M.make_gbm(0).fit(M._prep(tr[cols], False), tr.is_fraud), cols)
        pv[kind] = fitted[kind][0].predict_proba(M._prep(va[cols], False))[:, 1]
    va = va.reset_index(drop=True)
    thr_bank_only, _ = M.tune_api_thresholds(va, pv["bank"], None, E.CAPACITY, E.evaluate)
    thr_unmasked, thr_bridge = M.tune_api_thresholds(va, pv["bank"], pv["bridge"], E.CAPACITY, E.evaluate)
    return {"bank": (*fitted["bank"], thr_unmasked), "bridge": (*fitted["bridge"], thr_bridge),
            "bank_only_threshold": thr_bank_only}


def create_bank_app(name: str = "Банк-Б") -> FastAPI:
    app = FastAPI(title=f"{name} · проверка перевода",
                  description="Откройте «Проверить перевод», нажмите Try it out, затем Execute. В ответе появятся статус и номер перевода.",
                  openapi_tags=[{"name": "Переводы"}])
    cfg = load_pki(PKI, f"bank:{name}")
    me = Identity.from_json(cfg["identity"])
    route_key = unb64(cfg["route_key"])
    ca_pub = _ca_public()
    models = _train_models()
    clients: dict[str, dict] = {}
    route_cache: dict[str, dict] = {}
    transfers: dict[str, dict] = {}

    @app.get("/health")
    def health():
        return {"ok": True, "service": name,
                "thresholds": {"bank": models["bank"][2], "bridge": models["bridge"][2], "bank_only": models["bank_only_threshold"]}}


    @app.post("/test/client")
    def t_client(c: Client):
        clients[c.client_id] = c.model_dump()
        return {"ok": True}

    @app.post("/v1/clients/{client_id}/consent")
    def give_consent(client_id: str, days: int = 365):
        """Клиент включил «Мост рисков» в приложении банка — банк регистрирует согласие в Мосте."""
        c = clients[client_id]
        consent = {"consent_id": "CNS-" + os.urandom(4).hex(), "route_token": route_token(route_key, c["msisdn"]),
                   "expires": int(time.time()) + days * 86400}
        _post(f"{BRIDGE_URL}/v1/consents", {"consent": consent, "bank_cert": me.cert,
                                            "signature": b64(sign(me.keys.private, canonical(consent)))})
        c["consent_id"] = consent["consent_id"]
        return {"ok": True, "consent_id": consent["consent_id"]}


    def ask_bridge(c: dict) -> tuple[dict, dict]:
        token = route_token(route_key, c["msisdn"])
        info = {"used": True, "route_token": token}
        t0 = time.perf_counter()
        if token not in route_cache:
            try:
                r = requests.get(f"{BRIDGE_URL}/v1/route/{token}", timeout=2)
            except requests.RequestException as e:
                raise HTTPException(503, f"Мост недоступен: {type(e).__name__}")
            if r.status_code == 404:
                return None, {**info, "covered": False, "reason": "оператор абонента не подключён"}
            route_cache[token] = r.json()
        rt = route_cache[token]
        msg, pending = build_request(me, rt["cert"], ca_pub, token, c["consent_id"])
        t1 = time.perf_counter()
        resp = _post(f"{BRIDGE_URL}/v1/risk-signals", msg)
        t2 = time.perf_counter()
        flags = bank_read_response(resp, pending, ca_pub)
        t3 = time.perf_counter()
        info.update(request_id=msg["header"]["request_id"], operator=rt["operator"], covered=flags["covered"],
                    timings_ms={"подготовка и шифрование запроса": round(1000 * (t1 - t0)),
                                "Мост + оператор (сеть, проверки)": round(1000 * (t2 - t1)),
                                "проверка подписи и расшифровка ответа": round(1000 * (t3 - t2)),
                                "итого": round(1000 * (t3 - t0))})
        return flags, info

    @app.post("/v1/transfers", tags=["Переводы"], summary="Проверить перевод")
    def transfer(t: Transfer):
        """На подготовленном стенде пример заполнен для Анны. Скопируйте transfer_id из ответа, чтобы открыть историю или отменить перевод на паузе."""
        c = clients.get(t.client_id)
        if not c:
            _deny(404, "клиент не найден")
        hour = datetime.now().hour if t.hour is None else t.hour
        row = dict(amount=t.amount, amount_to_avg=t.amount / c["avg_amount"], hour=hour,
                   is_night=int(hour <= 5 or hour >= 23), channel_mobile=t.channel_mobile,
                   recipient_person=int(t.recipient_type == 0), recipient_own=int(t.recipient_type == 2),
                   new_recipient=t.new_recipient, tx_24h=t.tx_24h,
                   new_recipient_sum_24h=D.new_recipient_sum_24h(t.amount, t.new_recipient, t.tx_24h),
                   new_device_72h=t.new_device_72h,
                   remote_access_app=t.remote_access_app, recipient_in_drop_db=t.recipient_in_drop_db,
                   client_age=c["age"], tenure_years=c["tenure_years"], session_minutes=t.session_minutes)
        X = pd.DataFrame([row])
        m_bank, cols_bank, thr_bank = models["bank"]
        p_bank = float(m_bank.predict_proba(M._prep(X[cols_bank], False))[:, 1][0])

        bridge_info = {"used": False}
        flags = None
        needs_check = t.new_recipient == 1 and t.amount >= 10_000
        if needs_check and c["consent_id"]:
            try:
                flags, bridge_info = ask_bridge(c)
            except HTTPException as e:
                bridge_info = {"used": True, "error": f"{e.status_code}: {e.detail}",
                               "fallback": "решение принято банковской моделью без сигналов оператора"}
            except CryptoError as e:
                bridge_info = {"used": True, "error": f"криптопроверка ответа не пройдена: {e}",
                               "fallback": "решение принято банковской моделью без сигналов оператора"}
        elif needs_check:
            bridge_info = {"used": False, "reason": "клиент не давал согласия на Мост"}

        m_br, cols_br, thr_br = models["bridge"]
        Xb = X.copy()
        for f in D.BRIDGE_FEATURES:
            Xb[f] = flags[f] if flags and flags.get("covered") else np.nan
        p_br = float(m_br.predict_proba(M._prep(Xb[cols_br], False))[:, 1][0])

        from .bridge import BridgeResponse
        resp_obj = BridgeResponse(request_id=bridge_info.get("request_id", "-"), covered=bool(flags and flags.get("covered")),
                                  **({k: flags[k] for k in D.BRIDGE_FEATURES} if flags and flags.get("covered") else {}))
        use_bridge_model = bool(flags and flags.get("covered"))
        if use_bridge_model:
            score, thr = p_br, thr_br
        elif needs_check:     # Мост нужен, но сигналов нет (нет согласия, оператор не подключён, Мост недоступен)
            score, thr = p_bank, models["bank_only_threshold"]
        else:
            score, thr = p_bank, thr_bank
        dec = decide(score, row, resp_obj, thr_pause=thr, thr_hard=0.5, has_trusted_person=c["trusted_person"])
        if "error" in bridge_info:
            dec.explanation.append("Мост недоступен — решение по данным банка")
        status = {"пропустить": "выполнен", "блокировать": "заблокирован"}.get(dec.action, "приостановлен")
        tid = "TR-" + os.urandom(4).hex()
        transfers[tid] = {"client_id": t.client_id, "amount": t.amount, "status": status,
                          "decision": dec.action, "history": [(time.strftime("%H:%M:%S"), status, dec.action)]}
        return {
            "transfer_id": tid, "status": status,
            "decision": dec.action, "score": round(score, 4), "model": "Банк + Мост" if use_bridge_model else "Только банк",
            "score_bank_only": round(p_bank, 4), "decision_bank_only": "умная пауза" if p_bank >= models["bank_only_threshold"] else "пропустить",
            "explanation": dec.explanation, "bridge": bridge_info, "flags": flags,
            "client_message": client_message(resp_obj) if status == "приостановлен" else None,
        }

    @app.post("/v1/transfers/{tid}/cancel", tags=["Переводы"], summary="Отменить перевод на паузе")
    def cancel(tid: str):
        """Клиент прочитал предупреждение и отменил перевод — деньги остаются на счёте."""
        tr = transfers.get(tid) or _deny(404, "перевод не найден")
        if tr["status"] != "приостановлен":
            _deny(409, f"перевод в статусе «{tr['status']}», отмена невозможна")
        tr["status"] = "отменён клиентом"
        tr["history"].append((time.strftime("%H:%M:%S"), tr["status"], "клиент отменил после предупреждения"))
        return {"transfer_id": tid, **tr}

    @app.post("/v1/transfers/{tid}/confirm", tags=["Переводы"], summary="Подтвердить перевод после проверки банком")
    def confirm(tid: str, req: dict):
        """Сотрудник банка проверил операцию по независимому каналу (перезвонил по номеру из договора)
        и подтвердил, что клиент действует сам, без третьих лиц на линии."""
        tr = transfers.get(tid) or _deny(404, "перевод не найден")
        if tr["status"] != "приостановлен":
            _deny(409, f"перевод в статусе «{tr['status']}», подтверждение невозможно")
        tr["status"] = "выполнен после проверки"
        tr["history"].append((time.strftime("%H:%M:%S"), tr["status"], req.get("checked_by", "звонок банка по номеру из договора")))
        return {"transfer_id": tid, **tr}

    @app.get("/v1/transfers/{tid}", tags=["Переводы"], summary="Посмотреть статус и историю перевода")
    def get_transfer(tid: str):
        return {"transfer_id": tid, **(transfers.get(tid) or _deny(404, "перевод не найден"))}

    @app.get("/test/build_request/{client_id}")
    def t_build(client_id: str):
        """Собрать подписанный и зашифрованный запрос, не отправляя его (для демонстрации атак)."""
        c = clients[client_id]
        token = route_token(route_key, c["msisdn"])
        rt = requests.get(f"{BRIDGE_URL}/v1/route/{token}", timeout=10).json()
        msg, _ = build_request(me, rt["cert"], ca_pub, token, c["consent_id"] or "CNS-none")
        return msg

    return app
