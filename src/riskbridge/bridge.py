"""«Мост рисков»: модель протокола обмена сигналами между оператором связи и банком.

Логическая модель Моста (в одном процессе, без сети) — для ноутбука и тестов.
Сетевая версия с ГОСТ-шифрованием: protocol.py (сообщения) и services.py (HTTP-сервисы).
Модель показывает три вещи:

1. Минимизация данных. Банк передаёт не номер телефона, а псевдоним
   (HMAC на «Стрибоге», ГОСТ Р 34.11-2012), оператор возвращает только набор флагов.
   Номера собеседников, содержание разговоров и геолокация не передаются.
2. Согласие и аудит. Запрос возможен только по клиенту, давшему согласие
   в приложении банка; каждый запрос пишется в журнал (кто, когда, зачем).
3. Реакция банка. По итоговому скорингу выбирается мягкое действие:
   пропустить → «умная пауза» с проверкой по другому каналу →
   звонок доверенному лицу → блокировка (только для базы дропов).
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import Literal

from .signals import call_flags

# ---------------------------------------------------------------- псевдонимизация

def pseudonym(msisdn: str, shared_key: bytes) -> str:
    """Псевдоним номера: HMAC на хеше «Стрибог-256» (ГОСТ Р 34.11-2012, Р 50.1.113-2016).
    Одинаковый у банка и оператора, необратимый без ключа."""
    from .gostsec import hmac_streebog
    digits = "".join(ch for ch in msisdn if ch.isdigit())[-10:]
    return hmac_streebog(shared_key, digits.encode()).hex()[:40]


# ---------------------------------------------------------------- сторона оператора

CallerCategory = Literal["contact", "regular", "virtual_or_intl", "spoof_suspected", "marked_fraud"]


@dataclass
class CallEvent:
    """Запись о звонке в биллинге оператора (CDR). Хранится только у оператора."""
    start: datetime
    minutes: float | None         # None — звонок ещё идёт
    caller_category: CallerCategory
    in_contacts_history: bool     # звонили ли с этого номера раньше (за 6 мес.)


@dataclass
class SubscriberState:
    calls: list[CallEvent] = field(default_factory=list)
    last_sim_swap: datetime | None = None
    call_forwarding_on: bool = False


@dataclass
class BridgeResponse:
    """Всё, что банк получает от оператора. Никаких номеров и содержания."""
    request_id: str
    covered: bool                       # абонент обслуживается подключённым оператором
    call_active_now: int = 0
    unknown_call_30m: int = 0
    unknown_call_minutes_30m: float = 0.0
    caller_risk: int = 0                # 0 обычный, 1 виртуальный/международный, 2 подмена/помечен
    unknown_calls_24h: int = 0
    sim_swap_7d: int = 0
    call_forwarding_on: int = 0
    ttl_seconds: int = 120              # ответ годен 2 минуты и не хранится банком дольше

    def features(self) -> dict:
        d = asdict(self)
        for k in ("request_id", "covered", "ttl_seconds"):
            d.pop(k)
        return d




class OperatorNode:
    """Узел оператора связи: хранит свои данные и отвечает на запросы Моста."""

    def __init__(self, name: str, shared_key: bytes):
        self.name = name
        self._key = shared_key
        self._subs: dict[str, SubscriberState] = {}

    def register(self, msisdn: str) -> SubscriberState:
        st = SubscriberState()
        self._subs[pseudonym(msisdn, self._key)] = st
        return st

    def answer(self, pid: str, at: datetime, request_id: str) -> BridgeResponse:
        st = self._subs.get(pid)
        if st is None:
            return BridgeResponse(request_id=request_id, covered=False)
        calls = [((at - c.start).total_seconds() / 60, c.minutes, c.caller_category, c.in_contacts_history)
                 for c in st.calls if c.start <= at]
        swap_days = None if st.last_sim_swap is None else (at - st.last_sim_swap).total_seconds() / 86400
        return BridgeResponse(request_id=request_id, covered=True,
                              **call_flags(calls, swap_days, st.call_forwarding_on))


# ---------------------------------------------------------------- сам Мост

@dataclass
class AuditRecord:
    request_id: str
    bank: str
    operator: str
    at: str
    purpose: str
    consent: bool
    answered: bool


class RiskBridge:
    """Маршрутизатор запросов банк → оператор с проверкой согласия и журналом."""

    def __init__(self, shared_key: bytes):
        self._key = shared_key
        self._operators: dict[str, OperatorNode] = {}
        self._routing: dict[str, str] = {}   # псевдоним → оператор (аналог базы перенесённых номеров)
        self.audit: list[AuditRecord] = []
        self._n = 0

    def connect(self, op: OperatorNode) -> None:
        self._operators[op.name] = op

    def route(self, msisdn: str, operator: str) -> None:
        self._routing[pseudonym(msisdn, self._key)] = operator

    def query(self, bank: str, msisdn: str, at: datetime, consent: bool,
              purpose: str = "проверка перевода") -> BridgeResponse:
        self._n += 1
        rid = f"RB-{self._n:06d}"
        pid = pseudonym(msisdn, self._key)
        op_name = self._routing.get(pid)
        ok = consent and op_name in self._operators
        self.audit.append(AuditRecord(rid, bank, op_name or "-", at.isoformat(), purpose, consent, ok))
        if not ok:
            return BridgeResponse(request_id=rid, covered=False)
        return self._operators[op_name].answer(pid, at, rid)


# ---------------------------------------------------------------- политика банка

Action = Literal["пропустить", "умная пауза", "пауза + доверенное лицо", "блокировать"]


@dataclass
class Decision:
    score: float
    action: Action
    explanation: list[str]


def decide(score: float, tx: dict, resp: BridgeResponse, thr_pause: float, thr_hard: float,
           has_trusted_person: bool) -> Decision:
    """Выбор действия по скорингу. Пороги подбираются по экономике (economics.best_threshold)."""
    why: list[str] = []
    if tx.get("recipient_in_drop_db"):
        return Decision(score, "блокировать", ["получатель в базе дропов ФинЦЕРТ"])
    if resp.covered:
        if resp.call_active_now and resp.unknown_call_30m:
            why.append("клиент прямо сейчас разговаривает по телефону, и за 30 мин был звонок с незнакомого номера")
        elif resp.call_active_now:
            why.append("клиент прямо сейчас разговаривает по телефону")
        if resp.unknown_call_minutes_30m >= 10:
            why.append(f"за 30 мин {resp.unknown_call_minutes_30m:.0f} мин разговора с незнакомым номером")
        if resp.caller_risk >= 1:
            why.append("номер звонившего виртуальный/международный или похож на подмену")
        if resp.sim_swap_7d:
            why.append("SIM-карта заменена менее 7 дней назад")
        if resp.call_forwarding_on:
            why.append("включена переадресация вызовов")
    if tx.get("new_recipient"):
        why.append("новый получатель")
    if score >= thr_hard and has_trusted_person:
        return Decision(score, "пауза + доверенное лицо", why)
    if score >= thr_pause:
        return Decision(score, "умная пауза", why)
    return Decision(score, "пропустить", why)


CLIENT_MESSAGE = (
    "Перевод приостановлен на 2 часа. Мы видим, что во время перевода вы разговариваете "
    "с незнакомым номером. Сотрудники банка НИКОГДА не просят переводить деньги на "
    "«безопасный счёт». Положите трубку и перезвоните в банк по номеру на карте."
)
CLIENT_MESSAGE_GENERIC = (
    "Перевод приостановлен для дополнительной проверки. Мы свяжемся с вами по номеру, "
    "указанному в договоре. Сотрудники банка никогда не просят переводить деньги на «безопасный счёт»."
)


def client_message(resp: "BridgeResponse") -> str:
    """Текст для клиента при паузе. Про «незнакомый номер» говорим, только если разговор идёт
    сейчас И за последние 30 минут был звонок с незнакомого номера; иначе — нейтральный текст."""
    if resp.covered and resp.call_active_now and resp.unknown_call_30m:
        return CLIENT_MESSAGE
    return CLIENT_MESSAGE_GENERIC
