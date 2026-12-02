"""Генератор синтетического обезличенного датасета переводов.

Реальные данные банков и операторов связи защищены банковской тайной,
тайной связи и 152-ФЗ, поэтому для прототипа используется синтетика.
Распределения подобраны по открытым описаниям схем мошенничества
(отчёты Банка России / ФинЦЕРТ, материалы курса) и НЕ являются
статистикой конкретного банка.

Каждая строка — один перевод. Признаки делятся на две группы:

* BANK_FEATURES — то, что банк видит сам (сумма, устройство, получатель...);
* BRIDGE_FEATURES — флаги, которые оператор связи вернул бы банку через
  «Мост рисков» в момент перевода (идёт ли звонок, с какого номера и т.д.).
  Они НЕ задаются напрямую: для каждого перевода генерируется история звонков
  абонента (биллинг), а флаги считаются функцией signals.call_flags — той же,
  что использует сервис оператора. Поэтому признаки согласованы между собой.

Типы мошенничества (столбец fraud_type):

* vishing_cell — звонок «службы безопасности» по сотовой сети,
  клиент сам переводит деньги («безопасный счёт»);
* vishing_messenger — та же схема, но звонок идёт через мессенджер,
  оператор его почти не видит (честное ограничение решения);
* ato — захват аккаунта (SIM-swap, новое устройство, удалённый доступ);
* other — прочие схемы (покупки, «инвестиции») без явных телеком-сигналов.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from .signals import call_flags

BANK_FEATURES = [
    "amount",
    "amount_to_avg",
    "hour",
    "is_night",
    "channel_mobile",
    "recipient_person",
    "recipient_own",
    "new_recipient",
    "tx_24h",
    "new_recipient_sum_24h",
    "new_device_72h",
    "remote_access_app",
    "recipient_in_drop_db",
    "client_age",
    "tenure_years",
    "session_minutes",
]

BRIDGE_FEATURES = [
    "call_active_now",
    "unknown_call_30m",
    "unknown_call_minutes_30m",
    "caller_risk",
    "unknown_calls_24h",
    "sim_swap_7d",
    "call_forwarding_on",
]

ALL_FEATURES = BANK_FEATURES + BRIDGE_FEATURES

FRAUD_TYPES = ["vishing_cell", "vishing_messenger", "ato", "other"]

# Доля типов мошенничества по месяцам: в 3-м месяце мошенники частично
# уходят в мессенджеры (имитация адаптации злоумышленников).
FRAUD_MIX = {
    1: [0.58, 0.17, 0.20, 0.05],
    2: [0.55, 0.20, 0.20, 0.05],
    3: [0.47, 0.28, 0.20, 0.05],
}


def _clients(rng: np.random.Generator, n: int) -> pd.DataFrame:
    age = np.clip(rng.normal(44, 15, n), 18, 92).round()
    tenure = np.clip(rng.exponential(5, n), 0, 30).round(1)
    # Средний перевод клиента, руб.: медиана ~6 тыс.
    avg_amount = np.exp(rng.normal(8.7, 0.7, n)).round(-1)
    return pd.DataFrame(
        {"client_id": np.arange(n), "client_age": age, "tenure_years": tenure, "avg_amount": avg_amount}
    )


def _honest(rng: np.random.Generator, cl: pd.DataFrame, n: int) -> pd.DataFrame:
    c = cl.sample(n, replace=True, random_state=int(rng.integers(1e9))).reset_index(drop=True)
    # крупные честные переводы: покупка авто/техники с рук, ремонт, залог за квартиру,
    # помощь родственникам — часто новому получателю-физлицу, как и у мошенников
    big = rng.random(n) < 0.07
    amount = np.where(big, np.exp(rng.normal(10.9, 1.0, n)),
                      c.avg_amount * np.exp(rng.normal(0, 0.6, n)))
    hour = rng.choice(24, n, p=_day_profile())
    rtype = rng.choice(3, n, p=[0.58, 0.30, 0.12])  # 0 физлицо, 1 юрлицо, 2 свой счёт
    rtype = np.where(big & (rng.random(n) < 0.7), 0, rtype)
    new_rec = (rng.random(n) < np.where(rtype == 2, 0.02, np.where(big, 0.55, 0.22))).astype(int)
    d = pd.DataFrame(
        {
            "client_id": c.client_id,
            "client_age": c.client_age,
            "tenure_years": c.tenure_years,
            "avg_amount": c.avg_amount,
            "amount": amount.round(),
            "hour": hour,
            "channel_mobile": (rng.random(n) < 0.78).astype(int),
            "recipient_type": rtype,
            "new_recipient": new_rec,
            "tx_24h": 1 + rng.poisson(1.3, n) + big * rng.poisson(0.8, n),
            "new_device_72h": (rng.random(n) < 0.03).astype(int),
            "remote_access_app": (rng.random(n) < 0.004).astype(int),
            "recipient_in_drop_db": (rng.random(n) < 0.0008).astype(int),
            "session_minutes": np.round(rng.gamma(2.0, 1.5, n) + big * rng.gamma(2.0, 1.5, n), 1),
            "is_fraud": 0,
            "fraud_type": "none",
        }
    )
    return d


def _day_profile() -> np.ndarray:
    p = np.array([1, 0.6, 0.4, 0.3, 0.3, 0.5, 1.5, 3, 4, 5, 5.5, 6, 6.5, 6, 6, 6, 6, 6.5, 7, 7, 6, 5, 3.5, 2])
    return p / p.sum()


def _fraud(rng: np.random.Generator, cl: pd.DataFrame, n: int, mix: list[float]) -> pd.DataFrame:
    types = rng.choice(FRAUD_TYPES, n, p=mix)
    # Жертвы телефонных схем чаще старшего возраста
    w = np.where(cl.client_age >= 55, 3.0, 1.0)
    c = cl.sample(n, replace=True, weights=w, random_state=int(rng.integers(1e9))).reset_index(drop=True)
    rows = []
    for i, t in enumerate(types):
        ca = c.iloc[i]
        r = dict(client_id=ca.client_id, client_age=ca.client_age, tenure_years=ca.tenure_years,
                 avg_amount=ca.avg_amount, fraud_type=t, is_fraud=1)
        vishing = t.startswith("vishing")
        if vishing:
            # мошенники дробят сумму на несколько переводов, медиана ~55 тыс.
            r["amount"] = round(float(np.exp(rng.normal(10.9, 0.9))))
            r["hour"] = int(rng.choice(24, p=_day_profile()))  # звонят днём!
            r["recipient_type"] = int(rng.choice(3, p=[0.88, 0.02, 0.10]))
            r["new_recipient"] = int(rng.random() < 0.93)
            r["tx_24h"] = 1 + int(rng.poisson(2.2))
            r["new_device_72h"] = int(rng.random() < 0.06)
            r["remote_access_app"] = int(rng.random() < 0.08)
            r["recipient_in_drop_db"] = int(rng.random() < 0.10)
            r["session_minutes"] = round(float(rng.gamma(2.5, 2.2)), 1)
            r["channel_mobile"] = int(rng.random() < 0.85)
        elif t == "ato":
            r["amount"] = round(float(ca.avg_amount * np.exp(rng.normal(2.4, 0.8))))
            r["hour"] = int(rng.integers(0, 24)) if rng.random() < 0.5 else int(rng.choice(24, p=_day_profile()))
            r["recipient_type"] = int(rng.choice(3, p=[0.92, 0.06, 0.02]))
            r["new_recipient"] = int(rng.random() < 0.9)
            r["tx_24h"] = 1 + int(rng.poisson(2.5))
            r["new_device_72h"] = int(rng.random() < 0.65)
            r["remote_access_app"] = int(rng.random() < 0.10)
            r["recipient_in_drop_db"] = int(rng.random() < 0.10)
            r["session_minutes"] = round(float(rng.gamma(1.5, 1.2)), 1)
            r["channel_mobile"] = int(rng.random() < 0.6)
        else:  # other
            r["amount"] = round(float(ca.avg_amount * np.exp(rng.normal(1.2, 0.8))))
            r["hour"] = int(rng.choice(24, p=_day_profile()))
            r["recipient_type"] = int(rng.choice(3, p=[0.6, 0.4, 0.0]))
            r["new_recipient"] = int(rng.random() < 0.85)
            r["tx_24h"] = 1 + int(rng.poisson(1.5))
            r["new_device_72h"] = int(rng.random() < 0.04)
            r["remote_access_app"] = int(rng.random() < 0.01)
            r["recipient_in_drop_db"] = int(rng.random() < 0.05)
            r["session_minutes"] = round(float(rng.gamma(2.0, 1.8)), 1)
            r["channel_mobile"] = int(rng.random() < 0.8)

        rows.append(r)
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ события звонков (биллинг оператора)
# Флаги оператора НЕ рисуются напрямую: генерируется история звонков абонента, а флаги
# считаются той же функцией signals.call_flags, что использует сервис оператора.
_SCAM_CAT = (["regular", "virtual_or_intl", "spoof_suspected"], [0.40, 0.42, 0.18])
_BG_UNKNOWN_CAT = (["regular", "virtual_or_intl", "spoof_suspected"], [0.84, 0.13, 0.03])


def _background(rng, calls, unknown_rate=0.45, recent_unknown_p=0.05, active_p=0.09):
    for _ in range(rng.poisson(1.2)):                         # звонки знакомым за сутки
        calls.append((rng.uniform(0, 1440), rng.gamma(1.5, 3.0), "contact", True))
    for _ in range(rng.poisson(unknown_rate)):                 # незнакомые номера за сутки
        calls.append((rng.uniform(0, 1440), rng.gamma(1.5, 1.5), rng.choice(_BG_UNKNOWN_CAT[0], p=_BG_UNKNOWN_CAT[1]), False))
    if rng.random() < recent_unknown_p:                        # курьер, врач, сервис — недавно
        calls.append((rng.uniform(0, 40), rng.gamma(1.2, 2.0), rng.choice(["regular", "virtual_or_intl"], p=[0.9, 0.1]), False))
    if rng.random() < active_p:                                # человек говорит по телефону во время перевода
        if rng.random() < 0.85:
            calls.append((rng.gamma(2.0, 4.0), None, "contact", True))
        else:
            calls.append((rng.gamma(2.0, 3.0), None, rng.choice(["regular", "virtual_or_intl"], p=[0.8, 0.2]), False))


def _events(rng, kind: str):
    """Вернуть (звонки, давность замены SIM в днях или None, переадресация)."""
    calls: list = []
    swap, fwd = None, False
    if kind == "vishing_cell":
        _background(rng, calls, unknown_rate=0.3, recent_unknown_p=0.0, active_p=0.0)
        for _ in range(rng.poisson(1.2)):                      # «прогревающие» звонки раньше
            calls.append((rng.uniform(40, 1440), rng.gamma(1.5, 2.0), rng.choice(_SCAM_CAT[0], p=_SCAM_CAT[1]), False))
        d = rng.gamma(4.0, 6.0) + 3.0                          # основной звонок «службы безопасности»
        cat = rng.choice(_SCAM_CAT[0], p=_SCAM_CAT[1])
        u = rng.random()
        if u < 0.72:                                           # мошенник на линии прямо сейчас
            calls.append((d, None, cat, False))
        elif u < 0.90:                                         # положил трубку только что
            end = rng.uniform(0, 15)
            calls.append((end + d, d, cat, False))
        else:                                                  # «переведите через час» — вне окна 30 мин
            end = rng.uniform(35, 180)
            calls.append((end + d, d, cat, False))
        swap = rng.uniform(0, 7) if rng.random() < 0.02 else None
        fwd = rng.random() < 0.03
    elif kind == "vishing_messenger":                          # звонок идёт в мессенджере — оператор его не видит
        _background(rng, calls, unknown_rate=0.6, recent_unknown_p=0.0, active_p=0.08)
        if rng.random() < 0.22:                                # короткий «прогревающий» сотовый звонок
            calls.append((rng.uniform(5, 30), rng.gamma(1.5, 2.0), rng.choice(_SCAM_CAT[0], p=_SCAM_CAT[1]), False))
        swap = rng.uniform(0, 7) if rng.random() < 0.015 else None
        fwd = rng.random() < 0.03
    elif kind == "ato":
        _background(rng, calls, unknown_rate=0.5, recent_unknown_p=0.10, active_p=0.05)
        swap = rng.uniform(0, 6) if rng.random() < 0.45 else None
        fwd = rng.random() < 0.30
    else:                                                      # честные переводы и «прочее»
        _background(rng, calls)
        swap = rng.uniform(0, 7) if rng.random() < 0.012 else None
        fwd = rng.random() < 0.025
    return calls, swap, fwd


def new_recipient_sum_24h(amount, new_recipient, tx_24h):
    """Сумма переводов новым получателям за сутки — одна формула для генератора и для API банка."""
    return (amount * new_recipient * (1 + 0.4 * (tx_24h - 1))).round() if hasattr(amount, "round") \
        else round(amount * new_recipient * (1 + 0.4 * (tx_24h - 1)))


def generate(n_per_month: int = 40_000, fraud_rate: float = 0.0075, months: int = 3,
             n_clients: int = 25_000, seed: int = 42) -> pd.DataFrame:
    """Сгенерировать датасет переводов за несколько месяцев.

    По умолчанию: 3 месяца по 40 000 переводов (как в Работе 9 курса),
    доля мошенничества 0,75 % (~300 атак в месяц).
    """
    rng = np.random.default_rng(seed)
    cl = _clients(rng, n_clients)
    parts = []
    for m in range(1, months + 1):
        n_fraud = int(round(n_per_month * fraud_rate))
        h = _honest(rng, cl, n_per_month - n_fraud)
        f = _fraud(rng, cl, n_fraud, FRAUD_MIX.get(m, FRAUD_MIX[3]))
        d = pd.concat([h, f], ignore_index=True)
        d["month"] = m
        parts.append(d)
    df = pd.concat(parts, ignore_index=True)
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)

    # производные признаки
    df["amount"] = df["amount"].clip(lower=10)
    df["amount_to_avg"] = (df["amount"] / df["avg_amount"]).round(2)
    df["is_night"] = ((df["hour"] <= 5) | (df["hour"] >= 23)).astype(int)
    df["recipient_person"] = (df["recipient_type"] == 0).astype(int)
    df["recipient_own"] = (df["recipient_type"] == 2).astype(int)
    df["new_recipient_sum_24h"] = new_recipient_sum_24h(df["amount"], df["new_recipient"], df["tx_24h"])
    flags = [call_flags(*_events(rng, k)) for k in df["fraud_type"]]
    df = pd.concat([df.reset_index(drop=True), pd.DataFrame(flags)], axis=1)
    df.insert(0, "tx_id", np.arange(len(df)))
    cols = ["tx_id", "month", "client_id"] + ALL_FEATURES + ["is_fraud", "fraud_type"]
    return df[cols]
