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
  Содержание разговоров и номера собеседников банку не передаются.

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
    unknown_call = rng.random(n) < 0.07  # курьеры, врачи, сервисы...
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
            # --- сигналы оператора ---
            # люди нередко переводят деньги, разговаривая с родственником
            "call_active_now": (rng.random(n) < 0.09).astype(int),
            "unknown_call_30m": unknown_call.astype(int),
            "unknown_call_minutes_30m": np.where(unknown_call, np.round(rng.gamma(1.5, 2.0, n), 1), 0.0),
            "caller_risk": np.where(unknown_call, rng.choice(3, n, p=[0.84, 0.13, 0.03]), 0),
            "unknown_calls_24h": rng.poisson(0.5, n),
            "sim_swap_7d": (rng.random(n) < 0.012).astype(int),
            "call_forwarding_on": (rng.random(n) < 0.025).astype(int),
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

        # --- сигналы оператора ---
        if t == "vishing_cell":
            uc = rng.random() < 0.90
            r["call_active_now"] = int(rng.random() < 0.72)
            r["unknown_call_30m"] = int(uc)
            r["unknown_call_minutes_30m"] = round(float(rng.gamma(4.0, 6.0)), 1) if uc else 0.0
            # часть звонков с «чистых» сим-карт дропов — номер выглядит обычным
            r["caller_risk"] = int(rng.choice(3, p=[0.40, 0.42, 0.18])) if uc else 0
            r["unknown_calls_24h"] = 1 + int(rng.poisson(2.5))
            r["sim_swap_7d"] = int(rng.random() < 0.02)
            r["call_forwarding_on"] = int(rng.random() < 0.03)
        elif t == "vishing_messenger":
            # звонок в мессенджере оператор не видит; иногда был «прогревающий» звонок
            uc = rng.random() < 0.22
            r["call_active_now"] = int(rng.random() < 0.12)
            r["unknown_call_30m"] = int(uc)
            r["unknown_call_minutes_30m"] = round(float(rng.gamma(1.5, 2.0)), 1) if uc else 0.0
            r["caller_risk"] = int(rng.choice(3, p=[0.6, 0.3, 0.1])) if uc else 0
            r["unknown_calls_24h"] = int(rng.poisson(1.2))
            r["sim_swap_7d"] = int(rng.random() < 0.015)
            r["call_forwarding_on"] = int(rng.random() < 0.03)
        elif t == "ato":
            r["call_active_now"] = int(rng.random() < 0.06)
            r["unknown_call_30m"] = int(rng.random() < 0.10)
            r["unknown_call_minutes_30m"] = round(float(rng.gamma(1.5, 2.0)), 1) if r["unknown_call_30m"] else 0.0
            r["caller_risk"] = int(rng.choice(3, p=[0.7, 0.2, 0.1])) if r["unknown_call_30m"] else 0
            r["unknown_calls_24h"] = int(rng.poisson(0.8))
            r["sim_swap_7d"] = int(rng.random() < 0.45)
            r["call_forwarding_on"] = int(rng.random() < 0.30)
        else:
            uc = rng.random() < 0.08
            r["call_active_now"] = int(rng.random() < 0.10)
            r["unknown_call_30m"] = int(uc)
            r["unknown_call_minutes_30m"] = round(float(rng.gamma(1.5, 2.0)), 1) if uc else 0.0
            r["caller_risk"] = int(rng.choice(3, p=[0.84, 0.13, 0.03])) if uc else 0
            r["unknown_calls_24h"] = int(rng.poisson(0.6))
            r["sim_swap_7d"] = int(rng.random() < 0.012)
            r["call_forwarding_on"] = int(rng.random() < 0.025)
        rows.append(r)
    return pd.DataFrame(rows)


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
    df["new_recipient_sum_24h"] = (df["amount"] * df["new_recipient"] * (1 + 0.4 * (df["tx_24h"] - 1))).round()
    df.insert(0, "tx_id", np.arange(len(df)))
    cols = ["tx_id", "month", "client_id"] + ALL_FEATURES + ["is_fraud", "fraud_type"]
    return df[cols]
