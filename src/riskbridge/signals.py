"""Расчёт 7 флагов оператора из событий звонков — одна функция для сервиса и для генератора данных.

Звонок задаётся кортежем (start_min_ago, duration_min, category, known):
    start_min_ago — сколько минут назад начался звонок;
    duration_min  — длительность в минутах, None — разговор идёт сейчас;
    category      — contact | regular | virtual_or_intl | spoof_suspected | marked_fraud;
    known         — номер есть в истории звонков абонента (за 6 месяцев).

Окна считаются по ПЕРЕСЕЧЕНИЮ звонка с интервалом, а не по моменту начала: разговор, который
начался 35 минут назад и идёт до сих пор, даёт 30 минут в окне «последние 30 минут».
"""
from __future__ import annotations

from typing import Iterable, Optional, Tuple

Call = Tuple[float, Optional[float], str, bool]

RISK = {"contact": 0, "regular": 0, "virtual_or_intl": 1, "spoof_suspected": 2, "marked_fraud": 2}
WINDOW_MIN = 30.0
DAY_MIN = 1440.0


def _interval(call: Call) -> tuple[float, float]:
    """Интервал звонка на оси «минуты относительно момента перевода» (0 — сейчас)."""
    start_ago, dur, _, _ = call
    s = -float(start_ago)
    e = 0.0 if dur is None else min(s + float(dur), 0.0)
    return s, e


def is_unknown(call: Call) -> bool:
    return not call[3] and call[2] != "contact"


def call_flags(calls: Iterable[Call], sim_swap_days_ago: Optional[float] = None,
               forwarding: bool = False) -> dict:
    calls = list(calls)
    active = False
    minutes = 0.0
    risk = 0
    in_window = False
    day_count = 0
    for c in calls:
        s, e = _interval(c)
        unk = is_unknown(c)
        if c[1] is None:
            active = True
        if not unk:
            continue
        overlap = max(0.0, e - max(s, -WINDOW_MIN))
        if e >= -WINDOW_MIN:                 # звонок пересекает последние 30 минут
            in_window = True
            minutes += overlap
            risk = max(risk, RISK.get(c[2], 0))
        if e >= -DAY_MIN:
            day_count += 1
    return {
        "call_active_now": int(active),
        "unknown_call_30m": int(in_window),
        "unknown_call_minutes_30m": round(minutes, 1),
        "caller_risk": risk,
        "unknown_calls_24h": day_count,
        "sim_swap_7d": int(sim_swap_days_ago is not None and sim_swap_days_ago <= 7),
        "call_forwarding_on": int(bool(forwarding)),
    }
