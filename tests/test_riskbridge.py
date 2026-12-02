"""Проверки прототипа: запуск — `python -m pytest -q` из корня проекта."""
import sys
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from riskbridge import data, economics as eco  # noqa: E402
from riskbridge.bridge import CallEvent, OperatorNode, RiskBridge, decide, pseudonym  # noqa: E402

KEY = b"test-key"
NOW = datetime(2026, 3, 12, 14, 0)


def _bridge():
    br = RiskBridge(KEY)
    op = OperatorNode("Оп", KEY)
    br.connect(op)
    br.route("+79001112233", "Оп")
    st = op.register("+79001112233")
    st.calls.append(CallEvent(NOW - timedelta(minutes=20), None, "spoof_suspected", False))
    return br


def test_pseudonym_is_stable_and_not_the_number():
    a = pseudonym("+7 900 111-22-33", KEY)
    assert a == pseudonym("89001112233", KEY)          # одинаковый при разной записи
    assert "9001112233" not in a                       # номер не раскрывается
    assert a != pseudonym("+7 900 111-22-33", b"other")  # без ключа не сопоставить


def test_response_contains_only_flags():
    r = _bridge().query("Банк", "+79001112233", NOW, consent=True)
    assert r.covered and r.call_active_now == 1 and r.caller_risk == 2
    assert r.unknown_call_minutes_30m >= 19
    text = str(r.__dict__)
    assert "9001112233" not in text                    # ни номера клиента, ни звонившего


def test_no_consent_no_data_but_audited():
    br = _bridge()
    r = br.query("Банк", "+79001112233", NOW, consent=False)
    assert not r.covered and r.call_active_now == 0
    assert br.audit[-1].consent is False and br.audit[-1].answered is False


def test_drop_db_blocks():
    r = _bridge().query("Банк", "+79001112233", NOW, consent=True)
    d = decide(0.01, {"recipient_in_drop_db": 1}, r, 0.5, 0.9, False)
    assert d.action == "блокировать"


def test_capacity_respected():
    s = np.linspace(0, 1, 10_000)
    assert eco.flag_with_capacity(s, 0.0, 1_500).sum() == 1_500


def test_economics():
    y = np.array([1, 1, 0, 0])
    amt = np.array([100_000, 50_000, 1_000, 1_000])
    o = eco.evaluate(y, amt, np.array([1, 0, 1, 0]))
    assert o.tp == 1 and o.fn == 1 and o.fp == 1
    assert o.loss_clients == 50_000 + (1 - eco.P_STOP) * 100_000
    assert o.fp_cost == eco.FP_COST


def test_generator_shape_and_rate():
    df = data.generate(n_per_month=10_000, seed=1)
    assert len(df) == 30_000
    assert abs(df.is_fraud.mean() - 0.0075) < 0.001
    assert set(data.ALL_FEATURES) <= set(df.columns)
