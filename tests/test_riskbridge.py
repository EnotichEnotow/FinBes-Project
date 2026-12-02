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


# ---------------------------------------------------------------- исправления по ревью
from riskbridge.bridge import BridgeResponse, client_message, CLIENT_MESSAGE, CLIENT_MESSAGE_GENERIC  # noqa: E402
from riskbridge.signals import call_flags  # noqa: E402


def test_window_counts_overlap_not_start():
    """Звонок идёт 35 минут и не закончен: в окне «последние 30 минут» должно быть 30 минут."""
    f = call_flags([(35, None, "virtual_or_intl", False)])
    assert f["call_active_now"] == 1 and f["unknown_call_30m"] == 1
    assert f["unknown_call_minutes_30m"] == 30.0 and f["caller_risk"] == 1


def test_window_partial_and_outside():
    f = call_flags([(50, 30, "regular", False)])        # шёл с −50 до −20 мин → 10 мин в окне
    assert f["unknown_call_minutes_30m"] == 10.0 and f["call_active_now"] == 0
    g = call_flags([(120, 30, "spoof_suspected", False)])  # закончился 90 мин назад → вне окна
    assert g["unknown_call_30m"] == 0 and g["caller_risk"] == 0 and g["unknown_calls_24h"] == 1


def test_known_contact_not_unknown():
    f = call_flags([(10, None, "contact", True)])
    assert f["call_active_now"] == 1 and f["unknown_call_30m"] == 0


def test_operator_node_uses_same_function():
    br = _bridge()  # абонент с активным звонком «подмена», начатым 20 мин назад
    r = br.query("Банк", "+79001112233", NOW, consent=True)
    assert r.unknown_call_minutes_30m == 20.0 and r.caller_risk == 2


def test_client_message_only_for_unknown_caller():
    talk_to_daughter = BridgeResponse("r", True, call_active_now=1)
    scam = BridgeResponse("r", True, call_active_now=1, unknown_call_30m=1, unknown_call_minutes_30m=25)
    assert client_message(talk_to_daughter) == CLIENT_MESSAGE_GENERIC
    assert client_message(scam) == CLIENT_MESSAGE


def test_generator_flags_consistent():
    df = data.generate(n_per_month=5_000, seed=3)
    assert ((df.unknown_call_30m == 1) & (df.unknown_calls_24h == 0)).sum() == 0
    assert (df.unknown_call_minutes_30m <= 30 * df.unknown_calls_24h + 1e-9).all()


def test_bank_falls_back_when_bridge_down(tmp_path, monkeypatch):
    """Мост выключен: банк не падает с 500, а принимает решение своей моделью и пишет причину."""
    from fastapi.testclient import TestClient
    from riskbridge import services as S
    from riskbridge.protocol import create_pki
    create_pki(tmp_path)
    monkeypatch.setattr(S, "PKI", tmp_path)
    monkeypatch.setattr(S, "BRIDGE_URL", "http://127.0.0.1:9")     # закрытый порт
    bank = TestClient(S.create_bank_app())
    bank.post("/test/client", json={"client_id": "c", "msisdn": "+79000000001", "age": 70, "avg_amount": 9000,
                                    "consent_id": "CNS-test"})
    r = bank.post("/v1/transfers", json={"client_id": "c", "amount": 50_000, "hour": 14})
    assert r.status_code == 200
    j = r.json()
    assert j["bridge"]["used"] and "503" in j["bridge"]["error"] and "fallback" in j["bridge"]
    assert j["model"] == "Только банк" and j["status"] in ("выполнен", "приостановлен")
    assert any("Мост недоступен" in x for x in j["explanation"])


def test_pause_outcomes(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from riskbridge import services as S
    from riskbridge.protocol import create_pki
    create_pki(tmp_path)
    monkeypatch.setattr(S, "PKI", tmp_path)
    monkeypatch.setattr(S, "BRIDGE_URL", "http://127.0.0.1:9")
    bank = TestClient(S.create_bank_app())
    bank.post("/test/client", json={"client_id": "c", "msisdn": "+79000000001", "age": 70, "avg_amount": 5000})
    ids = []
    for amount in (900_000, 950_000):                                # крупные переводы встают на паузу
        j = bank.post("/v1/transfers", json={"client_id": "c", "amount": amount, "hour": 3,
                                             "new_device_72h": 1, "remote_access_app": 1}).json()
        assert j["status"] == "приостановлен"
        ids.append(j["transfer_id"])
    assert bank.post(f"/v1/transfers/{ids[0]}/cancel").json()["status"] == "отменён клиентом"
    assert bank.post(f"/v1/transfers/{ids[1]}/confirm", json={}).json()["status"] == "выполнен после проверки"
    assert bank.post(f"/v1/transfers/{ids[0]}/confirm", json={}).status_code == 409
