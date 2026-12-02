"""Модели антифрода: правила, ML «только банк», ML «банк + Мост рисков»."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .data import BANK_FEATURES, BRIDGE_FEATURES

# ---------------------------------------------------------------- правила
# Набор правил в духе Работы 9 курса (П1–П8). Score = число сработавших правил,
# блокировка по базе дропов получает максимальный вес.
BANK_RULES = {
    "П1 новый получатель и сумма > 100 тыс.": lambda d: (d.new_recipient == 1) & (d.amount > 100_000),
    "П2 ночной перевод новому получателю": lambda d: (d.is_night == 1) & (d.new_recipient == 1),
    "П3 новое устройство (72 ч)": lambda d: d.new_device_72h == 1,
    "П5 получатель в базе дропов ФинЦЕРТ": lambda d: d.recipient_in_drop_db == 1,
    "П6 новым получателям за сутки > 200 тыс.": lambda d: d.new_recipient_sum_24h > 200_000,
    "П7 приложение удалённого доступа": lambda d: d.remote_access_app == 1,
    "П8 клиент 65+, новый получатель, > 50 тыс.": lambda d: (d.client_age >= 65) & (d.new_recipient == 1) & (d.amount > 50_000),
}

BRIDGE_RULES = {
    "М1 во время перевода идёт звонок + новый получатель + > 30 тыс.":
        lambda d: (d.call_active_now == 1) & (d.new_recipient == 1) & (d.amount > 30_000),
    "М2 длинный звонок с незнакомого номера (30 мин) + новый получатель":
        lambda d: (d.unknown_call_minutes_30m >= 10) & (d.new_recipient == 1),
    "М3 номер звонившего подозрительный (виртуальный/подмена)":
        lambda d: (d.caller_risk >= 1) & (d.new_recipient == 1) & (d.amount > 10_000),
    "М4 замена SIM за 7 дней или переадресация":
        lambda d: (d.sim_swap_7d == 1) | (d.call_forwarding_on == 1),
}


def rule_scores(d: pd.DataFrame, use_bridge: bool = False) -> np.ndarray:
    rules = dict(BANK_RULES)
    if use_bridge:
        rules.update(BRIDGE_RULES)
    s = np.zeros(len(d))
    for name, f in rules.items():
        hit = f(d).fillna(False).to_numpy(dtype=bool)
        s += hit * (10 if name.startswith("П5") else 1)
    # небольшой тай-брейк по сумме, чтобы при перегрузке проверялись крупные переводы
    return s + np.log1p(d.amount.to_numpy()) / 100


def rule_hits(d: pd.DataFrame, use_bridge: bool = True) -> pd.DataFrame:
    rules = dict(BANK_RULES)
    if use_bridge:
        rules.update(BRIDGE_RULES)
    return pd.DataFrame({k: f(d).fillna(False).astype(int) for k, f in rules.items()})


# ---------------------------------------------------------------- ML
def features(kind: str) -> list[str]:
    if kind == "bank":
        return list(BANK_FEATURES)
    if kind == "bridge":
        return list(BANK_FEATURES) + list(BRIDGE_FEATURES)
    raise ValueError(kind)


def make_gbm(seed: int = 0) -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        max_iter=300, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=40,
        l2_regularization=1.0, random_state=seed,
    )


def make_logreg() -> object:
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=0.5))


def _prep(X: pd.DataFrame, for_linear: bool) -> pd.DataFrame:
    X = X.copy()
    X["amount"] = np.log1p(X["amount"])
    if "new_recipient_sum_24h" in X:
        X["new_recipient_sum_24h"] = np.log1p(X["new_recipient_sum_24h"])
    X["amount_to_avg"] = np.log1p(X["amount_to_avg"])
    if for_linear:
        # линейной модели нужны значения без пропусков: пропуск = «данных Моста нет»
        X = X.fillna(0)
    return X


def fit_predict(train: pd.DataFrame, test: pd.DataFrame, kind: str, algo: str = "gbm", seed: int = 0):
    cols = features(kind)
    lin = algo == "logreg"
    model = make_logreg() if lin else make_gbm(seed)
    model.fit(_prep(train[cols], lin), train.is_fraud)
    p = model.predict_proba(_prep(test[cols], lin))[:, 1]
    return model, p


def quality(y, p) -> dict:
    return {"ROC-AUC": roc_auc_score(y, p), "PR-AUC": average_precision_score(y, p)}


def mask_coverage(d: pd.DataFrame, coverage: float, seed: int = 0) -> pd.DataFrame:
    """Имитирует частичное подключение операторов: у (1-coverage) клиентов
    сигналы Моста недоступны (NaN). Маска по клиенту, а не по переводу:
    оператор абонента либо подключён к Мосту, либо нет."""
    d = d.copy()
    rng = np.random.default_rng(seed)
    clients = d.client_id.unique()
    off = set(clients[rng.random(len(clients)) > coverage])
    m = d.client_id.isin(off)
    for c in BRIDGE_FEATURES:
        d[c] = d[c].astype(float)
        d.loc[m, c] = np.nan
    return d
