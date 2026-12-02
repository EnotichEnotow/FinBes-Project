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


# ---------------------------------------------------------------- логика реального API банка
API_MIN_AMOUNT = 10_000     # банк обращается к Мосту только для нового получателя и суммы от 10 тыс. руб.


def api_mask(d: pd.DataFrame) -> np.ndarray:
    """Переводы, по которым API банка запрашивает Мост (при наличии согласия клиента)."""
    return ((d.new_recipient == 1) & (d.amount >= API_MIN_AMOUNT)).to_numpy()


def api_policy_flags(d: pd.DataFrame, p_bank: np.ndarray, p_bridge: np.ndarray | None,
                     thr_bank: float, thr_bridge: float | None, capacity: int,
                     consent_share: float = 1.0, seed: int = 0, thr_fallback: float | None = None) -> np.ndarray:
    """Повторяет решение services.transfer на целом месяце:
    * сигналы оператора есть только у переводов из api_mask (и только у клиентов с согласием);
    * для них — модель «Банк + Мост» со своим порогом, для остальных — модель «Только банк»;
    * если перевод требует запроса к Мосту, но сигналов нет (нет согласия) — порог thr_fallback
      (порог политики «Только банк»);
    * получатель из базы дропов блокируется всегда;
    * при перегрузке операторы проверяют переводы с наибольшей вероятностью мошенничества."""
    m = np.zeros(len(d), dtype=bool)
    need = np.zeros(len(d), dtype=bool)
    if p_bridge is not None:
        need = api_mask(d)
        m = need.copy()
        if consent_share < 1.0:
            rng = np.random.default_rng(seed)
            clients = d.client_id.unique()
            ok = set(clients[rng.random(len(clients)) < consent_share])
            m = m & d.client_id.isin(ok).to_numpy()
    p = np.where(m, p_bridge if p_bridge is not None else p_bank, p_bank)
    thr_other = np.where(need & ~m, thr_fallback if thr_fallback is not None else thr_bank, thr_bank)
    flagged = np.where(m, p >= (thr_bridge if thr_bridge is not None else 1.0), p_bank >= thr_other)
    if flagged.sum() > capacity:
        top = np.argsort(-np.where(flagged, p, -1.0))[:capacity]
        flagged = np.zeros(len(p), dtype=bool)
        flagged[top] = True
    return flagged | (d.recipient_in_drop_db.to_numpy() == 1)


def tune_api_thresholds(d: pd.DataFrame, p_bank: np.ndarray, p_bridge: np.ndarray | None, capacity: int,
                        evaluate, n_grid: int = 40) -> tuple[float, float | None]:
    """Подобрать пороги политики API на валидационном месяце по минимуму
    «потери клиентов + стоимость ложных тревог» (сетка по квантилям)."""
    y, amt = d.is_fraud.values, d.amount.values
    qs = np.linspace(0.5, 0.9995, n_grid)
    if p_bridge is None:
        grid_b = np.unique(np.quantile(p_bank, qs))
        costs = [evaluate(y, amt, api_policy_flags(d, p_bank, None, t, None, capacity)).total_cost for t in grid_b]
        return float(grid_b[int(np.argmin(costs))]), None
    m = api_mask(d)
    grid_u = np.unique(np.quantile(p_bank[~m], qs))
    grid_m = np.unique(np.quantile(p_bridge[m], np.linspace(0.3, 0.999, n_grid)))
    best = (np.inf, None, None)
    for tu in grid_u:
        for tm in grid_m:
            c = evaluate(y, amt, api_policy_flags(d, p_bank, p_bridge, tu, tm, capacity)).total_cost
            if c < best[0]:
                best = (c, float(tu), float(tm))
    return best[1], best[2]
