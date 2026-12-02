"""Экономика антифрода: стоимость ошибок и выбор порога.

Логика взята из Работ 7 и 9 курса:

* ложное срабатывание (честный перевод задержан) стоит банку FP_COST руб.
  (время оператора, недовольство клиента, риск жалобы);
* пропущенное мошенничество — клиент теряет всю сумму перевода;
* задержанное мошенничество предотвращается не всегда: клиент под
  диктовку мошенника часто подтверждает перевод. Доля остановленных
  атак среди задержанных — P_STOP;
* операторы могут проверить не более CAPACITY переводов в месяц.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

FP_COST = 2_000          # руб. за одну ложную тревогу (как в Работе 7)
P_STOP = 0.70            # доля задержанных атак, которые удаётся остановить
CAPACITY = 1_500         # проверок в месяц на 40 000 переводов (как в Работе 9)


@dataclass
class Outcome:
    threshold: float
    flagged: int
    tp: int
    fp: int
    fn: int
    recall: float
    precision: float
    loss_clients: float      # потери клиентов, руб.
    prevented: float         # предотвращённый ущерб, руб.
    fp_cost: float           # стоимость ложных тревог, руб.
    total_cost: float        # loss_clients + fp_cost
    load: float              # загрузка операторов, доля от CAPACITY

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def flag_with_capacity(scores: np.ndarray, threshold: float, capacity: int | None) -> np.ndarray:
    """Помечает переводы со score >= threshold, но не больше capacity штук
    (если сработок больше, операторы берут самые рискованные)."""
    flagged = scores >= threshold
    if capacity is not None and flagged.sum() > capacity:
        top = np.argsort(-scores)[:capacity]
        flagged = np.zeros_like(flagged)
        flagged[top] = True
    return flagged


def evaluate(y: np.ndarray, amount: np.ndarray, flagged: np.ndarray, threshold: float = np.nan,
             n_months: int = 1, p_stop: float = P_STOP, fp_cost: float = FP_COST,
             capacity: int = CAPACITY) -> Outcome:
    y = np.asarray(y).astype(bool)
    amount = np.asarray(amount, dtype=float)
    flagged = np.asarray(flagged).astype(bool)
    tp = int((flagged & y).sum())
    fp = int((flagged & ~y).sum())
    fn = int((~flagged & y).sum())
    missed = amount[~flagged & y].sum()
    caught = amount[flagged & y].sum()
    loss = missed + (1 - p_stop) * caught
    prevented = p_stop * caught
    fpc = fp * fp_cost
    return Outcome(
        threshold=float(threshold),
        flagged=int(flagged.sum()),
        tp=tp, fp=fp, fn=fn,
        recall=tp / max(tp + fn, 1),
        precision=tp / max(tp + fp, 1),
        loss_clients=float(loss),
        prevented=float(prevented),
        fp_cost=float(fpc),
        total_cost=float(loss + fpc),
        load=flagged.sum() / (capacity * n_months),
    )


def best_threshold(y, amount, scores, capacity: int | None = CAPACITY, n_months: int = 1,
                   grid: np.ndarray | None = None) -> tuple[float, pd.DataFrame]:
    """Подбор порога, минимизирующего total_cost при ограничении мощности операторов.
    Возвращает лучший порог и таблицу «порог → стоимость» для графика."""
    if grid is None:
        grid = np.unique(np.quantile(scores, np.linspace(0.80, 0.9995, 400)))
    rows = []
    for t in grid:
        fl = flag_with_capacity(scores, t, None if capacity is None else capacity * n_months)
        rows.append(evaluate(y, amount, fl, t, n_months=n_months).as_dict())
    tab = pd.DataFrame(rows)
    best = tab.loc[tab.total_cost.idxmin(), "threshold"]
    return float(best), tab
