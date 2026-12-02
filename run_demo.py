"""Быстрый запуск без Jupyter: python run_demo.py

Генерирует данные, обучает модели «Только банк» и «Банк + Мост»,
подбирает порог по деньгам и печатает итоговую таблицу.
Полный разбор с графиками — notebooks/riskbridge_prototype.ipynb.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

import pandas as pd  # noqa: E402

from riskbridge import data, economics as eco, model as M  # noqa: E402


def main(seed: int = 42) -> pd.DataFrame:
    df = data.generate(seed=seed)
    train, valid, test = (df[df.month == m].reset_index(drop=True) for m in (1, 2, 3))
    rows = {}
    for name, ub in [("Правила банка", False), ("Правила + Мост", True)]:
        fl = eco.flag_with_capacity(M.rule_scores(test, ub), 1, eco.CAPACITY)
        rows[name] = eco.evaluate(test.is_fraud, test.amount, fl, 1)
    for kind, name in [("bank", "ML: Только банк"), ("bridge", "ML: Банк + Мост")]:
        _, pv = M.fit_predict(train, valid, kind)
        _, pt = M.fit_predict(train, test, kind)
        thr, _ = eco.best_threshold(valid.is_fraud.values, valid.amount.values, pv)
        fl = eco.flag_with_capacity(pt, thr, eco.CAPACITY)
        rows[name] = eco.evaluate(test.is_fraud, test.amount, fl, thr)
        rows[name].pr_auc = M.quality(test.is_fraud, pt)["PR-AUC"]
    out = pd.DataFrame({
        k: {"Проверок": v.flagged, "Поймано": v.tp, "Ложных тревог": v.fp, "Полнота, %": round(100 * v.recall, 1),
            "Точность, %": round(100 * v.precision, 1), "Итого, млн руб.": round(v.total_cost / 1e6, 2)}
        for k, v in rows.items()
    }).T
    return out


if __name__ == "__main__":
    pd.set_option("display.width", 200)
    pd.set_option("display.max_columns", 20)
    print(main())
