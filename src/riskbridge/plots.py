"""Единый стиль графиков для отчёта (статичные PNG)."""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Цвет закреплён за сущностью и одинаков на всех рисунках
COLORS = {
    "Банк + Мост": "#257de0",
    "Только банк": "#f47230",
    "Правила банка": "#00b894",
    "Правила + Мост": "#f2a600",
}
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"


def style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.edgecolor": AXIS,
        "axes.labelcolor": INK2,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
        "axes.titlecolor": INK,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.color": GRID,
        "grid.linewidth": 0.6,
        "xtick.color": INK2,
        "ytick.color": INK2,
        "legend.frameon": False,
        "figure.dpi": 110,
        "savefig.dpi": 200,
        "savefig.bbox": "tight",
        "lines.linewidth": 2,
    })


def bar_labels(ax, bars, fmt="{:.0f}", inside=False):
    for b in bars:
        h = b.get_height() if not inside else b.get_width()
        if inside:
            ax.text(h, b.get_y() + b.get_height() / 2, " " + fmt.format(h), va="center", ha="left", color=INK, fontsize=9)
        else:
            ax.text(b.get_x() + b.get_width() / 2, h, fmt.format(h), ha="center", va="bottom", color=INK, fontsize=9)
