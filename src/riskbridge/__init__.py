"""Прототип «Мост рисков»: обмен сигналами оператор связи ↔ банк для антифрода."""
from .data import ALL_FEATURES, BANK_FEATURES, BRIDGE_FEATURES, generate  # noqa: F401
from .economics import CAPACITY, FP_COST, P_STOP, best_threshold, evaluate, flag_with_capacity  # noqa: F401

__version__ = "1.0.0"
