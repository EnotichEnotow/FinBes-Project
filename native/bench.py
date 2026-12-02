"""Сравнение скорости: C-библиотека gostc против Python-реализации gostcrypto.

    python native/bench.py      → таблица в консоли и results/crypto_benchmark.md
"""
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def bench_backend(mode: str) -> dict:
    """Запустить замер в отдельном процессе с RB_CRYPTO=mode, чтобы движки не смешивались."""
    code = r'''
import os, statistics, time, json, sys
sys.path.insert(0, sys.argv[1])
from riskbridge import gostsec as G
def t(fn, n):
    xs = []
    for _ in range(n):
        s = time.perf_counter(); fn(); xs.append((time.perf_counter() - s) * 1000)
    return statistics.median(xs)
a, b = G.KeyPair.generate(), G.KeyPair.generate()
msg = os.urandom(300); sig = G.sign(a.private, msg); ukm = os.urandom(8)
k = G.SessionKeys.derive(os.urandom(32), b"ctx"); box = G.seal(k, msg, b"hdr")
n = 50 if G.backend().startswith("C") else 8
print(json.dumps({
  "backend": G.backend(),
  "Стрибог-256, 300 байт": t(lambda: G.streebog256(msg), n * 4),
  "Кузнечик CTR+OMAC (зашифровать 300 байт)": t(lambda: G.seal(k, msg, b"hdr"), n * 4),
  "Генерация ключевой пары ГОСТ Р 34.10": t(G.KeyPair.generate, n),
  "Подпись ГОСТ Р 34.10-2012": t(lambda: G.sign(a.private, msg), n),
  "Проверка подписи ГОСТ Р 34.10-2012": t(lambda: G.verify(a.public, msg, sig), n),
  "ВКО (выработка общего ключа)": t(lambda: G.vko(a.private, b.public, ukm), n),
}, ensure_ascii=False))
'''
    env = {**os.environ, "RB_CRYPTO": mode}
    out = subprocess.run([sys.executable, "-c", code, str(ROOT / "src")], env=env, capture_output=True, text=True, check=True)
    import json
    return json.loads(out.stdout)


if __name__ == "__main__":
    c, py = bench_backend("c"), bench_backend("python")
    rows = [k for k in c if k != "backend"]
    lines = ["# Скорость ГОСТ-криптографии: C (gostc) против Python (gostcrypto)\n",
             f"Платформа: {platform.system()} {platform.machine()}, Python {platform.python_version()}. Медиана, мс.\n",
             "| Операция | Python, мс | C, мс | Ускорение |", "|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r} | {py[r]:.2f} | {c[r]:.3f} | ×{py[r] / c[r]:.0f} |")
    text = "\n".join(lines)
    print(text)
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "crypto_benchmark.md").write_text(text + "\n", encoding="utf-8")
