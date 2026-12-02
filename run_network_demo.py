"""Сетевая демонстрация «Моста рисков» с ГОСТ-шифрованием.

    python run_network_demo.py           # поднять 3 сервиса, прогнать сценарии и атаки, остановить
    python run_network_demo.py --keep    # оставить сервисы работать (Swagger: http://127.0.0.1:8001/docs)

Что происходит:
1. Создаётся учебная PKI: УЦ, сертификаты ГОСТ Р 34.10-2012 для банка, Моста, оператора (папка pki/).
2. Запускаются 3 отдельных процесса: оператор :8003, Мост :8002, банк :8001.
3. Прогоняются сценарии переводов и попытки атак, замеряется задержка.
4. Итог пишется в results/network_demo.md и results/network_demo.json.
"""
from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from riskbridge.gostsec import CertificateAuthority, KeyPair, b64, backend, canonical, sign, unb64  # noqa: E402
from riskbridge.protocol import AuditLog, Identity, build_request, create_pki, load_pki  # noqa: E402

PKI = ROOT / "pki"
BANK, BRIDGE, OPER = "http://127.0.0.1:8001", "http://127.0.0.1:8002", "http://127.0.0.1:8003"
LOG: dict = {"scenarios": [], "attacks": [], "latency": {}, "visibility": {}, "crypto_backend": backend(),
            "pause_outcome": {}, "bridge_down": {}}


def start(factory: str, port: int) -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "RB_PKI": str(PKI), "PYTHONIOENCODING": "utf-8",
           "RB_BRIDGE_URL": BRIDGE, "RB_OPERATOR_URL": OPER, "RB_RATE_LIMIT": "20"}
    return subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", f"riskbridge.services:{factory}",
                             "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
                            cwd=ROOT, env=env)


def wait(url: str, timeout: float = 120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if requests.get(url + "/health", timeout=2).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"сервис {url} не поднялся")


def post(url, payload=None, **kw):
    r = requests.post(url, json=payload or {}, timeout=30, **kw)
    return r.status_code, (r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text)


ANNA = "+7 900 111-22-33"
TX = {"client_id": "anna", "amount": 40_000, "hour": 14, "session_minutes": 6}   # один и тот же перевод


def setup():
    # абоненты у оператора и клиенты в банке
    people = [
        ("anna", ANNA, 71, 9_000, True),
        ("ato", "+7 900 777-88-99", 34, 15_000, False),
        ("noconsent", "+7 900 222-33-44", 68, 8_000, False),
        ("bench", "+7 900 555-00-11", 40, 10_000, False),
        ("spy", "+7 900 666-00-22", 30, 10_000, False),
    ]
    for cid, phone, age, avg, trusted in people:
        post(f"{OPER}/test/subscriber", {"msisdn": phone})
        post(f"{BANK}/test/client", {"client_id": cid, "msisdn": phone, "age": age, "avg_amount": avg,
                                     "tenure_years": 12, "trusted_person": trusted})
    print("  оператор → Мост: регистрация маршрутов", post(f"{OPER}/admin/sync")[1])
    for cid in ["anna", "ato", "bench", "spy"]:
        post(f"{BANK}/v1/clients/{cid}/consent")
    # 40 минут назад Анне звонила дочь (номер из контактов) — обычная жизнь
    post(f"{OPER}/test/call", {"msisdn": ANNA, "minutes_ago": 40, "minutes": 6,
                               "caller_category": "contact", "in_contacts_history": True})
    # захват аккаунта: SIM-карту перевыпустили 2 дня назад
    post(f"{OPER}/test/sim_swap", {"msisdn": "+7 900 777-88-99", "days_ago": 2})


def run_case(title, payload):
    code, r = post(f"{BANK}/v1/transfers", payload)
    LOG["scenarios"].append({"Сценарий": title, "HTTP": code, **r})
    b = r["bridge"]
    fl = r.get("flags") or {}
    print(f"\n  ▶ {title}\n    без Моста: {r['decision_bank_only']} (скоринг {r['score_bank_only']})"
          f"\n    с Мостом:  {r['decision']} → статус «{r['status']}» (скоринг {r['score']}, модель «{r['model']}»)"
          + (f"\n    флаги: идёт звонок={fl.get('call_active_now')}, минут с незнакомым за 30 мин={fl.get('unknown_call_minutes_30m')}, "
             f"риск номера={fl.get('caller_risk')}" if fl.get("covered") else "")
          + f"\n    Мост: {b.get('timings_ms', b.get('reason', b.get('error', '-')))}"
          + (f"\n    причины: {'; '.join(r['explanation'])}" if r['explanation'] else ""))
    return r


def scenarios():
    print("  Один клиент (71 год, обычный перевод ~9 тыс.), один получатель, одна сумма — 40 000 руб.")
    run_case("Анна, 40 тыс. новому получателю — подозрительных звонков нет", TX)
    # мошенник звонит с виртуального номера и разговор идёт уже 35 минут (случай из ревью)
    post(f"{OPER}/test/call", {"msisdn": ANNA, "minutes_ago": 35, "minutes": None, "caller_category": "virtual_or_intl"})
    r = run_case("Тот же перевод — «служба безопасности» на линии уже 35 мин", TX)
    print(f"    сообщение клиенту: {r['client_message']}")
    if r["status"] == "приостановлен":
        code, c = post(f"{BANK}/v1/transfers/{r['transfer_id']}/cancel")
        LOG["pause_outcome"] = {"transfer_id": r["transfer_id"], "history": c.get("history")}
        print(f"    клиент прочитал предупреждение и отменил перевод → статус «{c['status']}»")
    run_case("Захват аккаунта: SIM заменена 2 дня назад, новое устройство, 95 тыс.",
             {"client_id": "ato", "amount": 95_000, "hour": 14, "new_device_72h": 1, "session_minutes": 1.5})
    run_case("Клиент без согласия на Мост, 120 тыс.", {"client_id": "noconsent", "amount": 120_000, "hour": 14})


def visibility():
    LOG["visibility"]["Мост видит"] = requests.get(f"{BRIDGE}/test/seen").json()[0]
    LOG["visibility"]["Оператор видит"] = requests.get(f"{OPER}/test/seen").json()[0]
    print("\n  Мост видит только заголовок; тело:", LOG["visibility"]["Мост видит"]["тело (зашифровано)"])
    print("  Оператор видит:", LOG["visibility"]["Оператор видит"]["видит оператор"])


def attack(title, expect, fn):
    code, detail = fn()
    ok = code == expect
    LOG["attacks"].append({"Атака": title, "Ожидалось": expect, "Получено": code, "Ответ": detail, "Отражена": ok})
    print(f"  {'✔' if ok else '✘'} {title}: HTTP {code} — {detail if isinstance(detail, str) else detail.get('detail', detail)}")


def attacks():
    # 1. Подделка банка: сертификат выпущен «левым» УЦ
    def forged():
        fake_ca = CertificateAuthority("Поддельный УЦ")
        kp = KeyPair.generate()
        fake = Identity("Банк-Б", "bank", kp, fake_ca.issue("Банк-Б", "bank", kp.public))
        token = requests.get(f"{BANK}/test/build_request/anna").json()["header"]["route_token"]
        rt = requests.get(f"{BRIDGE}/v1/route/{token}").json()
        msg, _ = build_request(fake, rt["cert"], unb64(load_pki(PKI, "ca")["public"]), token, "CNS-x")
        return post(f"{BRIDGE}/v1/risk-signals", msg)
    attack("Чужой «банк» с сертификатом не от УЦ Моста", 401, forged)

    # 2. Подмена шифротекста в пути («злонамеренный» Мост)
    def mitm():
        post(f"{BRIDGE}/test/mitm", {"enabled": True})
        code, r = post(f"{BANK}/v1/transfers", {"client_id": "anna", "amount": 50_000, "hour": 14})
        post(f"{BRIDGE}/test/mitm", {"enabled": False})
        return (401 if "error" in r["bridge"] and "401" in r["bridge"]["error"] else code), r["bridge"].get("error", r["bridge"])
    attack("Мост изменил 1 бит зашифрованного запроса", 401, mitm)

    # 3. Повторная отправка перехваченного запроса
    def replay():
        msg = requests.get(f"{BANK}/test/build_request/anna").json()
        first, _ = post(f"{BRIDGE}/v1/risk-signals", msg)
        return post(f"{BRIDGE}/v1/risk-signals", msg) if first == 200 else (first, "первый запрос не прошёл")
    attack("Повтор (replay) перехваченного запроса", 401, replay)

    # 4. Запрос без согласия клиента
    def no_consent():
        msg = requests.get(f"{BANK}/test/build_request/noconsent").json()
        return post(f"{BRIDGE}/v1/risk-signals", msg)
    attack("Запрос по клиенту без согласия", 403, no_consent)

    # 5. Попытка слежки: много запросов по одному абоненту
    def spy():
        last = None
        for _ in range(25):
            last = post(f"{BANK}/v1/transfers", {"client_id": "spy", "amount": 20_000, "hour": 14})
            if "429" in str(last[1].get("bridge", {}).get("error", "")):
                return 429, last[1]["bridge"]["error"]
        return last[0], "лимит не сработал"
    attack("Слежка: 25 запросов подряд по одному абоненту", 429, spy)

    # 6. Подмена записи в журнале аудита
    def audit():
        recs = requests.get(f"{BRIDGE}/v1/audit").json()["records"]
        ok_before = AuditLog.verify_chain(recs)[0]
        i = next(i for i, r in enumerate(recs) if r.get("event") == "query")
        recs[i]["bank"] = "Другой банк"
        ok, bad = AuditLog.verify_chain(recs)
        return (409 if ok_before and not ok else 200), f"цепочка до подмены цела: {ok_before}; после — нарушена в записи №{bad}"
    attack("Задним числом изменить запись журнала аудита", 409, audit)


def latency():
    ts = []
    for _ in range(15):
        code, r = post(f"{BANK}/v1/transfers", {"client_id": "bench", "amount": 30_000, "hour": 14})
        ts.append(r["bridge"]["timings_ms"]["итого"])
    LOG["latency"] = {"запросов": len(ts), "медиана_мс": statistics.median(ts), "мин_мс": min(ts), "макс_мс": max(ts)}
    print(f"\n  Задержка запроса к Мосту (банк→Мост→оператор→банк, 15 запросов): медиана {statistics.median(ts):.0f} мс, "
          f"мин {min(ts)}, макс {max(ts)}")


def bridge_down(bridge_proc):
    """Мост выключен: банк должен принять решение своей моделью, а не упасть с ошибкой."""
    bridge_proc.terminate()
    bridge_proc.wait(timeout=10)
    code, r = post(f"{BANK}/v1/transfers", TX)
    LOG["bridge_down"] = {"HTTP": code, "status": r.get("status"), "decision": r.get("decision"),
                          "model": r.get("model"), "bridge": r.get("bridge"), "explanation": r.get("explanation")}
    print(f"\n6) Мост выключен → банк ответил HTTP {code}: «{r.get('decision')}», модель «{r.get('model')}»; "
          f"{r.get('bridge', {}).get('error')}")


def write_report():
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/network_demo.json").write_text(json.dumps(LOG, ensure_ascii=False, indent=1), encoding="utf-8")
    md = ["# Сетевая демонстрация «Моста рисков» (ГОСТ-криптография)\n",
          f"Дата запуска: {time.strftime('%Y-%m-%d %H:%M')}. Три отдельных процесса: банк :8001, Мост :8002, оператор :8003. "
          f"Движок криптографии: **{LOG['crypto_backend']}**.\n",
          "## Сценарии переводов\n",
          "| Сценарий | Без Моста | С Мостом | Скоринг без / с | Время запроса к Мосту, мс | Причины |", "|---|---|---|---|---|---|"]
    for s in LOG["scenarios"]:
        t = s["bridge"].get("timings_ms", {}).get("итого", s["bridge"].get("reason", "—"))
        md.append(f"| {s['Сценарий']} | {s['decision_bank_only']} | **{s['decision']}** | {s['score_bank_only']} / {s['score']} | {t} | {'; '.join(s['explanation'])} |")
    po = LOG.get("pause_outcome") or {}
    if po:
        md += ["\n## Исход паузы\n", "| Время | Статус | Событие |", "|---|---|---|"]
        md += [f"| {h[0]} | {h[1]} | {h[2]} |" for h in po.get("history", [])]
    bd = LOG.get("bridge_down") or {}
    if bd:
        md += ["\n## Мост выключен\n",
               f"Тот же перевод при остановленном Мосте: HTTP {bd['HTTP']}, решение «{bd['decision']}», модель «{bd['model']}». "
               f"Причина в ответе: {bd['bridge'].get('error')}; {bd['bridge'].get('fallback')}.\n"]
    md += ["\n## Попытки атак\n", "| Атака | Ожидаемый ответ | Получено | Итог |", "|---|---|---|---|"]
    for a in LOG["attacks"]:
        d = a["Ответ"] if isinstance(a["Ответ"], str) else json.dumps(a["Ответ"], ensure_ascii=False)
        md.append(f"| {a['Атака']} | {a['Ожидалось']} | {a['Получено']} — {d[:110]} | {'отражена' if a['Отражена'] else '**НЕ отражена**'} |")
    L = LOG["latency"]
    md += ["\n## Задержка\n", f"Медиана {L['медиана_мс']:.0f} мс (мин {L['мин_мс']}, макс {L['макс_мс']}) на {L['запросов']} запросах. "
           + ("Криптография выполняется C-библиотекой gostc (native/).\n" if LOG["crypto_backend"].startswith("C")
            else "Криптография — чистый Python (gostcrypto), поэтому медленно; с C-библиотекой gostc — в десятки раз быстрее.\n"),
           "\n## Кто что видит\n", "**Мост (только заголовок, тело зашифровано «Кузнечиком»):**\n", "```json",
           json.dumps(LOG["visibility"]["Мост видит"], ensure_ascii=False, indent=1), "```",
           "\n**Оператор (после расшифровки):**\n", "```json",
           json.dumps(LOG["visibility"]["Оператор видит"], ensure_ascii=False, indent=1), "```"]
    (ROOT / "results/network_demo.md").write_text("\n".join(md), encoding="utf-8")


def main():
    keep = "--keep" in sys.argv
    present = "--present" in sys.argv
    print(f"Движок криптографии: {backend()}  (RB_CRYPTO=python — переключить на чистый Python)")
    print("1) Создаю учебную PKI (УЦ + сертификаты ГОСТ Р 34.10-2012)…")
    create_pki(PKI)
    print("2) Запускаю сервисы: оператор :8003, Мост :8002, банк :8001 (банк обучает модели ~10 с)…")
    procs = [start("create_operator_app", 8003), start("create_bridge_app", 8002), start("create_bank_app", 8001)]
    try:
        for u in (OPER, BRIDGE, BANK):
            wait(u)
        print("3) Настраиваю абонентов, клиентов, согласия…")
        setup()
        print("4) Сценарии переводов:")
        scenarios()
        if not present:
            visibility()
            print("\n5) Попытки атак:")
            attacks()
            latency()
            if not keep:
                bridge_down(procs[1])
            write_report()
            print("\nРезультаты сохранены в results/network_demo.md")
        if keep or present:
            print("Откройте http://127.0.0.1:8001/docs и раздел «Переводы». Для выхода нажмите Ctrl+C.", flush=True)
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        print("Показ завершён.")
    finally:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    main()
