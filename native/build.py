"""Сборка C-библиотеки gostc и её самопроверка.

    python native/build.py            # собрать под текущую ОС
    python native/build.py --windows  # (на Linux) кросс-сборка gostc.dll через MinGW
    python native/build.py --test     # собрать и запустить самопроверку по контрольным примерам

Результат кладётся в src/riskbridge/_native/:
    Linux   — libgostc.so
    macOS   — libgostc.dylib
    Windows — gostc.dll

На Windows нужен gcc (MSYS2/MinGW-w64) или MSVC (запускать из «Developer Command Prompt»).
В репозитории уже лежат готовые libgostc.so (Linux x86-64) и gostc.dll (Windows x64).
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
OUT = ROOT.parent / "src" / "riskbridge" / "_native"
SOURCES = ["streebog.c", "kuznyechik.c", "gost3410.c", "selftest.c"]
CFLAGS = ["-O2", "-std=c99", "-Wall", "-Wextra", "-fvisibility=hidden"]


def run(cmd, **kw):
    print("  $", " ".join(str(c) for c in cmd))
    subprocess.run(cmd, check=True, **kw)


def build_unix() -> Path:
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        sys.exit("Не найден компилятор C (cc/gcc/clang).")
    ext = "dylib" if platform.system() == "Darwin" else "so"
    out = OUT / f"libgostc.{ext}"
    run([cc, *CFLAGS, "-fPIC", "-shared", "-o", out, *[SRC / s for s in SOURCES]])
    return out


def build_windows(cross: bool = False) -> Path:
    out = OUT / "gostc.dll"
    gcc = "x86_64-w64-mingw32-gcc" if cross else (shutil.which("gcc") and "gcc")
    if gcc and shutil.which(gcc):
        run([gcc, "-O2", "-std=c99", "-Wall", "-shared", "-s", "-static-libgcc", "-o", out, *[SRC / s for s in SOURCES]])
    elif shutil.which("cl"):
        run(["cl", "/nologo", "/O2", "/utf-8", "/LD", *[str(SRC / s) for s in SOURCES], f"/Fe:{out}"], cwd=OUT)
    else:
        sys.exit("Не найден компилятор: установите MSYS2 (gcc) или Visual Studio Build Tools (cl).")
    return out


def selftest_exe() -> None:
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    exe = Path(tempfile.gettempdir()) / ("gostc_selftest.exe" if os.name == "nt" else "gostc_selftest")
    run([cc, *CFLAGS, "-DGOSTC_SELFTEST_MAIN", "-o", exe, *[SRC / s for s in SOURCES]])
    run([exe])
    exe.unlink()


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    if "--windows" in sys.argv:
        print("Кросс-сборка gostc.dll (MinGW-w64)…")
        print("  →", build_windows(cross=True))
    elif os.name == "nt":
        print("Сборка gostc.dll…")
        print("  →", build_windows())
    else:
        print("Сборка libgostc…")
        print("  →", build_unix())
    if "--test" in sys.argv:
        print("Самопроверка по контрольным примерам стандартов:")
        selftest_exe()
