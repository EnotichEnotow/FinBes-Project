"""Сгенерировать native/src/gost_tables.h из эталонной Python-реализации gostcrypto (MIT).

Таблицы — константы стандартов ГОСТ Р 34.12-2015 и ГОСТ Р 34.11-2012:
нелинейная подстановка pi, таблица умножения в GF(2^8) для линейного
преобразования «Кузнечика», предвычисленные таблицы LPS и итерационные
константы C_1..C_12 «Стрибога». Запуск: python native/tools/gen_tables.py
"""
from pathlib import Path

import gostcrypto.gostcipher.gost_34_12_2015 as K
import gostcrypto.gosthash.gost_34_11_2012 as S


def arr8(name, data, per=16):
    rows = [", ".join(f"0x{b:02x}" for b in data[i:i + per]) for i in range(0, len(data), per)]
    return f"static const uint8_t {name}[{len(data)}] = {{\n    " + ",\n    ".join(rows) + "\n};\n"


out = ["/* Автоматически сгенерировано native/tools/gen_tables.py. Не редактировать вручную.",
       " * Константы ГОСТ Р 34.12-2015 («Кузнечик») и ГОСТ Р 34.11-2012 («Стрибог»).",
       " * Источник значений: gostcrypto (MIT License), проверено контрольными примерами стандартов. */",
       "#ifndef GOST_TABLES_H", "#define GOST_TABLES_H", "#include <stdint.h>", ""]
out.append(arr8("KUZ_PI", list(K._S_BOX_KUZNECHIK)))
out.append(arr8("KUZ_PI_INV", list(K._S_BOX_REVERSE_KUZNECHIK)))
gf = K._GF
out.append(f"static const uint8_t KUZ_GF[16][256] = {{")
for row in gf:
    out.append("  {" + ", ".join(f"0x{b:02x}" for b in row) + "},")
out.append("};\n")
out.append("static const uint64_t STREEBOG_T[8][256] = {")
for row in S._T:
    out.append("  {" + ", ".join(f"0x{v:016x}ULL" for v in row) + "},")
out.append("};\n")
out.append("static const uint8_t STREEBOG_C[12][64] = {")
for row in S._C:
    out.append("  {" + ", ".join(f"0x{b:02x}" for b in row) + "},")
out.append("};\n")
out.append("#endif\n")
dst = Path(__file__).resolve().parents[1] / "src" / "gost_tables.h"
dst.write_text("\n".join(out), encoding="utf-8")
print("written", dst, sum(len(x) for x in out), "bytes")
