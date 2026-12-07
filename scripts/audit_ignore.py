#!/usr/bin/env python3
"""Parser do `.pip-audit-ignore` (D13 / CA-13). Apenas stdlib.

Formato (uma excecao por linha; `#` e linhas vazias sao ignorados):

    ID  expira AAAA-MM-DD  motivo

Falha fechada: linha malformada, sem motivo/expiracao ou expirada => erro.
Uso: audit_ignore.py ARQUIVO  -> imprime `--ignore-vuln ID` por excecao valida.
"""

from __future__ import annotations

import re
import sys
from datetime import date, timedelta

# Teto de expiracao a frente (A14): excecao eterna nao e excecao.
MAX_DAYS = 180

# re.ASCII + [0-9]: digitos/espacos Unicode nao casam (SEC-034).
_LINE = re.compile(
    r"(?P<id>(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA(?:-[a-z0-9]{4}){3}|PYSEC-[0-9]{4}-[0-9]+))"
    r"\s+expira\s+(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})\s+(?P<reason>\S.*)",
    re.ASCII,
)


class IgnoreError(ValueError):
    """Entrada invalida no `.pip-audit-ignore`."""


def parse_ignore(text: str, today: date) -> list[str]:
    ids: list[str] = []
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.fullmatch(line)
        if not m:
            raise IgnoreError(f"linha {n}: formato invalido (ID  expira AAAA-MM-DD  motivo)")
        try:
            expires = date.fromisoformat(m["date"])
        except ValueError:
            raise IgnoreError(f"linha {n}: data de expiracao invalida") from None
        if expires < today:
            raise IgnoreError(f"linha {n}: excecao {m['id']} expirada em {m['date']}")
        if expires > today + timedelta(days=MAX_DAYS):
            raise IgnoreError(f"linha {n}: expiracao de {m['id']} alem do teto de {MAX_DAYS} dias")
        ids.append(m["id"])
    return ids


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("uso: audit_ignore.py ARQUIVO", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as fh:
            ids = parse_ignore(fh.read(), date.today())
    except (OSError, UnicodeError, IgnoreError) as exc:
        detail = str(exc) if isinstance(exc, IgnoreError) else type(exc).__name__
        print(f"erro: .pip-audit-ignore invalido ({detail})", file=sys.stderr)
        return 2
    for vuln_id in ids:
        print("--ignore-vuln")
        print(vuln_id)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
