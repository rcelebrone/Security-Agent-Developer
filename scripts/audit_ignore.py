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
from datetime import date

_LINE = re.compile(
    r"^(?P<id>(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3}|PYSEC-\d{4}-\d+))"
    r"\s+expira\s+(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<reason>\S.*)$"
)


class IgnoreError(ValueError):
    """Entrada invalida no `.pip-audit-ignore`."""


def parse_ignore(text: str, today: date) -> list[str]:
    ids: list[str] = []
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            raise IgnoreError(f"linha {n}: formato invalido (ID  expira AAAA-MM-DD  motivo)")
        try:
            expires = date.fromisoformat(m["date"])
        except ValueError:
            raise IgnoreError(f"linha {n}: data de expiracao invalida") from None
        if expires < today:
            raise IgnoreError(f"linha {n}: excecao {m['id']} expirada em {m['date']}")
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
