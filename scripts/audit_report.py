#!/usr/bin/env python3
"""Classificador estrito do relatorio JSON do pip-audit (D13 nota / E7, SEC-033).

Apenas stdlib. Falha fechada: so ha exit 0 quando TUDO confere.

Subcomandos:
  check JSON REQUIREMENTS RC   classifica; exit 0 ok | 1 vulneravel | 4 nao auditavel
  pins                         imprime `nome==versao` do ambiente (sem o projeto)

Regras de `check`:
  * qualquer `dependencies[].vulns` nao vazio            -> 1 (mesmo com rc 0)
  * JSON ausente/malformado/NaN/> 5 MiB, rc != 0 sem vulns -> 4
  * exit 0 somente se rc 0 e JSON valido e `dependencies` nao vazio e todo
    pin presente (nome normalizado) e nenhum `skip_reason` e `vulns` lista.
"""

from __future__ import annotations

import json
import re
import sys
from importlib.metadata import distributions
from pathlib import Path

MAX_BYTES = 5 * 1024 * 1024
PROJECT = "cve-agent"
OK, VULNERABLE, UNAUDITABLE = 0, 1, 4

_PIN = re.compile(r"[A-Za-z0-9._-]+==[A-Za-z0-9._!+-]+", re.ASCII)


class ReportError(ValueError):
    """Relatorio ou requirements nao confiavel."""


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name, flags=re.ASCII).lower()


def _reject_constant(token: str):
    raise ReportError(f"constante JSON nao permitida: {token}")


def _load_json(path: Path) -> object:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError:
        raise ReportError("relatorio JSON ausente ou ilegivel") from None
    if len(raw) > MAX_BYTES:
        raise ReportError("relatorio JSON maior que 5 MiB")
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise ReportError("relatorio JSON malformado") from None


def _load_pins(path: Path) -> set[str]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        raise ReportError("requirements ausente ou ilegivel") from None
    names: set[str] = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        if not _PIN.fullmatch(line):
            raise ReportError("linha de pin invalida no requirements")
        names.add(normalize(line.split("==", 1)[0]))
    if not names:
        raise ReportError("requirements vazio")
    return names


def classify(report: Path, requirements: Path, rc: int) -> tuple[int, str]:
    try:
        pins = _load_pins(requirements)
        data = _load_json(report)
        if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
            raise ReportError("estrutura do relatorio invalida")
        deps = data["dependencies"]
        seen: set[str] = set()
        vulnerable: list[str] = []
        skipped: list[str] = []
        for item in deps:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                raise ReportError("item de dependencia invalido")
            name = normalize(item["name"])
            seen.add(name)
            if "skip_reason" in item:
                skipped.append(name)
            vulns = item.get("vulns")
            if not isinstance(vulns, list):
                raise ReportError(f"campo vulns invalido em {name}")
            if vulns:
                vulnerable.append(name)
    except ReportError as exc:
        return UNAUDITABLE, f"audit-deps: nao foi possivel auditar ({exc})"
    if vulnerable:
        return VULNERABLE, "audit-deps: vulnerabilidades conhecidas em: " + ", ".join(
            sorted(set(vulnerable))
        )
    if rc != 0:
        return UNAUDITABLE, f"audit-deps: pip-audit falhou sem relatar vulnerabilidades (rc {rc})"
    if not deps:
        return UNAUDITABLE, "audit-deps: relatorio sem dependencias auditadas"
    if skipped:
        return UNAUDITABLE, "audit-deps: dependencias ignoradas pelo pip-audit: " + ", ".join(
            sorted(set(skipped))
        )
    missing = sorted(pins - seen)
    if missing:
        return UNAUDITABLE, "audit-deps: pins ausentes do relatorio: " + ", ".join(missing)
    return OK, "audit-deps: OK (nenhuma vulnerabilidade conhecida sem excecao valida)"


def environment_pins() -> list[str]:
    pins: set[str] = set()
    for dist in distributions():
        name = dist.metadata["Name"]
        if not name or normalize(name) == PROJECT:
            continue
        pin = f"{name}=={dist.version}"
        if not _PIN.fullmatch(pin):
            raise ReportError("pin com caracteres fora do padrao")
        pins.add(pin)
    return sorted(pins, key=str.lower)


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "check" and len(argv) == 5:
        try:
            rc = int(argv[4])
        except ValueError:
            print("audit-deps: rc invalido", file=sys.stderr)
            return UNAUDITABLE
        code, msg = classify(Path(argv[2]), Path(argv[3]), rc)
        print(msg, file=sys.stderr if code else sys.stdout)
        return code
    if cmd == "pins" and len(argv) == 2:
        try:
            pins = environment_pins()
        except ReportError as exc:
            print(f"audit-deps: {exc}", file=sys.stderr)
            return UNAUDITABLE
        if not pins:
            print("audit-deps: nenhum pin encontrado", file=sys.stderr)
            return UNAUDITABLE
        print("\n".join(pins))
        return 0
    print("uso: audit_report.py check JSON REQUIREMENTS RC | pins", file=sys.stderr)
    return UNAUDITABLE


if __name__ == "__main__":
    sys.exit(main(sys.argv))
