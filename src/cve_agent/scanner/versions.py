"""Comparação de versões contra ranges normalizados (ex.: ">=1.0.0,<1.7.4")."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_CLAUSE = re.compile(r"^(<=|>=|==|=|<|>)\s*(.+)$")


def parse_version(raw: str) -> Version | None:
    v = raw.strip()
    if v[:1] in ("v", "V"):
        v = v[1:]
    v = v.split("+incompatible")[0]
    try:
        return Version(v)
    except InvalidVersion:
        return None


def _clause_matches(version: Version, clause: str) -> bool | None:
    m = _CLAUSE.match(clause.strip())
    if not m:
        return None
    bound = parse_version(m.group(2))
    if bound is None:
        return None
    op = m.group(1)
    return {
        "<": version < bound,
        "<=": version <= bound,
        ">": version > bound,
        ">=": version >= bound,
        "==": version == bound,
        "=": version == bound,
    }[op]


def is_affected(version: str, ranges: list[str]) -> bool:
    """Sem ranges → todas as versões. Versão/range ilegível → conservador (afetado)."""
    if not ranges:
        return True
    parsed = parse_version(version)
    if parsed is None:
        return True
    for rng in ranges:
        results = [_clause_matches(parsed, c) for c in rng.replace(" ", "").split(",") if c]
        if any(r is None for r in results):
            return True
        if results and all(results):
            return True
    return False
