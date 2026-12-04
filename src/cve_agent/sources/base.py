"""Interface base dos adapters de fonte e utilitários de normalização."""

from __future__ import annotations

import email.utils
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from cve_agent.models import NormalizedCVE, PackageRef, Severity

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

SEVERITY_ORDER = {
    Severity.UNKNOWN: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass
class FetchContext:
    since: datetime
    packages: list[PackageRef] = field(default_factory=list)


def severity_from_cvss(score: float | None) -> Severity:
    if score is None or score <= 0:
        return Severity.UNKNOWN
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def parse_severity(text: str | None) -> Severity:
    if not text:
        return Severity.UNKNOWN
    t = text.strip().upper()
    if t == "MODERATE":
        t = "MEDIUM"
    try:
        return Severity(t)
    except ValueError:
        return Severity.UNKNOWN


def meets_min_severity(sev: Severity, minimum: str) -> bool:
    return SEVERITY_ORDER[sev] >= SEVERITY_ORDER[Severity(minimum)]


def parse_dt(value: str | None) -> datetime:
    """ISO-8601 ou RFC-822; sem fuso → UTC; inválido → agora."""
    if not value:
        return datetime.now(UTC)
    try:
        dt = datetime.fromisoformat(value.strip())
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return datetime.now(UTC)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def canonical_id(primary: str, aliases: list[str]) -> str:
    """Prefere um alias CVE-*; senão o id da própria fonte."""
    for a in [primary, *aliases]:
        if CVE_RE.fullmatch(a):
            return a.upper()
    return primary


MAX_BODY = 20 * 1024 * 1024


async def get_limited(
    client: httpx.AsyncClient, url: str, *, max_bytes: int = MAX_BODY, **kw: Any
) -> httpx.Response:
    """GET com teto de tamanho (stream): feeds são entrada não confiável (SEC-010)."""
    async with client.stream("GET", url, **kw) as r:
        r.raise_for_status()
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"resposta de {urlparse(url).hostname} excede {max_bytes} bytes")
        headers = [
            (k, v)
            for k, v in r.headers.items()
            if k.lower() not in ("content-encoding", "content-length")
        ]
        return httpx.Response(r.status_code, headers=headers, content=bytes(buf), request=r.request)


class VulnerabilitySourceAdapter(ABC):
    name: str = "base"
    truncated: bool = False  # True se a última coleta foi cortada por limite de páginas

    def __init__(self, client: httpx.AsyncClient) -> None:
        self.client = client

    @abstractmethod
    async def fetch(self, ctx: FetchContext) -> list[NormalizedCVE]:
        """Retorna CVEs normalizadas já filtradas pelos mínimos configurados."""
