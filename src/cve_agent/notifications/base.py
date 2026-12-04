"""Evento de notificação, interface de notifier e despacho resiliente."""

from __future__ import annotations

import asyncio
import logging
import re
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

log = logging.getLogger(__name__)


class VulnInfo(BaseModel):
    id: str
    severity: str
    cvss_score: float | None = None
    source: str


class PRInfo(BaseModel):
    url: str | None = None
    branch: str
    tests_passed: bool | None = None


class ApprovalInfo(BaseModel):
    id: int
    action: str
    expires_at: str
    approve_url: str | None = None
    deny_url: str | None = None
    cli_hint: str


class NotificationEvent(BaseModel):
    """Payload JSON do webhook genérico (§8.2) + campos opcionais."""

    event: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    repository: str
    vulnerability: VulnInfo
    pull_request: PRInfo | None = None
    ai_summary: str | None = None
    approval: ApprovalInfo | None = None
    details: str | None = None


class NotificationError(Exception):
    pass


def validate_webhook_url(url: str) -> str:
    """S5: https obrigatório (http só para loopback, útil em testes/proxy local)."""
    u = urlparse(url)
    if u.scheme == "https" and u.netloc:
        return url
    if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"):
        return url
    raise ValueError("URL de webhook deve usar https")


_TITLES = {
    "security_pr_created": "🔐 PR de correção aberto",
    "vulnerability_detected": "⚠️ Vulnerabilidade detectada (somente notificação)",
    "remediation_failed": "❌ Falha na remediação automática",
    "approval_requested": "🙋 Aprovação necessária",
}


def render_title(e: NotificationEvent) -> str:
    return f"{_TITLES.get(e.event, e.event)}: {e.vulnerability.id} em {e.repository}"


def _one(text: str | None, limit: int = 500) -> str:
    """Campo de uma linha: sem controles/quebras (impede linhas falsas, ex.: 'Aprovar: ...')."""
    return re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", text or "")[:limit]


def render_text(e: NotificationEvent) -> str:
    v = e.vulnerability
    score = f" (CVSS {v.cvss_score})" if v.cvss_score is not None else ""
    lines = [
        _one(render_title(e)),
        f"Severidade: {_one(v.severity)}{score} · Fonte: {_one(v.source)}",
    ]
    if e.pull_request:
        pr = e.pull_request
        if pr.url:
            lines.append(f"PR: {_one(pr.url)}")
        lines.append(f"Branch: {_one(pr.branch)}")
        if pr.tests_passed is not None:
            lines.append("Testes: " + ("✅ passaram" if pr.tests_passed else "⚠️ falharam"))
    if e.approval:
        a = e.approval
        lines.append(f"Ação solicitada: {_one(a.action, 300)}")
        lines.append(f"Expira em: {a.expires_at}")
        if a.approve_url and a.deny_url:
            lines += [f"Aprovar: {a.approve_url}", f"Negar: {a.deny_url}"]
        lines.append(f"CLI: {a.cli_hint}")
    if e.details:
        lines.append(_one(e.details))
    if e.ai_summary:
        lines.append(f"Resumo: {_one(e.ai_summary, 800)}")
    return "\n".join(lines)


class Notifier(ABC):
    name = "notifier"

    def __init__(self, client: httpx.AsyncClient) -> None:
        self.client = client

    @abstractmethod
    async def send(self, event: NotificationEvent) -> None: ...

    async def _post(self, url: str, payload: dict[str, Any]) -> None:
        try:
            r = await self.client.post(url, json=payload, timeout=15)
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:
            # nunca incluir a URL na mensagem: ela contém o segredo do webhook (S4)
            raise NotificationError(f"{self.name}: HTTP {exc.response.status_code}") from None
        except httpx.HTTPError as exc:
            raise NotificationError(f"{self.name}: {type(exc).__name__}") from None


async def dispatch_all(
    notifiers: list[Notifier], event: NotificationEvent
) -> dict[str, str | None]:
    """Envia a todos; falha de um não derruba os demais (CA8)."""
    results = await asyncio.gather(*(n.send(event) for n in notifiers), return_exceptions=True)
    out: dict[str, str | None] = {}
    for n, res in zip(notifiers, results, strict=True):
        out[n.name] = None if res is None else str(res)
        if res is not None:
            log.warning("notificação falhou: %s", res)
    return out
