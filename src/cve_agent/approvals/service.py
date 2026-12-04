"""Cria pedidos de aprovação, monta os links assinados e aguarda a decisão (T016)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cve_agent.agents.base import PermissionRequest
from cve_agent.approvals.tokens import make_token
from cve_agent.config import ApprovalsConfig
from cve_agent.database import Database
from cve_agent.notifications.base import ApprovalInfo

Sleep = Callable[[float], Awaitable[None]]
MAX_PENDING = 20


class ApprovalService:
    def __init__(
        self,
        db_path: Path,
        secret: bytes,
        cfg: ApprovalsConfig,
        *,
        bound_port: int | None = None,
        poll_seconds: float = 2.0,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self.db_path, self.secret, self.cfg = db_path, secret, cfg
        self.bound_port = bound_port
        self.poll, self.sleep = poll_seconds, sleep

    def _base_url(self) -> str | None:
        if self.cfg.public_base_url:
            return self.cfg.public_base_url.rstrip("/")
        if self.bound_port is not None:
            return f"http://{self.cfg.listen_host}:{self.bound_port}"
        return None

    def create(self, cve_id: str, repo: str, req: PermissionRequest) -> ApprovalInfo:
        expires = datetime.now(UTC) + timedelta(minutes=self.cfg.timeout_minutes)
        db = Database(self.db_path)
        try:
            if len(db.list_approvals("pending")) >= MAX_PENDING:
                raise PermissionError("limite de pedidos de aprovação pendentes atingido")
            aid = db.create_approval(cve_id, repo, req.action, req.rule, expires)
        finally:
            db.close()
        base = self._base_url()
        ts = int(expires.timestamp())
        links = {}
        if base:
            links = {
                a: f"{base}/approvals/{make_token(self.secret, aid, a, ts)}"
                for a in ("approve", "deny")
            }
        return ApprovalInfo(
            id=aid,
            action=req.action,
            expires_at=expires.isoformat(timespec="seconds"),
            approve_url=links.get("approve"),
            deny_url=links.get("deny"),
            cli_hint=f"cve-agent approve {aid}  |  cve-agent deny {aid}",
        )

    async def wait(self, approval_id: int, timeout_seconds: float | None = None) -> str:
        """Retorna 'approved' | 'denied' | 'expired'. Sem resposta no prazo → expired (negado)."""
        limit = (self.cfg.timeout_minutes * 60) if timeout_seconds is None else timeout_seconds
        deadline = time.monotonic() + limit
        while True:
            db = Database(self.db_path)
            try:
                row = db.get_approval(approval_id)
                status = str(row["status"]) if row else "denied"
                if status == "pending" and (
                    time.monotonic() >= deadline
                    or datetime.fromisoformat(row["expires_at"]) <= datetime.now(UTC)  # type: ignore[index]
                ):
                    db.expire_approval(approval_id)
                    status = "expired"
            finally:
                db.close()
            if status != "pending":
                return status
            await self.sleep(self.poll)
