"""Montagem dos componentes a partir do Config (usado por scan-now e start)."""

from __future__ import annotations

import asyncio
import logging
import threading
from dataclasses import dataclass
from pathlib import Path

import httpx

from cve_agent.agents.api_runner import APIAgentDriver
from cve_agent.agents.base import AIAgentDriver
from cve_agent.agents.cli_runner import CLIAgentDriver
from cve_agent.agents.llm_clients import make_llm_client
from cve_agent.agents.remediation import make_test_runner
from cve_agent.approvals.server import ApprovalServer
from cve_agent.approvals.service import ApprovalService
from cve_agent.approvals.tokens import load_or_create_secret
from cve_agent.config import Config, home_dir
from cve_agent.database import Database
from cve_agent.git_ops.pr_creator import PRCreator
from cve_agent.git_ops.worktree import WorktreeManager
from cve_agent.logging_setup import collect_secrets
from cve_agent.notifications.factory import build_notifiers
from cve_agent.orchestrator import Orchestrator
from cve_agent.redact import set_secrets
from cve_agent.sandbox import Sandbox
from cve_agent.sources.factory import build_adapters

log = logging.getLogger(__name__)


@dataclass
class Runtime:
    orchestrator: Orchestrator
    http: httpx.AsyncClient
    server: ApprovalServer | None

    async def aclose(self) -> None:
        if self.server:
            self.server.stop()
        await self.http.aclose()


def _close_http_sync(http: httpx.AsyncClient) -> None:
    """Fecha o cliente de forma síncrona (``build_runtime`` é síncrono), mesmo com loop ativo."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(http.aclose())
        return
    t = threading.Thread(target=lambda: asyncio.run(http.aclose()))
    t.start()
    t.join()


def build_driver(
    cfg: Config, http: httpx.AsyncClient, sandbox: Sandbox | None = None
) -> AIAgentDriver:
    ai = cfg.ai_agent
    if ai.driver == "cli":
        return CLIAgentDriver(
            ai.cli_tool, ai.model, ai.timeout_minutes, sandbox=sandbox, pass_env=ai.pass_env,
            allow_unrestricted=ai.allow_unrestricted_cli,
        )  # fmt: skip
    make_llm_client(ai.api_provider, ai.model, http)  # falha cedo se a chave não existir
    return APIAgentDriver(
        lambda: make_llm_client(ai.api_provider, ai.model, http),
        sandbox=sandbox,
        pass_env=ai.pass_env,
    )


def build_runtime(cfg: Config, db_path: Path) -> Runtime:
    set_secrets(collect_secrets(cfg))  # redação global: logs, PR, webhooks, banco
    sandbox = Sandbox(cfg.ai_agent.sandbox, cfg.ai_agent.sandbox_extra_ro)
    if not sandbox.enabled:
        log.warning("SANDBOX DESLIGADO: código do projeto alvo roda sem isolamento")
    http = httpx.AsyncClient(
        timeout=30, follow_redirects=False, headers={"User-Agent": "cve-agent"}
    )
    server: ApprovalServer | None = None
    service: ApprovalService | None = None
    try:
        driver = build_driver(cfg, http, sandbox)
        ap = cfg.approvals
        if ap.enabled:
            secret = load_or_create_secret(home_dir())
            try:
                server = ApprovalServer(db_path, secret, ap.listen_host, ap.listen_port)
                server.start()
            except OSError as exc:  # ex.: porta ocupada por outro daemon
                log.warning(
                    "servidor de aprovação indisponível (%s); use `cve-agent approve`", exc.strerror
                )
            if ap.listen_host not in ("127.0.0.1", "localhost", "::1") and not (
                ap.public_base_url or ""
            ).startswith("https://"):
                log.warning("aprovações expostas fora do loopback sem public_base_url https")
            service = ApprovalService(
                db_path, secret, ap, bound_port=server.port if server else None
            )
        orch = Orchestrator(
            cfg, Database(db_path, harden_parent=True), build_adapters(cfg.sources, http),
            build_notifiers(cfg.notifications.webhooks, http), driver,
            WorktreeManager(cfg.daemon.worktree_base_dir), PRCreator(), service,
            run_tests=make_test_runner(sandbox, cfg.ai_agent.pass_env),
        )  # fmt: skip
    except BaseException:
        # qualquer falha (inclui SecureFsError/KeyFileError): nada fica aberto (SEC-038)
        if server:
            server.stop()
        _close_http_sync(http)
        raise
    return Runtime(orch, http, server)
