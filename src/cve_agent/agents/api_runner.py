"""Driver API: loop de tool calling com ferramentas confinadas ao worktree."""

from __future__ import annotations

import logging
import shlex
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cve_agent.agents.base import (
    AIAgentDriver,
    PermissionRequest,
    RemediationResult,
    RemediationStatus,
    RemediationTask,
)
from cve_agent.agents.llm_clients import LLMClient, ToolCall
from cve_agent.agents.permissions import (
    allowed_bash_prefixes,
    approvable,
    bash_allowed,
    safe_env,
)
from cve_agent.agents.prompts import SYSTEM_RULES, build_prompt, extract_result
from cve_agent.proc import arun_cmd
from cve_agent.sandbox import Sandbox

log = logging.getLogger(__name__)
MAX_OUT = 12_000
HIDDEN = {".git", ".env"}
WRITE_BLOCKED = {
    ".husky",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pnpmfile.cjs",
    ".github",
    ".claude",
    ".mcp.json",
    ".gitmodules",
    ".gitattributes",
    ".gitignore",
}


class ToolSandbox:
    def __init__(
        self,
        task: RemediationTask,
        timeout: float = 600,
        sandbox: Sandbox | None = None,
        pass_env: list[str] | None = None,
    ) -> None:
        self.sandbox, self.pass_env = sandbox, pass_env or []
        self.root = task.worktree_path.resolve()
        self.prefixes = allowed_bash_prefixes(task)
        self.extra = task.extra_allowed
        self.timeout = timeout
        self.denied: list[PermissionRequest] = []

    def _path(self, rel: str) -> Path:
        p = (self.root / rel).resolve()
        if p != self.root and self.root not in p.parents:
            raise PermissionError("caminho fora do worktree")
        if HIDDEN & set(p.relative_to(self.root).parts):
            raise PermissionError("acesso a .git/.env não é permitido")
        return p

    async def call(self, c: ToolCall) -> str:
        try:
            return (await self._dispatch(c))[:MAX_OUT]
        except PermissionError as exc:
            return f"ERRO: {exc}"
        except OSError as exc:
            return f"ERRO: {type(exc).__name__}: {exc.strerror}"

    async def _dispatch(self, c: ToolCall) -> str:
        a: dict[str, Any] = c.args
        if c.name == "read_file":
            return self._path(str(a.get("path", ""))).read_text(errors="replace")
        if c.name == "list_dir":
            p = self._path(str(a.get("path", ".")))
            return "\n".join(
                sorted(
                    f"{x.name}{'/' if x.is_dir() else ''}"
                    for x in p.iterdir()
                    if x.name not in HIDDEN
                )
            )
        if c.name == "grep":
            from cve_agent.scanner.code_search import find_usages

            return (
                "\n".join(find_usages(self.root, str(a.get("pattern", "")), limit=40)) or "(vazio)"
            )
        if c.name == "write_file":
            p = self._path(str(a.get("path", "")))
            if WRITE_BLOCKED & set(p.relative_to(self.root).parts):
                raise PermissionError("escrita em hooks/CI/config de ferramentas não é permitida")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(str(a.get("content", "")))
            return f"escrito {p.relative_to(self.root)}"
        if c.name == "run_command":
            cmd = str(a.get("command", ""))
            if not bash_allowed(cmd, self.prefixes, self.extra):
                if approvable(cmd):
                    self.denied.append(
                        PermissionRequest(tool="Bash", action=f"Bash: {cmd}", rule=f"Bash({cmd})")
                    )
                return "NEGADO: comando fora da allowlist (pedido de aprovação registrado)"
            argv = shlex.split(cmd)
            if self.sandbox:
                argv = self.sandbox.wrap(argv, self.root)
            env = safe_env(self.pass_env, self.sandbox.cache_env if self.sandbox else None)
            res = await arun_cmd(argv, cwd=self.root, env=env, timeout=self.timeout)
            return f"exit={res.returncode}\n{res.stdout}\n{res.stderr}"
        return f"ERRO: ferramenta desconhecida {c.name}"


class APIAgentDriver(AIAgentDriver):
    def __init__(
        self,
        client_factory: Callable[[], LLMClient],
        max_steps: int = 40,
        *,
        sandbox: Sandbox | None = None,
        pass_env: list[str] | None = None,
    ) -> None:
        self.factory, self.max_steps = client_factory, max_steps
        self.sandbox, self.pass_env = sandbox, pass_env

    async def run(self, task: RemediationTask) -> RemediationResult:
        llm, box = self.factory(), ToolSandbox(task, 600, self.sandbox, self.pass_env)
        llm.start(SYSTEM_RULES, build_prompt(task))
        results: list[tuple[ToolCall, str]] | None = None
        text = ""
        for _ in range(self.max_steps):
            reply = await llm.step(results)
            text = reply.text or text
            if not reply.tool_calls:
                break
            results = [(c, await box.call(c)) for c in reply.tool_calls]
        else:
            return RemediationResult(
                status=RemediationStatus.FAILED,
                summary=f"limite de {self.max_steps} passos atingido",
                permission_requests=box.denied[:3],
            )
        result = extract_result(text)
        result.permission_requests = box.denied[:3]
        return result
