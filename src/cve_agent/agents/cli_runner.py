"""Driver CLI: usa claude/gemini/aider já autenticados na máquina (consome a assinatura local)."""

from __future__ import annotations

import json
import logging
import shutil
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from cve_agent.agents.base import (
    AgentError,
    AIAgentDriver,
    PermissionRequest,
    RemediationResult,
    RemediationStatus,
    RemediationTask,
)
from cve_agent.agents.permissions import allowed_bash_prefixes, approvable, safe_env
from cve_agent.agents.prompts import build_prompt, extract_result
from cve_agent.proc import arun_cmd
from cve_agent.sandbox import CLAUDE_CFG, HOOK_PATH, Sandbox

ARGCHECK = Path(__file__).with_name("argcheck.py")

log = logging.getLogger(__name__)


def _denial_to_request(d: dict[str, Any]) -> PermissionRequest | None:
    """Só comandos Bash curtos e limpos são aprováveis; o texto mostrado = a regra concedida.
    Outras tools (WebFetch, MCP, Edit fora do cwd) nunca viram pedido (SEC-005/F5)."""
    if d.get("tool_name") != "Bash":
        return None
    cmd = str((d.get("tool_input") or {}).get("command", ""))
    if not approvable(cmd):
        return None
    return PermissionRequest(tool="Bash", action=f"Bash: {cmd}", rule=f"Bash({cmd})")


class CLIAgentDriver(AIAgentDriver):
    def __init__(
        self,
        tool: str,
        model: str,
        timeout_minutes: int = 30,
        runner: Any = arun_cmd,
        *,
        sandbox: Sandbox | None = None,
        pass_env: list[str] | None = None,
        allow_unrestricted: bool = False,
    ):
        if tool not in ("claude", "gemini", "aider"):
            raise AgentError(f"cli_tool desconhecido: {tool}")
        if tool != "claude" and not allow_unrestricted:
            raise AgentError(
                f"'{tool}' não tem allowlist de ferramentas verificada (SEC-004). Use claude, ou "
                "defina ai_agent.allow_unrestricted_cli: true sabendo que S1 não vale para ele."
            )
        if runner is arun_cmd and not shutil.which(tool):
            raise AgentError(
                f"'{tool}' não encontrado no PATH (modo cli exige o CLI instalado e logado)"
            )
        self.tool, self.model, self.timeout, self.runner = tool, model, timeout_minutes * 60, runner
        self.sandbox, self.pass_env = sandbox, pass_env or []

    def _hook_settings(self) -> str:
        """Hook PreToolUse que reaplica a validação de argumentos (as regras Bash(prefixo:*) do
        claude só casam prefixo). Falha do hook = bloqueio (exit 2)."""
        path = HOOK_PATH if self.sandbox and self.sandbox.enabled else str(ARGCHECK)
        cmd = f"python3 {path}; [ $? -eq 0 ] || exit 2"
        return json.dumps(
            {"hooks": {"PreToolUse": [{"matcher": "Bash",
                                       "hooks": [{"type": "command", "command": cmd}]}]}}
        )  # fmt: skip

    def build_argv(self, task: RemediationTask, prompt: str) -> list[str]:
        prefixes = allowed_bash_prefixes(task)
        if self.tool == "claude":
            rules = ["Read", "Edit", "Write", "Glob", "Grep"]
            rules += [f"Bash({p}:*)" for p in prefixes] + task.extra_allowed
            # settings do worktree (.claude/settings.json) e MCP do projeto NÃO são herdados
            return [
                "claude", "-p", prompt, "--model", self.model, "--output-format", "json",
                "--setting-sources", "user", "--settings", self._hook_settings(),
                "--strict-mcp-config",
                "--disallowedTools", "WebFetch", "WebSearch",
                "--allowedTools", *rules,
            ]  # fmt: skip
        if self.tool == "gemini":
            # flags NÃO verificadas neste host (CLI ausente): exige allow_unrestricted_cli
            allowed = [f"run_shell_command({p})" for p in prefixes]
            return [
                "gemini", "-p", prompt, "-m", self.model, "--approval-mode", "auto_edit",
                "--allowed-tools", *allowed,
            ]  # fmt: skip
        return ["aider", "--message", prompt, "--model", self.model, "--yes-always",
                "--no-auto-commits", "--no-pretty"]  # fmt: skip

    async def run(self, task: RemediationTask) -> RemediationResult:
        argv = self.build_argv(task, build_prompt(task))
        extra_env: dict[str, str] = {}
        with self.sandbox.cli_profile(self.tool) if self.sandbox else nullcontext() as profile:
            if self.sandbox:
                is_claude = self.tool == "claude"
                argv = self.sandbox.wrap(
                    argv, task.worktree_path, cli_tool=self.tool, profile=profile,
                    hook=ARGCHECK if is_claude else None,
                )  # fmt: skip
                if profile:
                    extra_env["CLAUDE_CONFIG_DIR"] = CLAUDE_CFG
            env = safe_env(self.pass_env, self.sandbox.cache_env if self.sandbox else None)
            env.update(extra_env)
            res = await self.runner(argv, cwd=task.worktree_path, env=env, timeout=self.timeout)
        if res.timed_out:
            return RemediationResult(
                status=RemediationStatus.FAILED, summary="Timeout do agente", transient=True
            )
        if res.returncode != 0:
            return RemediationResult(
                status=RemediationStatus.FAILED,
                summary=f"{self.tool} saiu com código {res.returncode}: {res.stderr.strip()[-400:]}",
                transient=True,
            )
        text = res.stdout
        denials: list[dict[str, Any]] = []
        if self.tool == "claude":
            try:
                data = json.loads(res.stdout)
                text = str(data.get("result", ""))
                denials = data.get("permission_denials") or []
            except ValueError:
                pass
        if self.tool == "aider":
            # aider não emite JSON: o sucesso é decidido pelo diff real (remediation.py)
            return RemediationResult(status=RemediationStatus.FIXED, summary=text[-1500:])
        result = extract_result(text)
        reqs = [_denial_to_request(d) for d in denials]
        result.permission_requests = [r for r in reqs if r][:3]
        return result
