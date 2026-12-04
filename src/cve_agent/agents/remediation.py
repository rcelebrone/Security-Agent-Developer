"""Laço de remediação: agente → testes (executados por nós) → retentativas."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from cve_agent.agents.base import (
    AIAgentDriver,
    PermissionRequest,
    RemediationStatus,
    RemediationTask,
)
from cve_agent.agents.permissions import safe_env
from cve_agent.proc import ProcResult, arun_cmd
from cve_agent.sandbox import Sandbox

log = logging.getLogger(__name__)
TestRunner = Callable[[str, str], Awaitable[ProcResult]]


@dataclass
class Outcome:
    status: RemediationStatus
    summary: str
    files_modified: list[str] = field(default_factory=list)
    tests_passed: bool | None = None
    permission_requests: list[PermissionRequest] = field(default_factory=list)
    attempts: int = 1
    transient: bool = False


def make_test_runner(
    sandbox: Sandbox | None = None, pass_env: tuple[str, ...] | list[str] = ()
) -> TestRunner:
    async def run(command: str, cwd: str) -> ProcResult:
        # test_command vem exclusivamente do config.yaml (confiável), nunca de CVE/IA.
        # Roda no sandbox (o código do repo foi alterado pelo agente: não é confiável).
        argv = ["sh", "-c", command]
        env = safe_env(pass_env, sandbox.cache_env if sandbox else None)
        if sandbox:
            argv = sandbox.wrap(argv, cwd)
        return await arun_cmd(argv, cwd=cwd, env=env, timeout=1800)

    return run


default_test_runner: TestRunner = make_test_runner()


async def remediate(
    driver: AIAgentDriver,
    task: RemediationTask,
    *,
    has_changes: Callable[[], bool],
    max_retries: int,
    run_tests: TestRunner = default_test_runner,
) -> Outcome:
    attempt = 0
    while True:
        attempt += 1
        result = await driver.run(task)
        if result.status == RemediationStatus.FAILED:
            return Outcome(
                RemediationStatus.FAILED,
                result.summary,
                result.files_modified,
                permission_requests=result.permission_requests,
                attempts=attempt,
                transient=result.transient,
            )
        if result.status == RemediationStatus.NOT_AFFECTED:
            return Outcome(RemediationStatus.NOT_AFFECTED, result.summary, attempts=attempt)
        if not has_changes():  # nunca confiar em "FIXED" sem diff real
            return Outcome(
                RemediationStatus.FAILED,
                "Agente declarou FIXED, mas nenhum arquivo foi alterado.",
                attempts=attempt,
            )
        if not task.repo.test_command:
            return Outcome(
                RemediationStatus.FIXED,
                result.summary,
                result.files_modified,
                tests_passed=None,
                attempts=attempt,
            )
        tests = await run_tests(task.repo.test_command, str(task.worktree_path))
        if tests.ok:
            return Outcome(
                RemediationStatus.FIXED,
                result.summary,
                result.files_modified,
                tests_passed=True,
                attempts=attempt,
            )
        if attempt > max_retries:
            log.warning("testes ainda falham após %d tentativas", attempt)
            return Outcome(
                RemediationStatus.FIXED,
                result.summary,
                result.files_modified,
                tests_passed=False,
                attempts=attempt,
            )
        task = task.model_copy(update={"feedback": (tests.stdout + "\n" + tests.stderr)[-4000:]})
