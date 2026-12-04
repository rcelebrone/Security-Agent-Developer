"""Contrato dos drivers de agente de IA e dos modelos de tarefa/resultado."""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field

from cve_agent.models import NormalizedCVE, RepoConfig, ScanResult


class RemediationStatus(StrEnum):
    FIXED = "FIXED"
    NOT_AFFECTED = "NOT_AFFECTED"
    FAILED = "FAILED"


class PermissionRequest(BaseModel):
    """Ação que o agente tentou executar e foi negada pela allowlist."""

    tool: str
    action: str  # legível para humanos
    rule: str  # regra de allow exata que seria concedida (vale só para esta ação)


class RemediationTask(BaseModel):
    cve: NormalizedCVE
    repo: RepoConfig
    scan: ScanResult
    worktree_path: Path
    feedback: str | None = None  # saída dos testes na retentativa
    extra_allowed: list[str] = Field(default_factory=list)  # regras aprovadas (T016)


class RemediationResult(BaseModel):
    status: RemediationStatus
    summary: str
    files_modified: list[str] = Field(default_factory=list)
    permission_requests: list[PermissionRequest] = Field(default_factory=list)
    transient: bool = False  # falha provavelmente transitória (timeout, quota, rede): vale retentar


class AgentError(Exception):
    pass


class AIAgentDriver(ABC):
    @abstractmethod
    async def run(self, task: RemediationTask) -> RemediationResult:
        """Uma tentativa do agente no worktree. Não commita, não faz push, não roda a suíte final."""
