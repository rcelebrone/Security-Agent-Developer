"""Schemas compartilhados do cve-agent."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class CVEStatus(StrEnum):
    NEW = "NEW"
    NOT_AFFECTED = "NOT_AFFECTED"
    FIXED = "FIXED"
    PR_OPEN = "PR_OPEN"
    FAILED = "FAILED"
    IGNORED = "IGNORED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    NOTIFIED = "NOTIFIED"
    RETRY = "RETRY"  # falha transitória: nova tentativa após backoff
    IN_PROGRESS = "IN_PROGRESS"  # reivindicada por um ciclo (evita processamento concorrente)


class NormalizedCVE(BaseModel):
    cve_id: str
    source: str
    title: str
    description: str
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    affected_packages: list[dict[str, Any]] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    published_at: datetime


class PackageRef(BaseModel):
    ecosystem: str
    name: str
    version: str


class RepoConfig(BaseModel):
    name: str
    path: str
    base_branch: str = "main"
    test_command: str | None = None
    policy: Literal["auto_pr", "notify_only"] = "auto_pr"


class ScanResult(BaseModel):
    cve_id: str
    repo: str
    affected: bool
    matches: list[str] = Field(default_factory=list)
    usages: list[str] = Field(default_factory=list)


class PRResult(BaseModel):
    url: str | None = None
    branch: str
    draft: bool = False
    tests_passed: bool | None = None
