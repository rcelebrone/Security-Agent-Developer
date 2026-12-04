"""Pipeline: ingestão → dedup → scan → agente → commit/PR → webhook."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TypeVar

from cve_agent.agents.base import (
    AIAgentDriver,
    PermissionRequest,
    RemediationStatus,
    RemediationTask,
)
from cve_agent.agents.remediation import Outcome, TestRunner, default_test_runner, remediate
from cve_agent.approvals.service import ApprovalService
from cve_agent.config import Config
from cve_agent.database import Database, merge_cves
from cve_agent.git_ops.pr_creator import PRCreationError, PRCreator
from cve_agent.git_ops.worktree import Worktree, WorktreeError, WorktreeManager
from cve_agent.models import CVEStatus, NormalizedCVE, PackageRef, RepoConfig, ScanResult
from cve_agent.notifications.base import (
    ApprovalInfo,
    NotificationEvent,
    Notifier,
    PRInfo,
    VulnInfo,
    dispatch_all,
)
from cve_agent.redact import redact
from cve_agent.scanner.dependency import discover_packages, discover_packages_at_ref
from cve_agent.scanner.scan import scan_repo
from cve_agent.sources.base import FetchContext, VulnerabilitySourceAdapter

log = logging.getLogger(__name__)
T = TypeVar("T")
MAX_APPROVAL_ROUNDS = 2
MAX_ATTEMPTS = 3  # falhas transitórias por (CVE, repo)
RETRY_BACKOFF = 3600  # s entre tentativas após falha transitória
STALE_CLAIM = 7200  # s: reivindicação IN_PROGRESS abandonada
CPE_TAG = "[correspondência por nome/CPE]"


@dataclass
class CycleReport:
    fetched: int = 0
    new_cves: int = 0
    source_errors: list[str] = field(default_factory=list)
    results: dict[str, int] = field(default_factory=dict)

    def count(self, status: CVEStatus) -> None:
        self.results[status.value] = self.results.get(status.value, 0) + 1


async def retry_async(
    fn: Callable[[], Awaitable[T]],
    attempts: int = 3,
    base_delay: float = 2.0,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> T:
    for i in range(attempts):
        try:
            return await fn()
        except Exception as exc:
            if i == attempts - 1:
                raise
            delay = base_delay * 2**i
            log.warning(
                "falha transitória (%s); nova tentativa em %.0fs", type(exc).__name__, delay
            )
            await sleep(delay)
    raise AssertionError("inalcançável")


class Orchestrator:
    def __init__(
        self,
        cfg: Config,
        db: Database,
        adapters: list[VulnerabilitySourceAdapter],
        notifiers: list[Notifier],
        driver: AIAgentDriver,
        worktrees: WorktreeManager,
        pr_creator: PRCreator,
        approvals: ApprovalService | None = None,
        *,
        run_tests: TestRunner = default_test_runner,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.cfg, self.db, self.adapters, self.notifiers = cfg, db, adapters, notifiers
        self.driver, self.wtm, self.prc, self.approvals = driver, worktrees, pr_creator, approvals
        self.run_tests, self.sleep = run_tests, sleep
        self._budget = cfg.daemon.max_remediations_per_cycle

    # --- ingestão ------------------------------------------------------------
    async def _collect(
        self, packages: list[PackageRef], report: CycleReport
    ) -> tuple[list[NormalizedCVE], list[tuple[str, str]]]:
        now = datetime.now(UTC)
        lookback = now - timedelta(hours=self.cfg.daemon.initial_lookback_hours)
        found: dict[str, NormalizedCVE] = {}
        cursors: list[tuple[str, str]] = []
        for ad in self.adapters:
            cur = self.db.get_cursor(ad.name)
            since = datetime.fromisoformat(cur) if cur else lookback

            async def fetch(
                ad: VulnerabilitySourceAdapter = ad, since: datetime = since
            ) -> list[NormalizedCVE]:
                return await ad.fetch(FetchContext(since, packages))

            try:
                cves = await retry_async(fetch, sleep=self.sleep)
            except Exception as exc:  # CA10: fonte fora do ar não derruba o ciclo
                report.source_errors.append(f"{ad.name}: {type(exc).__name__}")
                log.error("fonte %s falhou: %s", ad.name, type(exc).__name__)
                continue
            if ad.truncated:  # não avançar o cursor: a janela será relida (dedup protege)
                report.source_errors.append(f"{ad.name}: resposta truncada (cursor mantido)")
                log.warning("fonte %s truncada por limite de páginas", ad.name)
            else:
                cursors.append((ad.name, now.isoformat()))
            report.fetched += len(cves)
            for c in cves:
                found[c.cve_id] = merge_cves(found[c.cve_id], c) if c.cve_id in found else c
        return list(found.values()), cursors

    def _packages(self, repo: RepoConfig) -> list[PackageRef]:
        pkgs = discover_packages_at_ref(repo.path, repo.base_branch)
        if pkgs is None:
            log.warning(
                "não foi possível ler %s em %s; usando o working dir", repo.base_branch, repo.name
            )
            return discover_packages(repo.path)
        return pkgs

    # --- ciclo ---------------------------------------------------------------
    async def run_cycle(self) -> CycleReport:
        report = CycleReport()
        repos = []
        for r in self.cfg.repositories:
            if Path(r.path).is_dir():
                repos.append(r)
            else:
                log.warning("repositório %s ignorado: caminho inexistente (%s)", r.name, r.path)
                report.source_errors.append(f"repo {r.name}: caminho inexistente")
        repo_pkgs = {r.name: await asyncio.to_thread(self._packages, r) for r in repos}
        all_pkgs = [p for pkgs in repo_pkgs.values() for p in pkgs]
        fetched, cursors = await self._collect(all_pkgs, report)
        for cve in fetched:
            new, changed = self.db.store_cve(cve)
            report.new_cves += int(new)
            if changed:  # novos dados de pacote: NOT_AFFECTED anterior pode estar errado
                self.db.reset_not_affected(cve.cve_id)
        self._budget = self.cfg.daemon.max_remediations_per_cycle
        # Todas as CVEs conhecidas: cobre repos adicionados depois, RETRY e PENDING_APPROVAL
        for cve in self.db.all_cves():
            for repo in repos:
                if self._skip(cve.cve_id, repo.name):
                    continue
                if not self.db.claim(cve.cve_id, repo.name, STALE_CLAIM):
                    continue  # outro ciclo/processo já está tratando
                try:
                    status = await self._process(cve, repo, repo_pkgs[repo.name])
                except Exception as exc:
                    log.exception("erro inesperado em %s/%s", cve.cve_id, repo.name)
                    status = self.db.record_retry(
                        cve.cve_id, repo.name, type(exc).__name__, MAX_ATTEMPTS
                    )
                if status is not None:
                    report.count(status)
        for name, ts in cursors:  # só depois de processar: crash no meio não perde a janela
            self.db.set_cursor(name, ts)
        return report

    def _skip(self, cve_id: str, repo: str) -> bool:
        status = self.db.get_status(cve_id, repo)
        if status is None:
            return False
        if self.db.is_processed(cve_id, repo):
            return True
        age = self.db.status_age_seconds(cve_id, repo) or 0
        if status == CVEStatus.PENDING_APPROVAL:  # evita spam de pedidos
            return age < self.cfg.approvals.retry_after_hours * 3600
        if status == CVEStatus.RETRY:
            return age < RETRY_BACKOFF
        if status == CVEStatus.IN_PROGRESS:
            return age < STALE_CLAIM
        return False

    async def _process(
        self, cve: NormalizedCVE, repo: RepoConfig, pkgs: list[PackageRef]
    ) -> CVEStatus | None:
        scan = await asyncio.to_thread(scan_repo, repo, cve, pkgs)
        if not scan.affected:
            detail = None if cve.affected_packages else "sem dados de pacote (reavaliada se mudar)"
            self.db.set_status(cve.cve_id, repo.name, CVEStatus.NOT_AFFECTED, detail=detail)
            return CVEStatus.NOT_AFFECTED
        if repo.policy == "notify_only":
            await self._notify("vulnerability_detected", cve, repo, details="; ".join(scan.matches))
            self.db.set_status(cve.cve_id, repo.name, CVEStatus.NOTIFIED, detail="notify_only")
            return CVEStatus.NOTIFIED
        return await self._remediate(cve, repo, scan)

    # --- remediação ----------------------------------------------------------
    async def _remediate(
        self, cve: NormalizedCVE, repo: RepoConfig, scan: ScanResult
    ) -> CVEStatus | None:
        if self._budget <= 0:  # limite por ciclo: adia sem marcar como tratada
            self.db.set_status(cve.cve_id, repo.name, CVEStatus.NEW, detail="adiada: limite/ciclo")
            return None
        self._budget -= 1
        resume = await asyncio.to_thread(self._can_resume, repo, cve)
        try:
            wt = await asyncio.to_thread(
                self.wtm.create, repo.path, repo.base_branch, cve.cve_id, reuse_existing=resume
            )
        except WorktreeError as exc:
            return await self._fail(cve, repo, f"worktree: {exc}")
        keep_branch = False
        try:
            if resume:  # commit já feito numa tentativa anterior: só falta push/PR
                body = await asyncio.to_thread(self.wtm.last_commit_body, repo.path, cve.cve_id)
                outcome = Outcome(RemediationStatus.FIXED, body.strip() or "(retomada)")
                found = re.findall(r"^Tests: (passed|failed|none)$", body, re.M)  # m-N1
                # a ÚLTIMA ocorrência é o trailer real; o resumo do agente não o forja (m3-1)
                last = found[-1] if found else ""
                outcome.tests_passed = {"passed": True, "failed": False}.get(last)
                keep_branch = True
            else:
                task = RemediationTask(cve=cve, repo=repo, scan=scan, worktree_path=wt.path)
                try:
                    outcome, blocked = await self._run_with_approvals(cve, repo, task, wt)
                except WorktreeError as exc:
                    return await self._fail(cve, repo, f"worktree adulterado: {exc}")
                if blocked is not None:
                    self.db.set_status(
                        cve.cve_id, repo.name, blocked, detail="permissão não concedida pelo humano"
                    )
                    return blocked
                early = await self._handle_non_fixed(cve, repo, scan, outcome)
                if early is not None:
                    return early
                try:
                    risky = await asyncio.to_thread(self.wtm.risky_changes, wt)
                except WorktreeError as exc:
                    return await self._fail(cve, repo, f"worktree adulterado: {exc}")
                if risky:
                    return await self._fail(
                        cve, repo, "o agente alterou arquivos sensíveis: " + ", ".join(risky[:10])
                    )
                tests = {True: "passed", False: "failed", None: "none"}[outcome.tests_passed]
                msg = (
                    f"fix(security): remediação de {cve.cve_id}\n\n"
                    f"{redact(outcome.summary)[:1500]}\n\nTests: {tests}"
                )
                try:
                    await asyncio.to_thread(self.wtm.commit_all, wt, msg)
                except WorktreeError as exc:
                    return await self._fail(cve, repo, f"commit: {exc}")
                keep_branch = True  # trabalho commitado: nunca apagar a branch
            files = await asyncio.to_thread(self.wtm.changed_files, wt)
            try:
                pr = await asyncio.to_thread(
                    self.prc.create, wt, cve, scan, outcome.summary, outcome.tests_passed, files
                )
            except PRCreationError as exc:
                status = self.db.record_retry(
                    cve.cve_id, repo.name, f"{exc} (commit mantido em {wt.branch})", MAX_ATTEMPTS
                )
                if status == CVEStatus.FAILED:
                    await self._notify("remediation_failed", cve, repo, details=str(exc))
                return status
            self.db.set_status(
                cve.cve_id,
                repo.name,
                CVEStatus.PR_OPEN,
                pr_url=pr.url,
                detail="draft: testes falharam" if pr.draft else None,
            )
            await self._notify(
                "security_pr_created",
                cve,
                repo,
                ai_summary=outcome.summary,
                pr=PRInfo(url=pr.url, branch=pr.branch, tests_passed=outcome.tests_passed),
            )
            return CVEStatus.PR_OPEN
        finally:
            await asyncio.to_thread(self.wtm.remove, wt, delete_branch=not keep_branch)

    def _can_resume(self, repo: RepoConfig, cve: NormalizedCVE) -> bool:
        try:
            return self.wtm.branch_exists(repo.path, cve.cve_id) and (
                self.wtm.commits_ahead(repo.path, repo.base_branch, cve.cve_id) > 0
            )
        except WorktreeError:
            return False

    async def _handle_non_fixed(
        self, cve: NormalizedCVE, repo: RepoConfig, scan: ScanResult, outcome: Outcome
    ) -> CVEStatus | None:
        """Trata NOT_AFFECTED/FAILED do agente. None = seguiu como FIXED."""
        if outcome.status == RemediationStatus.NOT_AFFECTED:
            if any(CPE_TAG not in m for m in scan.matches):
                # O scanner (determinístico) achou a versão vulnerável: não deixar a IA silenciar
                why = "IA concluiu NOT_AFFECTED, mas o scanner encontrou dependência vulnerável"
                await self._notify(
                    "vulnerability_detected",
                    cve,
                    repo,
                    details=f"{why}: " + "; ".join(scan.matches),
                )
                self.db.set_status(cve.cve_id, repo.name, CVEStatus.NOTIFIED, detail=why)
                return CVEStatus.NOTIFIED
            self.db.set_status(
                cve.cve_id, repo.name, CVEStatus.NOT_AFFECTED, detail=redact(outcome.summary)[:500]
            )
            return CVEStatus.NOT_AFFECTED
        if outcome.status == RemediationStatus.FAILED:
            if outcome.transient:
                status = self.db.record_retry(
                    cve.cve_id, repo.name, redact(outcome.summary)[:300], MAX_ATTEMPTS
                )
                if status == CVEStatus.FAILED:
                    await self._notify("remediation_failed", cve, repo, details=outcome.summary)
                return status
            return await self._fail(cve, repo, outcome.summary)
        return None

    async def _run_with_approvals(
        self, cve: NormalizedCVE, repo: RepoConfig, task: RemediationTask, wt: Worktree
    ) -> tuple[Outcome, CVEStatus | None]:
        outcome: Outcome
        for _ in range(MAX_APPROVAL_ROUNDS + 1):
            outcome = await remediate(
                self.driver,
                task,
                max_retries=self.cfg.ai_agent.max_retries_on_test_fail,
                has_changes=lambda: self.wtm.has_changes(wt),
                run_tests=self.run_tests,
            )
            reqs = outcome.permission_requests
            if outcome.status != RemediationStatus.FAILED or not reqs or not self.approvals:
                return outcome, None
            decisions = await self._ask_permissions(cve, repo, reqs)
            if "expired" in decisions:
                return outcome, CVEStatus.PENDING_APPROVAL  # sem resposta → negado
            if "denied" in decisions:
                return outcome, CVEStatus.FAILED
            task = task.model_copy(
                update={
                    "extra_allowed": [*task.extra_allowed, *(r.rule for r in reqs)],
                    "feedback": None,
                }
            )
        return outcome, None

    async def _ask_permissions(
        self, cve: NormalizedCVE, repo: RepoConfig, reqs: list[PermissionRequest]
    ) -> list[str]:
        assert self.approvals is not None
        infos = []
        for r in reqs:
            info = await asyncio.to_thread(self.approvals.create, cve.cve_id, repo.name, r)
            infos.append(info)
            await self._notify("approval_requested", cve, repo, approval=info)
        return list(await asyncio.gather(*(self.approvals.wait(i.id) for i in infos)))

    async def _fail(self, cve: NormalizedCVE, repo: RepoConfig, why: str) -> CVEStatus:
        why = redact(why)
        self.db.set_status(cve.cve_id, repo.name, CVEStatus.FAILED, detail=why[:1000])
        await self._notify("remediation_failed", cve, repo, details=why)
        return CVEStatus.FAILED

    async def _notify(
        self,
        event: str,
        cve: NormalizedCVE,
        repo: RepoConfig,
        *,
        pr: PRInfo | None = None,
        ai_summary: str | None = None,
        details: str | None = None,
        approval: ApprovalInfo | None = None,
    ) -> None:
        if not self.notifiers:
            return
        ev = NotificationEvent(
            event=event, repository=repo.name,
            vulnerability=VulnInfo(id=cve.cve_id, severity=cve.severity.value,
                                   cvss_score=cve.cvss_score, source=cve.source),
            pull_request=pr,
            ai_summary=redact(ai_summary) if ai_summary else None,
            details=redact(details) if details else None,
            approval=approval)  # fmt: skip
        await dispatch_all(self.notifiers, ev)
