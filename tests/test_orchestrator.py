import asyncio
import json
import subprocess
from datetime import UTC, datetime, timedelta

from cve_agent.agents.base import (
    AIAgentDriver,
    PermissionRequest,
    RemediationResult,
    RemediationStatus,
)
from cve_agent.approvals.service import ApprovalService
from cve_agent.config import ApprovalsConfig, Config, DaemonConfig
from cve_agent.daemon import next_delay, run_forever
from cve_agent.database import Database
from cve_agent.git_ops.pr_creator import PRCreator
from cve_agent.git_ops.worktree import WorktreeManager
from cve_agent.models import NormalizedCVE, RepoConfig, Severity
from cve_agent.notifications.base import Notifier
from cve_agent.orchestrator import Orchestrator, retry_async
from cve_agent.proc import ProcResult
from cve_agent.sources.base import VulnerabilitySourceAdapter
from tests.test_scanner import git, init_git

SECRET = b"k" * 32
LOCK = json.dumps({"packages": {"node_modules/axios": {"version": "1.6.0"}}})


def make_cve(cve_id="CVE-2026-4812", pkg="axios"):
    return NormalizedCVE(
        cve_id=cve_id,
        source="osv",
        title="t",
        description="d",
        severity=Severity.CRITICAL,
        cvss_score=9.8,
        published_at=datetime(2026, 1, 1, tzinfo=UTC),
        affected_packages=[
            {"ecosystem": "npm", "name": pkg, "ranges": ["<1.7.4"], "fixed": ["1.7.4"]}
        ],
    )


class FakeAdapter(VulnerabilitySourceAdapter):
    def __init__(self, cves=None, fail=False, name="fake"):
        self.cves, self.fail, self.name, self.calls = cves or [], fail, name, 0

    async def fetch(self, ctx):
        self.calls += 1
        if self.fail:
            raise RuntimeError("fonte fora do ar")
        return self.cves


class Capture(Notifier):
    name = "capture"

    def __init__(self):
        self.events = []

    async def send(self, event):
        self.events.append(event)


class Driver(AIAgentDriver):
    def __init__(self, behaviors):
        self.behaviors, self.tasks = behaviors, []

    async def run(self, task):
        self.tasks.append(task)
        return self.behaviors[min(len(self.tasks), len(self.behaviors)) - 1](task)


def fix(task):
    (task.worktree_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/axios": {"version": "1.7.4"}}})
    )
    return RemediationResult(
        status=RemediationStatus.FIXED, summary="bump axios", files_modified=["package-lock.json"]
    )


def denied(task):
    return RemediationResult(
        status=RemediationStatus.FAILED,
        summary="negado",
        permission_requests=[
            PermissionRequest(tool="Bash", action="Bash: curl x", rule="Bash(curl x)")
        ],
    )


def not_affected(task):
    return RemediationResult(status=RemediationStatus.NOT_AFFECTED, summary="não usa a função")


class Env:
    def __init__(
        self,
        tmp_path,
        *,
        policy="auto_pr",
        test_command=None,
        adapters=None,
        behaviors=None,
        approvals=False,
        run_tests=None,
        sleep=None,
    ):
        self.repo = init_git(tmp_path)
        (self.repo / "package-lock.json").write_text(LOCK)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "lock")
        self.tmp = tmp_path
        self.cfg = Config(
            repositories=[
                RepoConfig(
                    name="r",
                    path=str(self.repo),
                    base_branch="main",
                    test_command=test_command,
                    policy=policy,
                )
            ],
            daemon=DaemonConfig(worktree_base_dir=str(tmp_path / "wts")),
            approvals=ApprovalsConfig(retry_after_hours=24),
        )
        self.db_path = tmp_path / "state.db"
        self.db = Database(self.db_path)
        self.adapter = adapters if adapters is not None else [FakeAdapter([make_cve()])]
        self.notes = Capture()
        self.driver = Driver(behaviors or [fix])
        self.gh_calls = []

        def runner(argv, **kw):
            self.gh_calls.append(list(argv))
            return ProcResult(0, "https://github.com/o/r/pull/1\n" if argv[0] == "gh" else "", "")

        self.service = (
            ApprovalService(self.db_path, SECRET, self.cfg.approvals, sleep=sleep or _noop)
            if approvals
            else None
        )

        async def no_sleep(_):
            return None

        kw = {"run_tests": run_tests} if run_tests else {}
        self.orch = Orchestrator(
            self.cfg,
            self.db,
            self.adapter,
            [self.notes],
            self.driver,
            WorktreeManager(tmp_path / "wts"),
            PRCreator(runner),
            self.service,
            sleep=no_sleep,
            **kw,
        )


async def _noop(_):
    return None


def head(repo):
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "main"], capture_output=True, text=True, check=True
    ).stdout.strip()


async def test_happy_path_opens_pr_and_notifies(tmp_path):
    e = Env(tmp_path)
    main_before = head(e.repo)
    rep = await e.orch.run_cycle()
    assert rep.results == {"PR_OPEN": 1} and rep.new_cves == 1
    row = e.db.list_processing()[0]
    assert row["status"] == "PR_OPEN" and row["pr_url"].endswith("/pull/1")
    gh = next(c for c in e.gh_calls if c[0] == "gh")
    assert gh[gh.index("--head") + 1] == "fix/security-CVE-2026-4812" and "--draft" not in gh
    assert gh[gh.index("--title") + 1] == "fix(security): remediação de CVE-2026-4812 em axios"
    # CA5: main intocada, working dir intacto, worktree temporário removido
    assert head(e.repo) == main_before and (e.repo / "package-lock.json").read_text() == LOCK
    assert not any((tmp_path / "wts").iterdir())
    ev = e.notes.events[-1]
    assert ev.event == "security_pr_created" and ev.pull_request.url.endswith("/pull/1")
    # CA2: segundo ciclo não reprocessa
    rep2 = await e.orch.run_cycle()
    assert rep2.results == {} and len(e.driver.tasks) == 1


async def test_not_affected_never_calls_ai(tmp_path):  # CA4
    e = Env(tmp_path, adapters=[FakeAdapter([make_cve(pkg="lodash")])])
    rep = await e.orch.run_cycle()
    assert rep.results == {"NOT_AFFECTED": 1} and e.driver.tasks == [] and e.notes.events == []


async def test_notify_only_policy(tmp_path):  # CA7
    e = Env(tmp_path, policy="notify_only")
    rep = await e.orch.run_cycle()
    assert rep.results == {"NOTIFIED": 1} and e.driver.tasks == []
    assert e.notes.events[0].event == "vulnerability_detected" and e.gh_calls == []


async def test_ai_not_affected_cannot_silence_a_scanner_match(tmp_path):  # SEC-011
    e = Env(tmp_path, behaviors=[not_affected])
    assert (await e.orch.run_cycle()).results == {"NOTIFIED": 1}
    assert e.gh_calls == [] and e.notes.events[-1].event == "vulnerability_detected"
    assert (
        "revisão" in e.db.list_processing()[0]["detail"]
        or "scanner" in e.db.list_processing()[0]["detail"]
    )


async def test_ai_not_affected_accepted_when_only_cpe_match(tmp_path):
    cpe = make_cve()
    cpe = cpe.model_copy(
        update={"affected_packages": [{"ecosystem": "cpe", "name": "axios", "ranges": []}]}
    )
    e = Env(tmp_path, adapters=[FakeAdapter([cpe])], behaviors=[not_affected])
    assert (await e.orch.run_cycle()).results == {"NOT_AFFECTED": 1}
    assert e.gh_calls == [] and not any((tmp_path / "wts").iterdir())
    assert (
        "fix/security"
        not in subprocess.run(
            ["git", "-C", str(e.repo), "branch"], capture_output=True, text=True
        ).stdout
    )


async def test_failing_tests_retry_then_draft_pr(tmp_path):  # CA6
    calls = []

    async def failing(cmd, cwd):
        calls.append(cmd)
        return ProcResult(1, "FAILED test_x", "")

    e = Env(tmp_path, test_command="pytest", run_tests=failing)
    assert (await e.orch.run_cycle()).results == {"PR_OPEN": 1}
    assert len(e.driver.tasks) == 3 and len(calls) == 3
    assert "--draft" in next(c for c in e.gh_calls if c[0] == "gh")
    assert e.notes.events[-1].pull_request.tests_passed is False
    assert e.db.list_processing()[0]["detail"] == "draft: testes falharam"


async def test_source_failure_is_isolated_and_retried(tmp_path):  # CA10
    bad, good = FakeAdapter(fail=True, name="bad"), FakeAdapter([make_cve()], name="good")
    e = Env(tmp_path, adapters=[bad, good])
    rep = await e.orch.run_cycle()
    assert bad.calls == 3 and rep.source_errors == ["bad: RuntimeError"]
    assert rep.results == {"PR_OPEN": 1}
    assert e.db.get_cursor("bad") is None and e.db.get_cursor("good") is not None


async def test_retry_async_backoff():
    delays, n = [], {"i": 0}

    async def sleep(d):
        delays.append(d)

    async def flaky():
        n["i"] += 1
        if n["i"] < 3:
            raise OSError
        return "ok"

    assert await retry_async(flaky, attempts=3, base_delay=2, sleep=sleep) == "ok"
    assert delays == [2, 4]


async def test_agent_failure_and_pr_failure_notify(tmp_path):
    def boom(task):
        return RemediationResult(status=RemediationStatus.FAILED, summary="não consegui")

    e = Env(tmp_path, behaviors=[boom])
    assert (await e.orch.run_cycle()).results == {"FAILED": 1}
    assert (
        e.notes.events[-1].event == "remediation_failed"
        and "não consegui" in e.notes.events[-1].details
    )
    # falha no gh: mantém o commit local e não perde o trabalho
    (tmp_path / "b").mkdir()
    e2 = Env(tmp_path / "b")
    e2.orch.prc.run = lambda argv, **kw: ProcResult(1, "", "auth required")
    assert (await e2.orch.run_cycle()).results == {"RETRY": 1}  # transitório: tenta de novo depois
    assert (
        "fix/security-CVE-2026-4812"
        in subprocess.run(
            ["git", "-C", str(e2.repo), "branch"], capture_output=True, text=True
        ).stdout
    )


async def test_permission_approved_reruns_with_exact_rule_only(tmp_path):  # CA13, T016
    db_holder = {}

    async def approve_on_poll(_):
        db = db_holder["db"]
        for row in db.list_approvals("pending"):
            db.decide_approval(row["id"], True, "http")

    e = Env(tmp_path, behaviors=[denied, fix], approvals=True, sleep=approve_on_poll)
    db_holder["db"] = Database(e.db_path)
    rep = await e.orch.run_cycle()
    assert rep.results == {"PR_OPEN": 1}
    assert e.driver.tasks[0].extra_allowed == [] and e.driver.tasks[1].extra_allowed == [
        "Bash(curl x)"
    ]
    ev = [x for x in e.notes.events if x.event == "approval_requested"]
    assert len(ev) == 1 and ev[0].approval.action == "Bash: curl x"


async def test_permission_denied_fails_without_rerun(tmp_path):
    holder = {}

    async def deny_on_poll(_):
        for row in holder["db"].list_approvals("pending"):
            holder["db"].decide_approval(row["id"], False, "cli")

    e = Env(tmp_path, behaviors=[denied, fix], approvals=True, sleep=deny_on_poll)
    holder["db"] = Database(e.db_path)
    assert (await e.orch.run_cycle()).results == {"FAILED": 1} and len(e.driver.tasks) == 1


async def test_permission_timeout_is_denied_and_not_spammed(tmp_path):  # CA11
    holder = {}

    async def expire_on_poll(_):
        for row in holder["db"].list_approvals("pending"):
            holder["db"].expire_approval(row["id"])

    e = Env(tmp_path, behaviors=[denied, fix], approvals=True, sleep=expire_on_poll)
    holder["db"] = Database(e.db_path)
    assert (await e.orch.run_cycle()).results == {"PENDING_APPROVAL": 1}
    assert len(e.driver.tasks) == 1
    assert (await e.orch.run_cycle()).results == {}  # dentro do prazo de retry: não re-pergunta
    e.db._conn.execute(
        "UPDATE processing SET updated_at=?",
        ((datetime.now(UTC) - timedelta(hours=25)).isoformat(),),
    )
    # após 24h tenta de novo (agora o driver corrige)
    assert (await e.orch.run_cycle()).results == {"PR_OPEN": 1}
    assert len(e.driver.tasks) == 2


async def test_without_approvals_service_permission_failure_is_plain_failure(tmp_path):
    e = Env(tmp_path, behaviors=[denied])
    assert (await e.orch.run_cycle()).results == {"FAILED": 1}


async def test_unexpected_error_does_not_break_cycle(tmp_path):
    e = Env(
        tmp_path, adapters=[FakeAdapter([make_cve("CVE-2026-0001"), make_cve("CVE-2026-0002")])]
    )
    orig = e.orch._process
    calls = {"n": 0}

    async def flaky(cve, repo, pkgs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("bug")
        return await orig(cve, repo, pkgs)

    e.orch._process = flaky
    rep = await e.orch.run_cycle()
    assert rep.results == {"RETRY": 1, "PR_OPEN": 1}


def test_next_delay_backoff():
    assert next_delay(900, 0) == 900 and next_delay(900, 1) == 900
    assert next_delay(10, 1) == 30 and next_delay(10, 3) == 120 and next_delay(10, 99) == 3600


async def test_daemon_survives_failures_and_stops(tmp_path, monkeypatch):
    import cve_agent.daemon as d

    monkeypatch.setattr(d, "next_delay", lambda interval, failures: 0.01)

    class Orch:
        n = 0

        async def run_cycle(self):
            self.n += 1
            if self.n == 1:
                raise RuntimeError("rede")
            if self.n == 3:
                stop.set()
            from cve_agent.orchestrator import CycleReport

            return CycleReport()

    stop = asyncio.Event()
    orch = Orch()
    await asyncio.wait_for(run_forever(orch, 0.01, stop), 5)
    assert orch.n == 3
