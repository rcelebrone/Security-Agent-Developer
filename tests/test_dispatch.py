import json
from datetime import UTC, datetime

import httpx
import pytest

from cve_agent.git_ops.pr_creator import (
    PRCreationError,
    PRCreator,
    build_pr_body,
    build_pr_title,
)
from cve_agent.git_ops.worktree import Worktree
from cve_agent.models import NormalizedCVE, ScanResult, Severity
from cve_agent.notifications.base import (
    NotificationEvent,
    PRInfo,
    VulnInfo,
    dispatch_all,
    validate_webhook_url,
)
from cve_agent.notifications.generic_webhook import GenericWebhookNotifier
from cve_agent.notifications.google_chat import GoogleChatNotifier
from cve_agent.notifications.slack_discord import DiscordNotifier, SlackNotifier
from cve_agent.notifications.telegram import TelegramNotifier
from cve_agent.proc import ProcResult

EVENT = NotificationEvent(
    event="security_pr_created",
    repository="api-pagamentos",
    vulnerability=VulnInfo(id="CVE-2026-4812", severity="CRITICAL", cvss_score=9.8, source="osv"),
    pull_request=PRInfo(
        url="https://github.com/org/api/pull/142",
        branch="fix/security-CVE-2026-4812",
        tests_passed=True,
    ),
    ai_summary="Atualizado X <script>@everyone</script>",
)


def captured():
    sent = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append((str(req.url), json.loads(req.content)))
        return httpx.Response(200, json={})

    return sent, httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_generic_payload_matches_spec():
    sent, c = captured()
    await GenericWebhookNotifier(c, "https://h.example/x").send(EVENT)
    body = sent[0][1]
    assert body["event"] == "security_pr_created" and body["repository"] == "api-pagamentos"
    assert body["vulnerability"] == {
        "id": "CVE-2026-4812",
        "severity": "CRITICAL",
        "cvss_score": 9.8,
        "source": "osv",
    }
    assert (
        body["pull_request"]["url"].endswith("/142")
        and body["pull_request"]["tests_passed"] is True
    )
    assert "timestamp" in body and body["ai_summary"].startswith("Atualizado")


async def test_formats_and_sanitization():
    sent, c = captured()
    await GoogleChatNotifier(c, "https://chat.example/x").send(EVENT)
    card = sent[-1][1]["cardsV2"][0]["card"]
    text = card["sections"][0]["widgets"][0]["textParagraph"]["text"]
    assert "<script>" not in text and "&lt;script&gt;" in text
    assert card["sections"][0]["widgets"][1]["buttonList"]["buttons"][0]["text"] == "Abrir PR"
    await TelegramNotifier(c, "123:tok", "42").send(EVENT)
    assert sent[-1][0] == "https://api.telegram.org/bot123:tok/sendMessage"
    assert sent[-1][1]["chat_id"] == "42" and "parse_mode" not in sent[-1][1]
    await SlackNotifier(c, "https://hooks.slack.example/x").send(EVENT)
    assert "<script>" not in sent[-1][1]["text"]
    await DiscordNotifier(c, "https://discord.example/x").send(EVENT)
    assert sent[-1][1]["allowed_mentions"] == {"parse": []}


async def test_failure_isolated_and_secret_not_leaked():
    def handler(req):
        if "bad" in str(req.url):
            return httpx.Response(500)
        return httpx.Response(200)

    c = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    bad = GenericWebhookNotifier(c, "https://bad.example/SECRET-TOKEN")
    good = SlackNotifier(c, "https://ok.example/y")
    res = await dispatch_all([bad, good], EVENT)
    assert res["slack"] is None
    assert res["generic"] == "generic: HTTP 500" and "SECRET" not in res["generic"]


def test_webhook_url_validation():
    assert validate_webhook_url("https://a.b/c")
    assert validate_webhook_url("http://127.0.0.1:9/x")
    for bad in ["http://evil.example/x", "ftp://a.b", "javascript:alert(1)", "https://"]:
        with pytest.raises(ValueError):
            validate_webhook_url(bad)


CVE = NormalizedCVE(
    cve_id="CVE-2026-4812",
    source="osv",
    title="t",
    description="d",
    severity=Severity.CRITICAL,
    cvss_score=9.8,
    references=["https://r/1"],
    affected_packages=[{"ecosystem": "npm", "name": "axios"}],
    published_at=datetime(2026, 1, 1, tzinfo=UTC),
)
SCAN = ScanResult(
    cve_id="CVE-2026-4812",
    repo="r",
    affected=True,
    matches=["npm:axios@1.6.0 (vulnerável: <1.7.4)"],
)


def test_pr_title_and_body():
    assert build_pr_title(CVE, SCAN) == "fix(security): remediação de CVE-2026-4812 em axios"
    body = build_pr_body(CVE, SCAN, "resumo", False, ["package.json"])
    assert "CRITICAL (CVSS 9.8)" in body and "⚠️ Falhou" in body and "`package.json`" in body
    assert "✅ Passou" in build_pr_body(CVE, SCAN, "r", True, [])
    assert "Sem suíte" in build_pr_body(CVE, SCAN, "r", None, [])


def wt(tmp_path):
    return Worktree(
        repo_path=tmp_path, path=tmp_path, branch="fix/security-CVE-2026-4812", base_branch="main"
    )


@pytest.mark.parametrize(("tests", "draft"), [(True, False), (False, True), (None, False)])
def test_pr_creator_draft_only_when_tests_fail(tmp_path, tests, draft):
    calls = []

    def runner(argv, **kw):
        calls.append(list(argv))
        return ProcResult(0, "https://github.com/o/r/pull/9\n" if argv[0] == "gh" else "", "")

    res = PRCreator(runner).create(wt(tmp_path), CVE, SCAN, "s", tests, [])
    assert res.url.endswith("/9") and res.draft is draft
    assert "push" in calls[0] and "--no-verify" in calls[0]
    assert "core.hooksPath=/dev/null" in calls[0]
    assert ("--draft" in calls[1]) is draft
    assert calls[1][calls[1].index("--base") + 1] == "main"


def test_pr_creator_errors(tmp_path):
    with pytest.raises(PRCreationError, match="push"):
        PRCreator(lambda a, **k: ProcResult(1, "", "denied")).create(
            wt(tmp_path), CVE, SCAN, "s", True, []
        )

    def no_url(argv, **kw):
        return ProcResult(0, "created", "")

    with pytest.raises(PRCreationError, match="URL"):
        PRCreator(no_url).create(wt(tmp_path), CVE, SCAN, "s", True, [])
