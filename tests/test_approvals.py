import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from typer.testing import CliRunner

from cve_agent.agents.base import PermissionRequest
from cve_agent.approvals.server import ApprovalServer
from cve_agent.approvals.service import ApprovalService
from cve_agent.approvals.tokens import load_or_create_secret, make_token, verify_token
from cve_agent.config import ApprovalsConfig
from cve_agent.database import Database
from cve_agent.main import app

SECRET = b"s" * 32
NOW = time.time()


def test_token_roundtrip_and_tampering():
    t = make_token(SECRET, 7, "approve", int(NOW) + 60)
    assert verify_token(SECRET, t, NOW) == (7, "approve")
    id_, act, exp, mac = t.split(".")
    for bad in [
        f"8.{act}.{exp}.{mac}",
        f"{id_}.deny.{exp}.{mac}",
        f"{id_}.{act}.{int(exp) + 999}.{mac}",
        f"{id_}.{act}.{exp}.{'0' * 64}",
        "lixo",
        "",
        "1.approve.x.y",
        "a.b.c.d.e",
    ]:
        assert verify_token(SECRET, bad, NOW) is None
    assert verify_token(b"outra" * 7, t, NOW) is None
    assert verify_token(SECRET, t, NOW + 120) is None  # expirado
    with pytest.raises(ValueError):
        make_token(SECRET, 1, "grant", 1)


def test_secret_is_persistent_and_private(tmp_path):
    k1 = load_or_create_secret(tmp_path / "h")
    assert load_or_create_secret(tmp_path / "h") == k1 and len(k1) == 32
    assert oct((tmp_path / "h" / "approval.key").stat().st_mode & 0o777) == "0o600"


def test_db_decision_is_atomic_and_one_shot(tmp_path):
    db = Database(tmp_path / "s.db")
    fut = datetime.now(UTC) + timedelta(minutes=5)
    a = db.create_approval("CVE-1", "r", "Bash: x", "Bash(x)", fut)
    assert db.decide_approval(a, True, "cli") is True
    assert db.decide_approval(a, False, "http") is False  # replay/troca de decisão
    assert db.get_approval(a)["status"] == "approved"
    exp = db.create_approval("CVE-2", "r", "y", "y", datetime.now(UTC) - timedelta(seconds=1))
    assert db.decide_approval(exp, True, "cli") is False
    assert db.decide_approval(999, True, "cli") is False
    assert [r["id"] for r in db.list_approvals("pending")] == [exp]


@pytest.fixture
def server(tmp_path):
    srv = ApprovalServer(tmp_path / "s.db", SECRET, "127.0.0.1", 0)
    srv.start()
    yield srv, tmp_path / "s.db"
    srv.stop()


def test_server_get_never_decides_and_post_is_one_shot(server):
    srv, path = server
    db = Database(path)
    exp = datetime.now(UTC) + timedelta(minutes=5)
    aid = db.create_approval("CVE-1", "repo<b>", "Bash: <script>x</script>", "Bash(x)", exp)
    ts = int(exp.timestamp())
    url = f"http://127.0.0.1:{srv.port}/approvals/"
    ok, no = make_token(SECRET, aid, "approve", ts), make_token(SECRET, aid, "deny", ts)
    with httpx.Client() as c:
        g = c.get(url + ok)  # preview de link (Slack/Chat) não pode decidir
        assert g.status_code == 200 and db.get_approval(aid)["status"] == "pending"
        assert "<script>" not in g.text and "&lt;script&gt;" in g.text
        assert g.headers["cache-control"] == "no-store" and g.headers["x-frame-options"] == "DENY"
        assert "default-src 'none'" in g.headers["content-security-policy"]
        assert c.get(url + "lixo").status_code == 404
        assert c.post(url + ok[:-1] + ("1" if ok[-1] == "0" else "0")).status_code == 404
        assert c.post(url + ok).status_code == 200
        assert db.get_approval(aid)["status"] == "approved"
        assert c.post(url + no).status_code == 410  # já decidido: não inverte
        assert c.post(url + ok).status_code == 410  # replay
        assert c.get(url + ok).status_code == 410
        assert c.get(f"http://127.0.0.1:{srv.port}/outro").status_code == 404
    old = make_token(SECRET, aid, "deny", int(time.time()) - 5)
    with httpx.Client() as c:
        assert c.post(url + old).status_code == 404


async def test_service_create_and_wait(tmp_path):
    path = tmp_path / "s.db"
    Database(path).close()
    cfg = ApprovalsConfig(timeout_minutes=30, public_base_url="https://agent.example.com/")
    svc = ApprovalService(path, SECRET, cfg, sleep=lambda s: _noop())
    info = svc.create(
        "CVE-1", "r", PermissionRequest(tool="Bash", action="Bash: x", rule="Bash(x)")
    )
    assert info.approve_url.startswith("https://agent.example.com/approvals/")
    assert f"cve-agent approve {info.id}" in info.cli_hint
    db = Database(path)
    tok = info.approve_url.rsplit("/", 1)[1]
    assert verify_token(SECRET, tok, time.time()) == (info.id, "approve")

    async def approve_on_poll(_):
        db.decide_approval(info.id, True, "http")

    svc.sleep = approve_on_poll
    assert await svc.wait(info.id) == "approved"
    # sem resposta → expira e fica negado
    info2 = svc.create("CVE-2", "r", PermissionRequest(tool="Bash", action="a", rule="r"))
    assert await svc.wait(info2.id, timeout_seconds=0) == "expired"
    assert db.decide_approval(info2.id, True, "cli") is False  # tarde demais
    # sem URL pública nem servidor: só o fallback de CLI
    bare = ApprovalService(path, SECRET, ApprovalsConfig())
    assert (
        bare.create("CVE-3", "r", PermissionRequest(tool="t", action="a", rule="r")).approve_url
        is None
    )


async def _noop():
    return None


def test_cli_approve_deny_list(tmp_path):
    db = Database(tmp_path / "home" / "state.db")
    fut = datetime.now(UTC) + timedelta(minutes=5)
    a, b = (db.create_approval("CVE-1", "r", "act", "rule", fut) for _ in range(2))
    r = CliRunner()
    assert "act" in r.invoke(app, ["approvals"]).output
    assert r.invoke(app, ["approve", str(a)]).exit_code == 0
    assert r.invoke(app, ["deny", str(b)]).exit_code == 0
    assert r.invoke(app, ["approve", str(a)]).exit_code == 1  # já decidido
    assert db.get_approval(a)["status"] == "approved" and db.get_approval(b)["status"] == "denied"
