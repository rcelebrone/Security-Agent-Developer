import json
import os
import stat
import subprocess

import pytest
import yaml
from typer.testing import CliRunner

from cve_agent import setup_wizard as sw
from cve_agent.config import home_dir, load_config
from cve_agent.main import app
from cve_agent.proc import ProcResult

runner = CliRunner()
WEBHOOK = "https://chat.googleapis.com/v1/spaces/AAA/messages?key=KEYSECRET123&token=TOKSECRET456"


def make_repo(tmp_path, name="repo", branch="main"):
    repo = tmp_path / name
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", branch, str(repo)], check=True)
    return repo


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in sw.ENV_ALLOWLIST:
        monkeypatch.delenv(k, raising=False)


# ── helpers puros (T001) ──


def test_parse_repo_ref_variants(tmp_path):
    for t in (
        "https://github.com/org/repo",
        "https://github.com/org/repo.git",
        "git@github.com:org/repo.git",
        "org/repo",
    ):
        r = sw.parse_repo_ref(t)
        assert (r.kind, r.owner, r.repo) == ("github", "org", "repo")
    local = make_repo(tmp_path)
    assert sw.parse_repo_ref(str(local)).kind == "local"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "https://evil.com/org/repo",
        "-x/repo",
        "org/../repo",
        "../..",
        "https://github.com/a/b/c",
    ],
)
def test_parse_repo_ref_rejects(bad):
    with pytest.raises(sw.SetupError):
        sw.parse_repo_ref(bad)


def test_parse_repo_ref_non_git_dir(tmp_path):
    with pytest.raises(sw.SetupError, match="não é um repositório git"):
        sw.parse_repo_ref(str(tmp_path))


def test_detect_test_command(tmp_path):
    assert sw.detect_test_command(tmp_path) is None
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"test": "jest"}}))
    assert sw.detect_test_command(tmp_path) == "npm test"
    (tmp_path / "yarn.lock").write_text("")
    assert sw.detect_test_command(tmp_path) == "yarn test"
    (tmp_path / "package.json").write_text("{quebrado")
    assert sw.detect_test_command(tmp_path) is None
    d = tmp_path / "go"
    d.mkdir()
    (d / "go.mod").write_text("module x")
    assert sw.detect_test_command(d) == "go test ./..."
    p = tmp_path / "py"
    p.mkdir()
    (p / "pyproject.toml").write_text("")
    assert sw.detect_test_command(p) == "pytest"


def test_detect_default_branch(tmp_path):
    repo = make_repo(tmp_path, branch="production")
    assert sw.detect_default_branch(repo) == "production"
    fake = lambda argv, **kw: ProcResult(0, "origin/develop\n", "")  # noqa: E731
    assert sw.detect_default_branch(repo, fake) == "develop"
    nope = lambda argv, **kw: ProcResult(1, "", "x")  # noqa: E731
    assert sw.detect_default_branch(repo, nope) == "main"


def test_check_prereqs_reports_missing():
    checks = sw.check_prereqs(which=lambda n: None, run=lambda a, **k: ProcResult(1, "", ""))
    by = {c.name: c for c in checks}
    assert not by["git"].ok and by["git"].required
    assert not by["gh autenticado"].ok and "gh auth login" in by["gh autenticado"].hint


def test_clone_repo_uses_argv_and_reuses(tmp_path):
    calls = []

    def fake(argv, **kw):
        if "get-url" in argv:  # reutilização só com o mesmo `origin` (ADR 001 D8c)
            return ProcResult(0, "https://github.com/org/repo.git\n", "")
        calls.append(list(argv))
        (home_dir() / "repos" / "org-repo" / ".git").mkdir(parents=True)
        return ProcResult(0, "", "")

    ref = sw.RepoRef("github", owner="org", repo="repo")
    dest = sw.clone_repo(ref, fake)
    assert calls == [["gh", "repo", "clone", "org/repo", str(dest)]]
    assert sw.clone_repo(ref, fake) == dest and len(calls) == 1  # reutiliza


def test_clone_repo_falls_back_to_git_then_errors():
    seen = []

    def fail(argv, **kw):
        seen.append(argv[0])
        return ProcResult(1, "", "boom")

    with pytest.raises(sw.SetupError, match="gh auth login"):
        sw.clone_repo(sw.RepoRef("github", owner="o", repo="r"), fail)
    assert seen == ["gh", "git"]


# ── .env seguro (T002) ──


def test_write_env_file_permissions_and_merge(tmp_path):
    p = tmp_path / "h" / ".env"
    sw.write_env_file({"GITHUB_TOKEN": "ghp_aaaaaaaa"}, p)
    sw.write_env_file({"CUSTOM_WEBHOOK_URL": "https://x.test/h"}, p)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE(p.parent.stat().st_mode) == 0o700
    env: dict[str, str] = {}
    sw.load_env_file(p, env)
    assert env == {"GITHUB_TOKEN": "ghp_aaaaaaaa", "CUSTOM_WEBHOOK_URL": "https://x.test/h"}
    assert not list(p.parent.glob(".env.*"))  # sem tmp sobrando


@pytest.mark.parametrize("bad", ["a\nPATH=/evil", "a\rb", "a'b", "", "x\x00y"])
def test_write_env_file_rejects_injection(tmp_path, bad):
    with pytest.raises(sw.SetupError):
        sw.write_env_file({"GITHUB_TOKEN": bad}, tmp_path / ".env")
    assert not (tmp_path / ".env").exists()


def test_write_env_file_rejects_unknown_key(tmp_path):
    with pytest.raises(sw.SetupError, match="não permitida"):
        sw.write_env_file({"LD_PRELOAD": "/x.so"}, tmp_path / ".env")


def test_load_env_file_allowlist_and_no_override(tmp_path):
    p = tmp_path / ".env"
    p.write_text("PATH='/evil'\nLD_PRELOAD='/x.so'\nGITHUB_TOKEN='novo'\nNVD_API_KEY='nvd'\n")
    p.chmod(0o600)
    env = {"GITHUB_TOKEN": "ja-exportado"}
    loaded = sw.load_env_file(p, env)
    assert loaded == ["NVD_API_KEY"]
    assert env == {"GITHUB_TOKEN": "ja-exportado", "NVD_API_KEY": "nvd"}
    assert sw.load_env_file(tmp_path / "nao-existe", {}) == []


# ── wizard / CLI (T003, T004) ──


def test_setup_yes_notify_only_defaults(tmp_path, monkeypatch):
    repo = make_repo(tmp_path, branch="production")
    (repo / "package.json").write_text(json.dumps({"scripts": {"test": "jest"}}))
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo), "--name", "api"])
    assert r.exit_code == 0, r.output
    cfg = load_config()
    rc = cfg.repositories[0]
    assert (rc.name, rc.base_branch, rc.policy, rc.test_command) == (
        "api",
        "production",
        "notify_only",
        "npm test",
    )
    assert cfg.ai_agent.driver == "cli" and cfg.ai_agent.cli_tool == "claude"
    assert runner.invoke(app, ["status"]).exit_code == 0


def _ok():
    names = [
        "gh",
        "gh autenticado",
        "bwrap (sandbox)",
        "rg (opcional)",
        "claude",
        "gemini",
        "aider",
    ]
    return [sw.Check(n, True, False) for n in names]


def test_setup_webhook_secret_only_in_env_file(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    sent = []
    monkeypatch.setattr(sw, "_send_test", lambda cfg, kind: sent.append(kind) or None)
    # ordem: IA, repo, nome, branch, testes, política, notificação, URL (oculta), enviar teste, scan
    answers = (
        "\n".join(["claude", str(repo), "", "", "", "", "google_chat", WEBHOOK, "y", "n"]) + "\n"
    )
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 0, r.output
    assert "KEYSECRET123" not in r.output and "TOKSECRET456" not in r.output
    cfg_text = (home_dir() / "config.yaml").read_text()
    assert "KEYSECRET123" not in cfg_text and "${GOOGLE_CHAT_WEBHOOK_URL}" in cfg_text
    env = home_dir() / ".env"
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    assert WEBHOOK in env.read_text()
    assert sent == ["google_chat"]
    # CLI seguinte carrega o .env automaticamente (CA-6) e valida a config
    monkeypatch.delenv("GOOGLE_CHAT_WEBHOOK_URL", raising=False)
    assert runner.invoke(app, ["status"]).exit_code == 0
    assert os.environ["GOOGLE_CHAT_WEBHOOK_URL"] == WEBHOOK


def test_setup_rejects_http_webhook(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    answers = "\n".join(["claude", str(repo), "", "", "", "", "slack", "http://evil.test/x"]) + "\n"
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 1 and "https" in r.output
    assert not (home_dir() / "config.yaml").exists() and not (home_dir() / ".env").exists()


def test_setup_failed_test_message_then_decline_saves_nothing(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    monkeypatch.setattr(sw, "_send_test", lambda cfg, kind: "google_chat: HTTP 401")
    answers = "\n".join(["claude", str(repo), "", "", "", "", "generic", WEBHOOK, "y", "n"]) + "\n"
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 1 and "HTTP 401" in r.output
    assert not (home_dir() / ".env").exists() and not (home_dir() / "config.yaml").exists()


def test_setup_no_bwrap_requires_consent(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    checks = [sw.Check("git", True, True)] + [
        sw.Check(c.name, c.name != "bwrap (sandbox)", False) for c in _ok()
    ]
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: checks)
    answers = "\n".join(["claude", "n"]) + "\n"
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 1 and "bubblewrap" in r.output
    # consentindo: sandbox none, nunca silencioso
    answers = "\n".join(["claude", "y", str(repo), "", "", "", "", "none", "n"]) + "\n"
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 0, r.output
    assert load_config().ai_agent.sandbox == "none"


def test_setup_idempotent_does_not_overwrite_without_consent(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    args = ["setup", "--yes", "--repo", str(repo), "--name", "a"]
    assert runner.invoke(app, args).exit_code == 0
    before = (home_dir() / "config.yaml").read_text()
    # --yes: repo existente NÃO é substituído (default False) e config não muda
    assert runner.invoke(app, [*args, "--policy", "auto_pr"]).exit_code == 0
    assert (home_dir() / "config.yaml").read_text() == before
    assert len(yaml.safe_load(before)["repositories"]) == 1


def test_setup_auto_pr_needs_confirmation(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    answers = "\n".join(["claude", str(repo), "", "", "", "auto_pr", "n", "none", "n"]) + "\n"
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 0, r.output
    assert load_config().repositories[0].policy == "notify_only"


def test_setup_yes_requires_secret_in_env(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo), "--notify", "generic"])
    assert r.exit_code == 1 and "CUSTOM_WEBHOOK_URL" in r.output
    monkeypatch.setenv("CUSTOM_WEBHOOK_URL", "https://hooks.test/abc")
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo), "--notify", "generic"])
    assert r.exit_code == 0, r.output
    assert "${CUSTOM_WEBHOOK_URL}" in (home_dir() / "config.yaml").read_text()


def test_setup_gemini_requires_unrestricted_consent(tmp_path, monkeypatch):
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    r = runner.invoke(app, ["setup"], input="gemini\nn\n")
    assert r.exit_code == 1 and "allowlist" in r.output


def test_setup_api_driver_stores_key_in_env_only(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    answers = (
        "\n".join(
            [
                "api",
                "anthropic",
                "",
                "sk-ant-SECRETKEY12345",
                str(repo),
                "",
                "",
                "",
                "",
                "none",
                "n",
            ]
        )
        + "\n"
    )
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 0, r.output
    assert "sk-ant-SECRETKEY12345" not in r.output
    assert "sk-ant-SECRETKEY12345" not in (home_dir() / "config.yaml").read_text()
    assert "ANTHROPIC_API_KEY='sk-ant-SECRETKEY12345'" in (home_dir() / ".env").read_text()
    assert load_config().ai_agent.driver == "api"


def test_setup_invalid_ai_and_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    assert runner.invoke(app, ["setup", "--yes", "--ai", "foo"]).exit_code == 1
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo), "--policy", "x"])
    assert r.exit_code == 1


def test_setup_git_missing_aborts(monkeypatch):
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", False, True, "instale")])
    r = runner.invoke(app, ["setup", "--yes"])
    assert r.exit_code == 1 and "git é obrigatório" in r.output


# ── devolução consolidada (iteração 1) ──


def test_parse_repo_ref_short_strips_dot_git():
    r = sw.parse_repo_ref("org/repo.git")
    assert (r.owner, r.repo) == ("org", "repo")
    assert sw.parse_repo_ref("https://github.com/org/repo.git/").repo == "repo"


def test_load_env_file_ignores_insecure_mode_owner_and_symlink(tmp_path, capsys):
    p = tmp_path / ".env"
    p.write_text("GITHUB_TOKEN='x'\n")
    p.chmod(0o644)
    env: dict[str, str] = {}
    assert sw.load_env_file(p, env) == [] and env == {}
    err = capsys.readouterr().err
    assert "chmod 600" in err and "'x'" not in err
    p.chmod(0o600)
    link = tmp_path / "link.env"
    link.symlink_to(p)
    assert sw.load_env_file(link, env) == []
    assert sw.load_env_file(p, env) == ["GITHUB_TOKEN"]


def test_setup_error_message_is_redacted(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    monkeypatch.setenv("CUSTOM_WEBHOOK_URL", "https://hooks.test/SEGREDO-SENTINELA-12345")
    monkeypatch.setattr(
        sw,
        "_send_test",
        lambda cfg, kind: "falha em https://hooks.test/SEGREDO-SENTINELA-12345 [x]",
    )
    answers = "\n".join(["claude", str(repo), "", "", "", "", "generic", "y", "y", "n"]) + "\n"
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 1
    assert "SEGREDO-SENTINELA-12345" not in r.output and "***" in r.output


def test_validate_error_has_no_input_value(monkeypatch):
    monkeypatch.setenv("GOOGLE_CHAT_WEBHOOK_URL", "https://x.test/SEGREDO-SENTINELA-999")
    raw = {
        "daemon": {"poll_interval_minutes": 0},
        "notifications": {
            "webhooks": [
                {"type": "google_chat", "url": "${GOOGLE_CHAT_WEBHOOK_URL}", "enabled": True}
            ]
        },
    }
    with pytest.raises(sw.SetupError) as ei:
        sw._validate(raw)
    assert "SEGREDO-SENTINELA-999" not in str(ei.value) and "poll_interval_minutes" in str(ei.value)


def test_setup_switching_driver_resets_relaxations(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    first = "\n".join(["gemini", "y", str(repo), "", "", "", "", "none", "n"]) + "\n"
    assert runner.invoke(app, ["setup"], input=first).exit_code == 0
    assert load_config().ai_agent.allow_unrestricted_cli is True
    second = (
        "\n".join(["y", "claude", "n", "n"]) + "\n"
    )  # atualizar? sim · claude · repo existe: não substituir
    second = "\n".join(["y", "claude", str(repo), "", "", "", "", "n", "none", "n"]) + "\n"
    r = runner.invoke(app, ["setup"], input=second)
    assert r.exit_code == 0, r.output
    ai = load_config().ai_agent
    assert (ai.driver, ai.cli_tool, ai.allow_unrestricted_cli) == ("cli", "claude", False)


def test_setup_can_replace_existing_secret(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    monkeypatch.setenv("CUSTOM_WEBHOOK_URL", "https://velho.test/a")
    monkeypatch.setattr(sw, "_send_test", lambda cfg, kind: None)
    answers = (
        "\n".join(
            ["claude", str(repo), "", "", "", "", "generic", "n", "https://novo.test/b", "n", "n"]
        )
        + "\n"
    )
    r = runner.invoke(app, ["setup"], input=answers)
    assert r.exit_code == 0, r.output
    assert "https://novo.test/b" in (home_dir() / ".env").read_text()


def test_setup_rejects_unsafe_branch(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    r = runner.invoke(
        app, ["setup", "--yes", "--repo", str(repo), "--base-branch", "--upload-pack=x"]
    )
    assert r.exit_code == 1 and "branch inválido" in r.output


def test_send_test_targets_only_requested_kind():
    import httpx

    from cve_agent.config import Config

    hits: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        hits.append(req.url.host)
        return httpx.Response(200)

    cfg = Config.model_validate(
        {
            "notifications": {
                "webhooks": [
                    {"type": "google_chat", "url": "https://chat.test/a"},
                    {"type": "slack", "url": "https://slack.test/b"},
                ]
            }
        }
    )
    real = httpx.AsyncClient
    orig = sw.httpx.AsyncClient
    sw.httpx.AsyncClient = lambda *a, **k: real(transport=httpx.MockTransport(handler))  # type: ignore[assignment,misc]
    try:
        assert sw._send_test(cfg, "slack") is None
    finally:
        sw.httpx.AsyncClient = orig  # type: ignore[misc]
    assert hits == ["slack.test"]


def test_load_env_file_special_files_do_not_hang_or_crash(tmp_path):
    import signal

    fifo = tmp_path / "fifo.env"
    os.mkfifo(fifo)
    d = tmp_path / "dir.env"
    d.mkdir()
    signal.signal(signal.SIGALRM, lambda *a: (_ for _ in ()).throw(TimeoutError("travou")))
    signal.alarm(5)
    try:
        assert sw.load_env_file(fifo, {}) == []
        assert sw.load_env_file(d, {}) == []
    finally:
        signal.alarm(0)


def test_load_env_file_closes_fd(tmp_path):
    p = tmp_path / ".env"
    p.write_text("GITHUB_TOKEN='x'\n")
    p.chmod(0o600)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        sw.load_env_file(p, {})
        sw.load_env_file(tmp_path, {})
    assert len(os.listdir("/proc/self/fd")) <= before


# ── T026: "criado por mim" e aviso de backups (I7/E4, SEC-028/029) ──

import re as _re  # noqa: E402

_BAK = ".cve-agent-rollback-0123456789abcdef"


def _wizard_run(tmp_path, monkeypatch, home, *, secret=True):
    repo = make_repo(tmp_path)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: [sw.Check("git", True, True), *_ok()])
    items = ["claude", str(repo), "", "", "", ""]
    items += ["generic", WEBHOOK, "n", "n"] if secret else ["none", "n"]
    answers = iter(items)
    monkeypatch.setattr("typer.prompt", lambda text, default=None, **k: next(answers) or default)
    monkeypatch.setattr("typer.confirm", lambda *a, **k: next(answers) == "y")
    return sw.run_wizard(sw.SetupOptions(config_path=home / "config.yaml"))


def _fail_second_replace(monkeypatch, hook=None):
    real = os.replace
    calls = []

    def fake(src, dst, **kw):
        calls.append(dst)
        if len(calls) == 2:
            if hook:
                hook()
            raise OSError(5, "boom")
        return real(src, dst, **kw)

    monkeypatch.setattr(os, "replace", fake)


def test_failed_commit_removes_state_db_it_created(tmp_path, monkeypatch):
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    _fail_second_replace(monkeypatch)
    with pytest.raises(sw.SetupError):
        _wizard_run(tmp_path, monkeypatch, home)
    assert os.listdir(home) == []  # sem state.db/.env/config.yaml/tmp/backup


def test_failed_commit_without_secrets_removes_created_state_db(tmp_path, monkeypatch):
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))

    def boom(*a, **k):
        raise OSError(5, "boom")

    monkeypatch.setattr(sw.securefs, "write_atomic", boom)
    with pytest.raises(sw.SetupError):
        _wizard_run(tmp_path, monkeypatch, home, secret=False)
    assert "state.db" not in os.listdir(home)


def test_failed_commit_keeps_preexisting_state_db(tmp_path, monkeypatch):
    import sqlite3

    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    con = sqlite3.connect(home / "state.db")
    con.execute("create table t(x)")
    con.commit()
    con.close()
    (home / "state.db").chmod(0o600)
    ino = (home / "state.db").stat().st_ino
    _fail_second_replace(monkeypatch)
    with pytest.raises(sw.SetupError):
        _wizard_run(tmp_path, monkeypatch, home)
    assert (home / "state.db").stat().st_ino == ino


def test_failed_commit_keeps_state_db_with_swapped_inode(tmp_path, monkeypatch):
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))

    def swap():
        os.unlink(home / "state.db")
        (home / "state.db").write_text("alheio")

    _fail_second_replace(monkeypatch, swap)
    with pytest.raises(sw.SetupError):
        _wizard_run(tmp_path, monkeypatch, home)
    assert (home / "state.db").read_text() == "alheio"


def test_rollback_backup_warning_at_start_is_escaped_and_validated(tmp_path, monkeypatch, capsys):
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    (home / _BAK).write_text("x")
    evil = ".cve-agent-rollback-\x1b[31m[bold]PWN\x1b[0m"
    (home / evil).write_text("x")
    _wizard_run(tmp_path, monkeypatch, home, secret=False)
    out = capsys.readouterr().out
    flat = _re.sub(r"\s+", "", out)
    assert _BAK in flat
    assert "PWN" not in out and "\x1b" not in out
    assert out.index("aviso") < out.index("2/5")


# ── T028: write_env_file (API pública estável) e check_state_files do securefs (I13) ──


def test_write_env_file_characterization(tmp_path):
    p = tmp_path / "h" / ".env"
    out = sw.write_env_file({"NVD_API_KEY": "n1", "GITHUB_TOKEN": "g1"}, p)
    assert out == p
    assert p.read_bytes() == b"GITHUB_TOKEN='g1'\nNVD_API_KEY='n1'\n"  # ordenado, aspas simples
    sw.write_env_file({"GITHUB_TOKEN": "g2"}, p)  # mescla preservando o restante
    assert p.read_bytes() == b"GITHUB_TOKEN='g2'\nNVD_API_KEY='n1'\n"
    assert (
        stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(p.parent.stat().st_mode) == 0o700
    )


def test_write_env_file_documents_stable_public_api():
    assert "API pública estável" in (sw.write_env_file.__doc__ or "")
    assert "sem uso em produção" in (sw.write_env_file.__doc__ or "")


def test_wizard_uses_securefs_check_state_files(tmp_path):
    assert not hasattr(sw, "_check_state_files")
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    (home / "state.db").symlink_to(tmp_path / "alvo")
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(sw.SetupError, match="state.db"):
            sw._check_state(fd)
    finally:
        os.close(fd)


# ---------------------------------------------------------------- P3 (SEC-043)
def test_legacy_invalid_value_hint_names_key_and_how_to_fix(tmp_path):
    h = tmp_path / "h"
    h.mkdir(mode=0o700)
    p = h / ".env"
    p.write_text("GITHUB_TOKEN='a'b'\n")
    p.chmod(0o600)
    with pytest.raises(sw.SetupError) as ei:
        sw.write_env_file({"NVD_API_KEY": "novo"}, p)
    msg = str(ei.value)
    assert "remova ou corrija a linha GITHUB_TOKEN" in msg and "a'b" not in msg


def test_new_invalid_value_keeps_original_message():
    with pytest.raises(sw.SetupError) as ei:
        sw.write_env_file({"GITHUB_TOKEN": "a'b"})
    assert "remova" not in str(ei.value) and "GITHUB_TOKEN" in str(ei.value)
