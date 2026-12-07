import subprocess

import pytest
from typer.testing import CliRunner

from cve_agent.main import app

runner = CliRunner()


def git_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    return repo


def test_init_creates_config_and_db(tmp_path):
    r = runner.invoke(app, ["init"])
    assert r.exit_code == 0
    assert (tmp_path / "home" / "config.yaml").exists()
    assert (tmp_path / "home" / "state.db").exists()
    assert "já existe" in runner.invoke(app, ["init"]).output


def test_add_repo_and_status(tmp_path):
    runner.invoke(app, ["init"])
    repo = git_repo(tmp_path)
    r = runner.invoke(
        app, ["add-repo", "--name", "novo", "--path", str(repo), "--test-command", "pytest"]
    )
    assert r.exit_code == 0, r.output
    dup = runner.invoke(app, ["add-repo", "--name", "novo", "--path", str(repo)])
    assert dup.exit_code == 1
    assert "já existe" in dup.output
    s = runner.invoke(app, ["status"])
    assert s.exit_code == 0, s.output
    assert "repositórios: 1" in s.output


def test_add_repo_rejects_non_git(tmp_path):
    runner.invoke(app, ["init"])
    r = runner.invoke(app, ["add-repo", "--name", "x", "--path", str(tmp_path)])
    assert r.exit_code == 1


def test_add_repo_rejects_bad_policy(tmp_path):
    runner.invoke(app, ["init"])
    r = runner.invoke(
        app, ["add-repo", "--name", "x", "--path", str(git_repo(tmp_path)), "--policy", "yolo"]
    )
    assert r.exit_code == 1


def test_status_without_init_fails_cleanly():
    r = runner.invoke(app, ["status"])
    assert r.exit_code == 1
    assert "init" in r.output


def test_example_config_is_valid_and_has_no_placeholder_repo(tmp_path):
    from cve_agent.config import load_config

    runner.invoke(app, ["init"])
    cfg = load_config(tmp_path / "home" / "config.yaml", env={})
    assert cfg.repositories == [] and cfg.approvals.timeout_minutes == 30
    assert cfg.ai_agent.api_provider == "anthropic" and len(cfg.sources) == 4


# --- T019: build_runtime libera o http em qualquer exceção (SEC-038) ---------------------------
def _runtime_cfg():
    from cve_agent.config import Config

    return Config.model_validate(
        {"ai_agent": {"driver": "api", "sandbox": "none"}, "approvals": {"listen_port": 0}}
    )


def _track_clients(monkeypatch):
    import httpx

    from cve_agent import runtime

    made = []
    real = httpx.AsyncClient

    def factory(*a, **k):
        c = real(*a, **k)
        made.append(c)
        return c

    monkeypatch.setattr(runtime.httpx, "AsyncClient", factory)
    return made


def test_runtime_invalid_key_closes_http_without_resource_warning(tmp_path, monkeypatch):
    import gc
    import warnings

    from cve_agent.runtime import build_runtime
    from cve_agent.securefs import KeyFileError

    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    key = home / "approval.key"
    key.write_text("curta")
    key.chmod(0o600)
    made = _track_clients(monkeypatch)
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        with pytest.raises(KeyFileError):
            build_runtime(_runtime_cfg(), tmp_path / "s.db")
        gc.collect()
    assert len(made) == 1 and made[0].is_closed
    assert not [x for x in w if issubclass(x.category, ResourceWarning)]


def test_runtime_any_exception_closes_http_and_stops_server(tmp_path, monkeypatch):
    from cve_agent import runtime

    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    made = _track_clients(monkeypatch)
    stopped = []
    real_stop = runtime.ApprovalServer.stop
    monkeypatch.setattr(
        runtime.ApprovalServer, "stop", lambda self: (stopped.append(1), real_stop(self))
    )

    def boom(*a, **k):
        raise RuntimeError("inesperado")

    monkeypatch.setattr(runtime, "Orchestrator", boom)
    with pytest.raises(RuntimeError):
        runtime.build_runtime(_runtime_cfg(), tmp_path / "s.db")
    assert made[0].is_closed and stopped == [1]


def test_runtime_success_keeps_http_open(tmp_path, monkeypatch):
    import asyncio

    from cve_agent.runtime import build_runtime

    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    made = _track_clients(monkeypatch)
    rt = build_runtime(_runtime_cfg(), tmp_path / "s.db")
    assert not made[0].is_closed
    asyncio.run(rt.aclose())


# --- T020: main.py endurecido (SEC-038, SEC-039, A16) ------------------------------------------
def test_fail_escapes_rich_markup():
    import io

    from rich.console import Console

    from cve_agent import main
    from cve_agent.main import _fail

    buf = io.StringIO()
    main.err = Console(file=buf, force_terminal=False, width=200)
    try:
        _fail("caminho [bold]x[/x] [/red]")
    finally:
        main.err = Console(stderr=True)
    assert "[bold]x[/x] [/red]" in buf.getvalue()


def test_home_with_markup_gives_clean_error_exit_1(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_AGENT_HOME", str(tmp_path / "[bold]h[/x]"))
    r = runner.invoke(app, ["status"])
    assert r.exit_code == 1
    assert "Traceback" not in r.output and not isinstance(r.exception, (KeyError, ValueError))
    assert isinstance(r.exception, SystemExit) or r.exception is None


def test_init_with_markup_home_is_clean(tmp_path, monkeypatch):
    h = tmp_path / "[bold]h[/x]"
    monkeypatch.setenv("CVE_AGENT_HOME", str(h))
    r = runner.invoke(app, ["init"])
    assert r.exit_code == 0, r.output
    assert (h / "config.yaml").exists()


def test_init_config_is_0600_with_umask_zero(tmp_path):
    import os
    import stat

    old = os.umask(0)
    try:
        r = runner.invoke(app, ["init"])
    finally:
        os.umask(old)
    assert r.exit_code == 0, r.output
    assert stat.S_IMODE((tmp_path / "home" / "config.yaml").stat().st_mode) == 0o600
    assert not [p for p in (tmp_path / "home").iterdir() if p.name.startswith(".cve-agent-tmp-")]


def test_init_force_refuses_symlinked_config_and_target_untouched(tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    target = tmp_path / "dotfiles.yaml"
    target.write_text("original")
    (home / "config.yaml").symlink_to(target)
    for args in (["init", "--force"], ["init"]):
        r = runner.invoke(app, args)
        assert r.exit_code == 1
        assert "caminho real" in r.output
        assert target.read_text() == "original"
        assert (home / "config.yaml").is_symlink()


def test_init_force_overwrites_regular_config(tmp_path):
    runner.invoke(app, ["init"])
    cfg = tmp_path / "home" / "config.yaml"
    cfg.write_text("lixo")
    assert runner.invoke(app, ["init", "--force"]).exit_code == 0
    assert cfg.read_text() != "lixo"


def test_add_repo_refuses_symlinked_config(tmp_path):
    runner.invoke(app, ["init"])
    cfg = tmp_path / "home" / "config.yaml"
    target = tmp_path / "real.yaml"
    target.write_text(cfg.read_text())
    cfg.unlink()
    cfg.symlink_to(target)
    before = target.read_text()
    r = runner.invoke(app, ["add-repo", "--name", "n", "--path", str(git_repo(tmp_path))])
    assert r.exit_code == 1 and "caminho real" in r.output
    assert target.read_text() == before


def test_add_repo_writes_atomically_0600(tmp_path):
    import os
    import stat

    runner.invoke(app, ["init"])
    old = os.umask(0)
    try:
        r = runner.invoke(app, ["add-repo", "--name", "n", "--path", str(git_repo(tmp_path))])
    finally:
        os.umask(old)
    assert r.exit_code == 0, r.output
    cfg = tmp_path / "home" / "config.yaml"
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o600 and "name: n" in cfg.read_text()


def test_secure_fs_error_is_caught_in_run_and_load_raw(tmp_path, monkeypatch):
    from cve_agent import main
    from cve_agent.securefs import SecureFsError

    def boom(*a, **k):
        raise SecureFsError("falha [x] fixa")

    monkeypatch.setattr(main, "build_runtime", boom)
    runner.invoke(app, ["init"])
    r = runner.invoke(app, ["scan-now"])
    assert r.exit_code == 1 and "falha [x] fixa" in r.output and "Traceback" not in r.output

    monkeypatch.setattr(main, "load_raw", boom)
    r = runner.invoke(app, ["add-repo", "--name", "n", "--path", str(git_repo(tmp_path))])
    assert r.exit_code == 1 and "falha [x] fixa" in r.output
