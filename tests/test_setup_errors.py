"""T016/T017 — exceções sem segredos (D7, CA-8) e overlay de segredos/env explícito (D9, CA-9)."""

import errno
import os
import sqlite3
import subprocess
import traceback

import pytest
import yaml
from typer.testing import CliRunner

from cve_agent import setup_wizard as sw
from cve_agent.config import ConfigError
from cve_agent.main import app
from cve_agent.proc import ProcResult

runner = CliRunner()
_REAL_CHECK_PREREQS = sw.check_prereqs
SENTINEL = "SENTINELA-ERROS-24680"
WEBHOOK = f"https://hooks.test/{SENTINEL}"


def make_repo(tmp_path, name="repo"):
    repo = tmp_path / name
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    return repo


def _prereqs_ok():
    names = [
        "gh",
        "gh autenticado",
        "bwrap (sandbox)",
        "rg (opcional)",
        "claude",
        "gemini",
        "aider",
    ]
    return [sw.Check("git", True, True), *[sw.Check(n, True, False) for n in names]]


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for k in sw.ENV_ALLOWLIST:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: _prereqs_ok())


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


def _answers(repo, *extra):
    return (
        "\n".join(["claude", str(repo), "", "", "", "", "generic", WEBHOOK, "n", "n", *extra])
        + "\n"
    )


def _feed(monkeypatch, repo):
    """Alimenta typer.prompt/confirm (chamada direta de run_wizard, sem CliRunner)."""
    answers = iter(["claude", str(repo), "", "", "", "", "generic", WEBHOOK, "n", "n"])
    monkeypatch.setattr("typer.prompt", lambda text, default=None, **k: next(answers) or default)
    monkeypatch.setattr("typer.confirm", lambda *a, **k: next(answers) == "y")


def _chain(exc):
    seen = []
    while exc is not None and exc not in seen:
        seen.append(exc)
        yield exc
        yield from _chain(exc.__cause__)
        exc = exc.__context__


def assert_clean(exc, capsys=None):
    for e in _chain(exc):
        assert SENTINEL not in str(e) and SENTINEL not in repr(e), type(e).__name__
        assert all(SENTINEL not in str(a) for a in e.args)
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    assert SENTINEL not in tb
    if capsys is not None:
        out = capsys.readouterr()
        assert SENTINEL not in out.out and SENTINEL not in out.err


def _run(monkeypatch, home, repo):
    _feed(monkeypatch, repo)
    return sw.run_wizard(sw.SetupOptions(config_path=home / "config.yaml"))


# ───────────── T016: exceções e segredos ─────────────


def test_oserror_on_replace_becomes_fixed_message(tmp_path, home, monkeypatch, capsys):
    real = os.replace

    def boom(src, dst, **kw):
        raise OSError(errno.ENOSPC, f"sem espaço {SENTINEL}", WEBHOOK)

    monkeypatch.setattr(os, "replace", boom)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    monkeypatch.setattr(os, "replace", real)
    assert_clean(ei.value, capsys)
    assert ei.value.__cause__ is None and ei.value.__context__ is None
    assert "nada foi alterado" in str(ei.value)  # mensagem fixa do securefs (D6)


def test_unexpected_oserror_has_class_and_symbolic_errno_only(tmp_path, home, monkeypatch, capsys):
    def boom(*a, **k):
        raise OSError(errno.EACCES, f"negado {SENTINEL}")

    monkeypatch.setattr(sw, "_merge_env", boom)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    assert "/EACCES" in str(ei.value) and str(home) in str(ei.value)
    assert_clean(ei.value, capsys)


def test_configerror_with_invalid_yaml_does_not_leak(tmp_path, home, monkeypatch, capsys):
    home.mkdir(mode=0o700)
    (home / "config.yaml").write_text(f"a: [{SENTINEL}\n")
    repo = make_repo(tmp_path)
    monkeypatch.setattr("typer.confirm", lambda *a, **k: True)
    with pytest.raises(sw.SetupError) as ei:
        sw.run_wizard(
            sw.SetupOptions(config_path=home / "config.yaml", yes=True, repo=str(repo)),
        )
    assert_clean(ei.value, capsys)
    assert "config.yaml" in str(ei.value)


def test_configerror_from_load_is_converted(tmp_path, home, monkeypatch, capsys):
    def boom(*a, **k):
        raise ConfigError(f"YAML inválido: {SENTINEL}")

    monkeypatch.setattr(sw, "_read_base", boom)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        sw.run_wizard(sw.SetupOptions(config_path=home / "config.yaml", yes=True, repo=str(repo)))
    assert "ConfigError" in str(ei.value)
    assert_clean(ei.value, capsys)


def test_sqlite_error_is_converted_without_message(tmp_path, home, monkeypatch, capsys):
    def boom(path, **kwargs):  # aceita harden_parent (task 008, J2)
        raise sqlite3.OperationalError(f"disk I/O {SENTINEL}")

    monkeypatch.setattr(sw, "Database", boom)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    assert "OperationalError" in str(ei.value)
    assert_clean(ei.value, capsys)


def test_unexpected_exception_is_converted_to_fixed_message(tmp_path, home, monkeypatch, capsys):
    def boom(*a, **k):
        raise RuntimeError(f"inesperado {SENTINEL}")

    monkeypatch.setattr(sw, "_merge_env", boom)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    assert "RuntimeError" in str(ei.value)
    assert_clean(ei.value, capsys)


def test_unicode_error_is_converted(tmp_path, home, monkeypatch, capsys):
    def boom(*a, **k):
        raise UnicodeDecodeError("utf-8", SENTINEL.encode(), 0, 1, "invalid start byte")

    monkeypatch.setattr(sw, "_merge_env", boom)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    assert "UnicodeDecodeError" in str(ei.value)
    assert_clean(ei.value, capsys)


def test_yaml_error_is_converted(tmp_path, home, monkeypatch, capsys):
    def boom(*a, **k):
        raise yaml.YAMLError(f"mapping {SENTINEL}")

    monkeypatch.setattr(sw, "_merge_env", boom)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    assert_clean(ei.value, capsys)


def test_keyboard_interrupt_and_abort_are_not_converted(tmp_path, home, monkeypatch):
    import typer

    repo = make_repo(tmp_path)
    for exc in (KeyboardInterrupt(), typer.Abort(), typer.Exit(3)):

        def boom(*a, _e=exc, **k):
            raise _e

        monkeypatch.setattr("typer.prompt", boom)
        with pytest.raises(type(exc)):
            sw.run_wizard(sw.SetupOptions(config_path=home / "config.yaml", repo=str(repo)))


def test_validate_configerror_has_fixed_message():
    raw = {"notifications": {"webhooks": [{"type": "slack", "url": "${VAR_SENT_ZZ}"}]}}
    with pytest.raises(sw.SetupError) as ei:
        sw._validate(raw, {})
    assert "VAR_SENT_ZZ" not in str(ei.value) and "configuração gerada é inválida" in str(ei.value)
    assert ei.value.__cause__ is None


def test_cli_failure_output_and_traceback_have_no_sentinel_or_locals(tmp_path, home, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(f"inesperado {SENTINEL}")

    monkeypatch.setattr(sw, "_merge_env", boom)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_answers(repo))
    assert r.exit_code == 1
    assert SENTINEL not in r.output and "locals" not in r.output.lower()
    assert r.exc_info is not None
    tb = "".join(traceback.format_exception(*r.exc_info))
    assert SENTINEL not in tb
    assert "RuntimeError" in r.output  # só a classe, via mensagem fixa


def test_cli_unexpected_error_without_wizard_catch_does_not_show_locals(monkeypatch, tmp_path):
    """Defesa em profundidade: Typer sem `pretty_exceptions_show_locals` (SEC-007a)."""
    assert app.pretty_exceptions_show_locals is False
    assert app.pretty_exceptions_enable is False


# ───────────── T017: overlay e env explícito ─────────────


def _capture_runner(calls):
    def fake(argv, **kw):
        calls.append((list(argv), kw))
        if "get-url" in argv:
            return ProcResult(0, "https://github.com/org/repo\n", "")
        return ProcResult(1, "", "")

    return fake


def test_secret_goes_to_overlay_only_never_os_environ(monkeypatch):
    monkeypatch.setattr("typer.prompt", lambda *a, **k: SENTINEL)
    secrets: dict[str, str] = {}
    sw._secret("CUSTOM_WEBHOOK_URL", "x", sw.SetupOptions(config_path=None), secrets)  # type: ignore[arg-type]
    assert secrets == {"CUSTOM_WEBHOOK_URL": SENTINEL}
    assert SENTINEL not in os.environ.values()
    assert "CUSTOM_WEBHOOK_URL" not in os.environ


def test_wizard_never_puts_typed_secret_in_os_environ_nor_subprocess_env(
    tmp_path, home, monkeypatch
):
    seen_env: list[dict] = []
    real_run = sw.run_cmd

    def spy(argv, **kw):
        seen_env.append(dict(kw["env"]) if kw.get("env") is not None else {"<none>": ""})
        return real_run(argv, **kw)

    monkeypatch.setenv("ANTHROPIC_API_KEY", "outra-chave-allowlist")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-preservado")
    repo = make_repo(tmp_path)
    _feed(monkeypatch, repo)
    monkeypatch.setattr(sw, "run_cmd", spy)
    result = sw.run_wizard(
        sw.SetupOptions(config_path=home / "config.yaml"), run=spy, sender=lambda cfg, kind: None
    )
    assert result.secrets_saved == ["CUSTOM_WEBHOOK_URL"]
    assert "CUSTOM_WEBHOOK_URL" not in os.environ
    assert SENTINEL not in os.environ.values()
    assert f"'{WEBHOOK}'" in (home / ".env").read_text()
    assert seen_env and "<none>" not in seen_env[0]
    for env in seen_env:
        assert "ANTHROPIC_API_KEY" not in env and env["GITHUB_TOKEN"] == "ghp-preservado"
        assert SENTINEL not in env.values() and "CUSTOM_WEBHOOK_URL" not in env


def test_subprocess_env_excludes_allowlist_except_github_token(tmp_path, home, monkeypatch):
    for k in sw.ENV_ALLOWLIST:
        monkeypatch.setenv(k, f"valor-{k}")
    monkeypatch.setenv("PATH_MARKER", "mantido")
    calls: list = []
    run = _capture_runner(calls)
    with pytest.raises(sw.SetupError):
        sw.clone_repo(sw.RepoRef("github", owner="o", repo="r"), run)
    sw.detect_default_branch(tmp_path, run)
    _REAL_CHECK_PREREQS(which=lambda n: "/usr/bin/" + n, run=run)
    assert len(calls) >= 5
    for argv, kw in calls:
        env = kw["env"]
        assert env is not None, argv
        assert env["GITHUB_TOKEN"] == "valor-GITHUB_TOKEN"
        assert env["PATH_MARKER"] == "mantido"
        assert not (set(env) & (sw.ENV_ALLOWLIST - {"GITHUB_TOKEN"})), argv
        assert not any(v == f"valor-{k}" for k, v in env.items() if k != "GITHUB_TOKEN")


def test_subprocess_env_includes_origin_check(tmp_path, home, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", SENTINEL)
    (home / "repos" / "org-repo" / ".git").mkdir(parents=True)
    calls: list = []
    sw.clone_repo(sw.RepoRef("github", owner="org", repo="repo"), _capture_runner(calls))
    assert [c[0][3] for c in calls] == ["remote"]
    assert "NVD_API_KEY" not in calls[0][1]["env"]


def test_redact_masks_overlay_and_environ(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "valor-nvd-1234567")
    out = sw._redact(
        f"x {SENTINEL} y valor-nvd-1234567", {**os.environ, "CUSTOM_WEBHOOK_URL": SENTINEL}
    )
    assert SENTINEL not in out and "valor-nvd-1234567" not in out and "***" in out


def test_sender_receives_expanded_config_with_overlay_url(tmp_path, home, monkeypatch):
    got = {}

    def sender(cfg, kind):
        got["url"] = str(next(w for w in cfg.notifications.webhooks if w.type == "generic").url)
        return None

    repo = make_repo(tmp_path)
    answers = iter(["claude", str(repo), "", "", "", "", "generic", WEBHOOK, "y", "n"])
    monkeypatch.setattr("typer.prompt", lambda text, default=None, **k: next(answers) or default)
    monkeypatch.setattr("typer.confirm", lambda *a, **k: next(answers) == "y")
    sw.run_wizard(sw.SetupOptions(config_path=home / "config.yaml"), sender=sender)
    assert got["url"] == WEBHOOK
    assert "CUSTOM_WEBHOOK_URL" not in os.environ


def test_http_webhook_in_overlay_rejected_without_leaking(tmp_path, home, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    answers = iter(["claude", str(repo), "", "", "", "", "generic", f"http://x.test/{SENTINEL}"])
    monkeypatch.setattr("typer.prompt", lambda text, default=None, **k: next(answers) or default)
    with pytest.raises(sw.SetupError) as ei:
        sw.run_wizard(sw.SetupOptions(config_path=home / "config.yaml"))
    assert "https" in str(ei.value)
    assert_clean(ei.value, capsys)
    assert "CUSTOM_WEBHOOK_URL" not in os.environ


# ───────────── T027: CVE_AGENT_DEBUG e limpeza (I10/I12, SEC-032) ─────────────


def _boom_with_local(*a, **k):
    leaked_local = f"LOCAL-{SENTINEL}"  # noqa: F841
    raise RuntimeError(f"inesperado {SENTINEL}", WEBHOOK)


def test_debug_default_emits_nothing_extra(tmp_path, home, monkeypatch, capsys):
    monkeypatch.setattr(sw, "_merge_env", _boom_with_local)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    assert "setup_wizard.py:" not in capsys.readouterr().err
    assert_clean(ei.value)


@pytest.mark.parametrize("value", ["0", "true", "yes", "1 ", ""])
def test_debug_only_exact_one(tmp_path, home, monkeypatch, capsys, value):
    monkeypatch.setenv("CVE_AGENT_DEBUG", value)
    monkeypatch.setattr(sw, "_merge_env", _boom_with_local)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError):
        _run(monkeypatch, home, repo)
    assert "setup_wizard.py:" not in capsys.readouterr().err


def test_debug_one_emits_class_and_frames_without_sentinel(tmp_path, home, monkeypatch, capsys):
    monkeypatch.setenv("CVE_AGENT_DEBUG", "1")
    monkeypatch.setattr(sw, "_merge_env", _boom_with_local)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run(monkeypatch, home, repo)
    err = capsys.readouterr()
    assert "RuntimeError" in err.err and "_boom_with_local" in err.err
    assert "setup_wizard.py:" in err.err
    assert SENTINEL not in err.err and SENTINEL not in err.out and "LOCAL-" not in err.err
    assert ei.value.__context__ is None and ei.value.__cause__ is None
    assert_clean(ei.value)


def test_debug_trace_goes_through_redact_with_effective_env(tmp_path, home, monkeypatch, capsys):
    monkeypatch.setenv("CVE_AGENT_DEBUG", "1")
    monkeypatch.setattr(sw, "_merge_env", _boom_with_local)
    monkeypatch.setattr(sw, "safe_trace", lambda exc: f"trace com {WEBHOOK} no meio")
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError):
        _run(monkeypatch, home, repo)
    err = capsys.readouterr().err
    assert "trace com" in err and SENTINEL not in err


def test_debug_traceback_format_exception_real_has_no_sentinel(tmp_path, home, monkeypatch):
    monkeypatch.setenv("CVE_AGENT_DEBUG", "1")
    monkeypatch.setattr(sw, "_merge_env", _boom_with_local)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_answers(repo))
    assert r.exc_info is not None
    tb = "".join(traceback.format_exception(*r.exc_info))
    assert SENTINEL not in tb and SENTINEL not in r.output
    assert "RuntimeError" in r.output


def test_no_assert_statements_left_in_setup_wizard():
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(sw))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
