"""T012 — loader de runtime alinhado ao setup (ADR 001 D3/D4; SEC-004, SEC-008, CA-4)."""

import os
import stat

import pytest

from cve_agent import setup_wizard as sw

SENTINEL = "SENTINELA-LOADER-98765"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in sw.ENV_ALLOWLIST:
        monkeypatch.delenv(k, raising=False)


def _env_file(directory, text=None, raw=None, mode=0o600):
    p = directory / ".env"
    if raw is not None:
        p.write_bytes(raw)
    else:
        p.write_text(text if text is not None else f"GITHUB_TOKEN='{SENTINEL}'\n")
    p.chmod(mode)
    return p


def test_home_symlink_ignores_env_with_fixed_warning(tmp_path, monkeypatch, capsys):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    _env_file(real)
    link = tmp_path / "link"
    link.symlink_to(real)
    monkeypatch.setenv("CVE_AGENT_HOME", str(link))
    env: dict[str, str] = {}
    assert sw.load_env_file(None, env) == []
    assert env == {}
    err = capsys.readouterr().err
    assert "ignorado (link simbólico ou dono inesperado)" in err
    assert str(link) in err
    assert SENTINEL not in err


def test_home_missing_is_silent(tmp_path, capsys):
    assert sw.load_env_file(None, {}) == []
    assert capsys.readouterr().err == ""


def test_default_path_reads_home_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    _env_file(home, "NVD_API_KEY='abc'\n")
    env: dict[str, str] = {}
    assert sw.load_env_file(None, env) == ["NVD_API_KEY"]
    assert env == {"NVD_API_KEY": "abc"}


@pytest.mark.parametrize("raw", [b"\xff\xfe", b"GITHUB_TOKEN='\x80\x81'\n"])
def test_non_utf8_env_is_ignored_with_warning_without_content(tmp_path, capsys, raw):
    p = _env_file(tmp_path, raw=raw)
    env: dict[str, str] = {}
    assert sw.load_env_file(p, env) == []
    assert env == {}
    err = capsys.readouterr().err
    assert str(p) in err
    assert "\\xff" not in err and "\\x80" not in err
    assert "utf-8" not in err and "codec" not in err and "decode" not in err


def test_env_over_64kib_is_ignored(tmp_path, capsys):
    p = _env_file(tmp_path, "GITHUB_TOKEN='x'\n" + "A=" + "b" * 70000 + "\n")
    env: dict[str, str] = {}
    assert sw.load_env_file(p, env) == []
    assert env == {}
    err = capsys.readouterr().err
    assert "ignorado" in err and "bbbb" not in err


def test_chmod_hint_is_shell_quoted_and_escaped(tmp_path, capsys):
    d = tmp_path / "a b;rm -rf"
    d.mkdir(mode=0o700)
    p = _env_file(d, mode=0o644)
    assert sw.load_env_file(p, {}) == []
    err = capsys.readouterr().err
    assert f"chmod 600 '{p}'" in err
    assert SENTINEL not in err


def test_control_chars_in_path_are_escaped_in_warning(tmp_path, capsys):
    d = tmp_path / "x\ny"
    d.mkdir(mode=0o700)
    p = _env_file(d, mode=0o644)
    sw.load_env_file(p, {})
    err = capsys.readouterr().err
    assert "\\n" in err and err.count("\n") == 1


def test_loader_does_not_change_home_mode(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    home.chmod(0o755)
    _env_file(home)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    env: dict[str, str] = {}
    assert sw.load_env_file(None, env) == ["GITHUB_TOKEN"]
    assert stat.S_IMODE(home.stat().st_mode) == 0o755
    assert "permissões do home corrigidas" not in capsys.readouterr().err


def test_loader_foreign_owner_home_is_ignored(tmp_path, monkeypatch, capsys):
    _env_file(tmp_path)
    real_getuid = os.getuid
    monkeypatch.setattr(os, "getuid", lambda: real_getuid() + 1)
    assert sw.load_env_file(tmp_path / ".env", {}) == []
    assert "ignorado (link simbólico ou dono inesperado)" in capsys.readouterr().err


def test_loader_closes_fds_on_all_paths(tmp_path, capsys):
    p = _env_file(tmp_path)
    bad = tmp_path / "bad"
    bad.mkdir(mode=0o700)
    _env_file(bad, raw=b"\xff")
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(10):
        sw.load_env_file(p, {})
        sw.load_env_file(bad / ".env", {})
        sw.load_env_file(tmp_path / "nope" / ".env", {})
    assert len(os.listdir("/proc/self/fd")) <= before
    capsys.readouterr()
