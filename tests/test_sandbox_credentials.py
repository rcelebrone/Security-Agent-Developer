"""cli_profile: cópia de credenciais via securefs.copy_regular_file (T030, SEC-030, A5)."""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from cve_agent import sandbox as sandbox_mod
from cve_agent.sandbox import Sandbox

CRED = ".credentials.json"
CJ = ".claude.json"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: h))
    return h


@pytest.fixture
def sb() -> Sandbox:
    s = Sandbox.__new__(Sandbox)
    s.enabled = True
    return s


def _run(sb: Sandbox) -> dict[str, Any]:
    out: dict[str, Any] = {}
    with sb.cli_profile("claude") as p:
        assert p is not None
        for n in (CRED, CJ):
            f = p / n
            out[n] = f.read_bytes() if f.exists() else None
            if f.exists():
                out[n + ":mode"] = stat.S_IMODE(f.stat().st_mode)
    return out


def test_login_legitimo_copia_0600_com_umask_aberta(home: Path, sb: Sandbox) -> None:
    (home / ".claude" / CRED).write_text('{"t":1}')
    (home / CJ).write_text('{"c":1}')
    old = os.umask(0)
    try:
        r = _run(sb)
    finally:
        os.umask(old)
    assert r[CRED] == b'{"t":1}' and r[CJ] == b'{"c":1}'
    assert r[CRED + ":mode"] == 0o600 and r[CJ + ":mode"] == 0o600


def test_origem_ausente_nao_e_erro(
    home: Path, sb: Sandbox, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        r = _run(sb)
    assert r[CRED] is None and r[CJ] is None
    assert not caplog.records


def test_symlink_final_nao_copiado_e_alvo_nao_lido(
    home: Path, sb: Sandbox, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    alvo = tmp_path / "segredo"
    alvo.write_text("SEGREDO-XYZ")
    (home / ".claude" / CRED).symlink_to(alvo)
    with caplog.at_level(logging.WARNING):
        r = _run(sb)
    assert r[CRED] is None
    assert any(CRED in x.getMessage() for x in caplog.records)
    assert "SEGREDO-XYZ" not in caplog.text


def test_fifo_nao_trava(home: Path, sb: Sandbox, caplog: pytest.LogCaptureFixture) -> None:
    os.mkfifo(home / CJ)
    with caplog.at_level(logging.WARNING):
        r = _run(sb)
    assert r[CJ] is None
    assert any(CJ in x.getMessage() for x in caplog.records)


def test_diretorio_recusado(home: Path, sb: Sandbox, caplog: pytest.LogCaptureFixture) -> None:
    (home / ".claude" / CRED).mkdir()
    with caplog.at_level(logging.WARNING):
        r = _run(sb)
    assert r[CRED] is None
    assert any(CRED in x.getMessage() for x in caplog.records)


def test_acima_do_limite(home: Path, sb: Sandbox, caplog: pytest.LogCaptureFixture) -> None:
    (home / ".claude" / CRED).write_bytes(b"x" * (1024 * 1024 + 1))
    (home / CJ).write_bytes(b"y" * (1024 * 1024 + 1))  # ≤ 16 MiB: copia
    with caplog.at_level(logging.WARNING):
        r = _run(sb)
    assert r[CRED] is None
    assert r[CJ] is not None and len(r[CJ]) == 1024 * 1024 + 1
    assert any(CRED in x.getMessage() for x in caplog.records)


def test_claude_json_acima_de_16mib(home: Path, sb: Sandbox) -> None:
    (home / CJ).write_bytes(b"y" * (16 * 1024 * 1024 + 1))
    assert _run(sb)[CJ] is None


def test_dono_alheio_simulado(
    home: Path, sb: Sandbox, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    (home / ".claude" / CRED).write_text("{}")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(home).st_uid + 1)
    with caplog.at_level(logging.WARNING):
        r = _run(sb)
    assert r[CRED] is None
    assert any(CRED in x.getMessage() for x in caplog.records)


def test_pai_symlink_copia(home: Path, sb: Sandbox, tmp_path: Path) -> None:
    real = tmp_path / "dotfiles-claude"
    real.mkdir()
    (real / CRED).write_text('{"ok":1}')
    (home / ".claude").rmdir()
    (home / ".claude").symlink_to(real)
    assert _run(sb)[CRED] == b'{"ok":1}'


def test_sem_copyfile_nem_chmod_por_caminho() -> None:
    src = Path(sandbox_mod.__file__).read_text()
    assert "copyfile" not in src
    assert "os.chmod" not in src
