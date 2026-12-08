"""Invariantes de ``commit_pair`` sob interrupção (ADR 001 D18, SEC-027/029, OM-SEC-7).

Resultado permitido: (env antigo, cfg antigo) | (env novo, cfg novo) | divergente + backup
preservado + mensagem fixa. Nunca (env novo, cfg antigo) silencioso.
"""

from __future__ import annotations

import errno
import os
import re

import pytest

from cve_agent import securefs
from cve_agent.securefs import SecureFsError

OLD_ENV, OLD_CFG = b"OLD=1\n", b"oldcfg\n"
NEW_ENV, NEW_CFG = b"NEW=1\n", b"newcfg\n"
BAK_RE = re.compile(r"^\.cve-agent-rollback-[0-9a-f]{16}$")


@pytest.fixture
def env(tmp_path):
    h = tmp_path / "home"
    c = tmp_path / "cfg"
    h.mkdir()
    c.mkdir()
    hfd = os.open(h, os.O_RDONLY | os.O_DIRECTORY)
    cfd = os.open(c, os.O_RDONLY | os.O_DIRECTORY)
    yield h, c, hfd, cfd
    os.close(hfd)
    os.close(cfd)


def _seed(h, c, with_old=True):
    if with_old:
        (h / ".env").write_bytes(OLD_ENV)
        (c / "config.yaml").write_bytes(OLD_CFG)


def _run(env):
    h, c, hfd, cfd = env
    securefs.commit_pair(hfd, ".env", NEW_ENV, cfd, "config.yaml", NEW_CFG)


def _state(h, c):
    e = (h / ".env").read_bytes() if (h / ".env").exists() else None
    g = (c / "config.yaml").read_bytes() if (c / "config.yaml").exists() else None
    return e, g


def _leftovers(h, c):
    return [
        n
        for d in (h, c)
        for n in os.listdir(d)
        if n.startswith((securefs.TMP_PREFIX, securefs.BAK_PREFIX))
    ]


def _interrupt_replace(monkeypatch, nth, *, when, exc_factory=KeyboardInterrupt, rollback=None):
    """Injeta ``exc`` na ``nth`` chamada de os.replace, antes ('before') ou depois ('after')."""
    real = os.replace
    n = {"c": 0}

    def rp(src, dst, *a, **k):
        n["c"] += 1
        if n["c"] == nth:
            if when == "before":
                raise exc_factory()
            real(src, dst, *a, **k)
            raise exc_factory()
        if rollback is not None and n["c"] == nth + 1:
            raise rollback()
        return real(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", rp)


@pytest.mark.parametrize("with_old", [True, False])
def test_a_interrupt_before_first_replace_keeps_old(env, monkeypatch, with_old):
    h, c, *_ = env
    _seed(h, c, with_old)
    _interrupt_replace(monkeypatch, 1, when="before")
    with pytest.raises(KeyboardInterrupt):
        _run(env)
    assert _state(h, c) == ((OLD_ENV, OLD_CFG) if with_old else (None, None))
    assert _leftovers(h, c) == []


@pytest.mark.parametrize("with_old", [True, False])
def test_b_interrupt_right_after_first_replace_rolls_back(env, monkeypatch, with_old):
    h, c, *_ = env
    _seed(h, c, with_old)
    _interrupt_replace(monkeypatch, 1, when="after")
    with pytest.raises(KeyboardInterrupt):
        _run(env)
    assert _state(h, c) == ((OLD_ENV, OLD_CFG) if with_old else (None, None))
    assert _leftovers(h, c) == []


@pytest.mark.parametrize("with_old", [True, False])
def test_c_interrupt_between_replaces_rolls_back(env, monkeypatch, with_old):
    h, c, *_ = env
    _seed(h, c, with_old)
    _interrupt_replace(monkeypatch, 2, when="before")
    with pytest.raises(KeyboardInterrupt):
        _run(env)
    assert _state(h, c) == ((OLD_ENV, OLD_CFG) if with_old else (None, None))
    assert _leftovers(h, c) == []


@pytest.mark.parametrize("with_old", [True, False])
def test_d_interrupt_after_second_replace_is_consistent_new(env, monkeypatch, with_old):
    h, c, *_ = env
    _seed(h, c, with_old)
    _interrupt_replace(monkeypatch, 2, when="after")
    with pytest.raises(KeyboardInterrupt):
        _run(env)
    assert _state(h, c) == (NEW_ENV, NEW_CFG)
    assert _leftovers(h, c) == []


def test_e_second_interrupt_during_rollback_is_divergent_with_backup(env, monkeypatch):
    h, c, *_ = env
    _seed(h, c)
    _interrupt_replace(monkeypatch, 2, when="before", rollback=KeyboardInterrupt)
    with pytest.raises(SecureFsError) as ei:
        _run(env)
    names = [n for n in os.listdir(h) if n.startswith(securefs.BAK_PREFIX)]
    assert len(names) == 1 and BAK_RE.match(names[0])
    assert names[0] in str(ei.value) and "divergente" in str(ei.value)
    assert (h / names[0]).read_bytes() == OLD_ENV
    assert ei.value.__cause__ is None and ei.value.__suppress_context__


def test_oserror_on_second_replace_rolls_back_fixed_message(env, monkeypatch):
    h, c, *_ = env
    _seed(h, c)
    _interrupt_replace(
        monkeypatch, 2, when="before", exc_factory=lambda: OSError(errno.EIO, "SEGREDO")
    )
    with pytest.raises(SecureFsError) as ei:
        _run(env)
    assert "SEGREDO" not in str(ei.value)
    assert _state(h, c) == (OLD_ENV, OLD_CFG) and _leftovers(h, c) == []


@pytest.mark.parametrize("with_old", [True, False])
def test_fstatat_failure_during_phase_inference_is_divergent(env, monkeypatch, with_old):
    h, c, *_ = env
    _seed(h, c, with_old)
    _interrupt_replace(monkeypatch, 2, when="before")
    real_stat = os.stat
    armed = {"on": False}
    inj = os.replace

    def rp(src, dst, *a, **k):
        if dst == "config.yaml":
            armed["on"] = True
        return inj(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", rp)

    def st(path, *a, **k):
        if armed["on"] and str(path).startswith(securefs.TMP_PREFIX):
            raise OSError(errno.EIO, "SEGREDO")
        return real_stat(path, *a, **k)

    monkeypatch.setattr(os, "stat", st)
    with pytest.raises(SecureFsError) as ei:
        _run(env)
    assert "divergente" in str(ei.value) and "SEGREDO" not in str(ei.value)
    monkeypatch.undo()
    if with_old:
        baks = [n for n in os.listdir(h) if n.startswith(securefs.BAK_PREFIX)]
        assert len(baks) == 1 and baks[0] in str(ei.value)


def test_foreign_file_created_in_env_window_is_not_removed(env, monkeypatch):
    """Sem .env anterior: arquivo alheio que aparece em .env na janela nunca é apagado."""
    h, c, hfd, _cfd = env
    real = os.replace
    n = {"c": 0}

    def rp(src, dst, *a, **k):
        n["c"] += 1
        if n["c"] == 2:  # troca o .env publicado por um arquivo alheio e falha
            # mantém o inode publicado vivo (hardlink) p/ o alheio não reaproveitar o número
            os.link(".env", "keepalive", src_dir_fd=hfd, dst_dir_fd=hfd)
            os.unlink(".env", dir_fd=hfd)
            fd = os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=hfd)
            os.write(fd, b"ALHEIO=1\n")
            os.close(fd)
            raise OSError(errno.EIO, "x")
        return real(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", rp)
    with pytest.raises(SecureFsError) as ei:
        _run(env)
    assert (h / ".env").read_bytes() == b"ALHEIO=1\n"
    assert "divergente" in str(ei.value)


@pytest.mark.parametrize(
    "nth,when,with_old",
    [(n, w, o) for n in (1, 2) for w in ("before", "after") for o in (True, False)],
)
def test_invariant_holds_for_every_interrupt_point(env, monkeypatch, nth, when, with_old):
    h, c, *_ = env
    _seed(h, c, with_old)
    _interrupt_replace(monkeypatch, nth, when=when)
    with pytest.raises(KeyboardInterrupt):
        _run(env)
    old = (OLD_ENV, OLD_CFG) if with_old else (None, None)
    assert _state(h, c) in (old, (NEW_ENV, NEW_CFG))
    assert _leftovers(h, c) == []


# ---------------------------------------------------------------- P1 (SEC-041)
def test_p1_interrupt_right_after_rollback_replace_does_not_cite_consumed_backup(env, monkeypatch):
    """KeyboardInterrupt logo após o replace do rollback (antes de ``bak = None``): o backup
    já foi consumido (renomeado para .env); a mensagem "divergente" não pode citá-lo."""
    h, c, *_ = env
    _seed(h, c)
    real = os.replace
    n = {"c": 0}

    def rp(src, dst, *a, **k):
        n["c"] += 1
        if n["c"] == 2:  # 2º replace (cfg) falha: dispara o rollback
            raise OSError(errno.EIO, "x")
        real(src, dst, *a, **k)
        if n["c"] == 3:  # replace do rollback concluído; interrupção antes de ``bak = None``
            raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", rp)
    with pytest.raises(SecureFsError) as ei:
        _run(env)
    assert "divergente" in str(ei.value)
    assert securefs.BAK_PREFIX not in str(ei.value)  # backup inexistente não é citado
    assert [n for n in os.listdir(h) if n.startswith(securefs.BAK_PREFIX)] == []
    assert (h / ".env").read_bytes() == OLD_ENV  # o rollback de fato aconteceu


# ---------------------------------------------------------------- P13 (OM-SEC-10)
def test_p13_concurrent_commit_fails_fixed_and_lock_released(env, tmp_path):
    h, c, hfd, cfd = env
    _seed(h, c)
    other = os.open(h, os.O_RDONLY | os.O_DIRECTORY)  # outra open file description: conflita
    seen: list[str] = []

    def inner():
        with pytest.raises(SecureFsError) as ei:
            securefs.commit_pair(other, ".env", b"X=1\n", cfd, "config.yaml", b"x\n")
        seen.append(str(ei.value))

    try:
        securefs.commit_pair(hfd, ".env", NEW_ENV, cfd, "config.yaml", NEW_CFG, before_commit=inner)
        assert _state(h, c) == (NEW_ENV, NEW_CFG)  # o primeiro concluiu normalmente
        assert len(seen) == 1 and "outro setup" in seen[0]
        assert "X=1" not in seen[0] and str(h) not in seen[0]
        # lock liberado: um novo commit passa
        securefs.commit_pair(other, ".env", b"X=1\n", cfd, "config.yaml", b"x\n")
        assert _state(h, c) == (b"X=1\n", b"x\n")
    finally:
        os.close(other)


def test_p13_lock_released_after_failure(env, monkeypatch):
    h, c, hfd, cfd = env
    _seed(h, c)
    _interrupt_replace(monkeypatch, 1, when="before")
    with pytest.raises(KeyboardInterrupt):
        _run(env)
    monkeypatch.undo()
    other = os.open(h, os.O_RDONLY | os.O_DIRECTORY)
    try:
        securefs.commit_pair(other, ".env", NEW_ENV, cfd, "config.yaml", NEW_CFG)
    finally:
        os.close(other)
    assert _state(h, c) == (NEW_ENV, NEW_CFG)


@pytest.mark.parametrize("code", [errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP])
def test_p13_flock_unavailable_warns_and_proceeds(env, monkeypatch, capsys, code):
    h, c, *_ = env
    _seed(h, c)

    def nolock(fd, op):
        raise OSError(code, "x")

    monkeypatch.setattr(securefs.fcntl, "flock", nolock)
    _run(env)
    assert _state(h, c) == (NEW_ENV, NEW_CFG)
    err = capsys.readouterr().err
    assert "lock" in err and str(h) not in err


def test_p13_flock_module_missing_warns_and_proceeds(env, monkeypatch, capsys):
    h, c, *_ = env
    _seed(h, c)
    monkeypatch.setattr(securefs, "fcntl", None)
    _run(env)
    assert _state(h, c) == (NEW_ENV, NEW_CFG)
    assert "lock" in capsys.readouterr().err


def test_p13_unlock_oserror_is_ignored(env, monkeypatch):
    h, c, *_ = env
    _seed(h, c)
    real = securefs.fcntl.flock

    def flaky(fd, op):
        if op == securefs.fcntl.LOCK_UN:
            raise OSError(errno.EIO, "boom")
        return real(fd, op)

    monkeypatch.setattr(securefs.fcntl, "flock", flaky)
    _run(env)  # o unlock falhar não pode mascarar o commit já concluído
    assert _state(h, c) == (NEW_ENV, NEW_CFG)
