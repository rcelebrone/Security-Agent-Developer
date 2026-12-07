"""``tokens.load_or_create_secret`` delega a ``securefs`` (ADR 001 D15; SEC-018/019/020). Sem rede."""

from __future__ import annotations

import multiprocessing as mp
import os
import stat
import threading

import pytest

from cve_agent import securefs
from cve_agent.approvals import tokens
from cve_agent.securefs import KeyFileError

GOOD = "ab" * 32  # 64 hex = 32 bytes


@pytest.fixture(autouse=True)
def _reset_warned():
    securefs._WARNED.clear()
    yield
    securefs._WARNED.clear()


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "h"
    h.mkdir(mode=0o700)
    return h


def _key(home, text=GOOD, mode=0o600):
    p = home / "approval.key"
    p.write_text(text)
    p.chmod(mode)
    return p


def test_existing_valid_key_is_accepted_without_migration(home):  # A4
    _key(home)
    assert tokens.load_or_create_secret(home) == bytes.fromhex(GOOD)


def test_delegates_to_securefs_and_has_no_path_io(home, monkeypatch):
    calls = []
    real = securefs.load_or_create_key_in_home

    def spy(*a, **k):
        calls.append(a)
        return real(*a, **k)

    monkeypatch.setattr(securefs, "load_or_create_key_in_home", spy)
    tokens.load_or_create_secret(home)
    assert calls
    src = open(tokens.__file__).read()
    for banned in ("read_text", "os.open", "fromhex", ".chmod(", ".exists("):
        assert banned not in src


def test_creates_missing_home_0700_and_key_0600(tmp_path):
    h = tmp_path / "novo" / "h"
    k = tokens.load_or_create_secret(h)
    assert len(k) == 32
    assert stat.S_IMODE((h / "approval.key").stat().st_mode) == 0o600
    assert stat.S_IMODE(h.stat().st_mode) == 0o700
    assert os.listdir(h) == ["approval.key"]


def _defect_symlink(home):
    (home / "alvo").write_text(GOOD)
    os.symlink(home / "alvo", home / "approval.key")


def _defect_dangling(home):
    os.symlink(home / "inexistente", home / "approval.key")


def _defect_fifo(home):
    os.mkfifo(home / "approval.key", 0o600)


def _defect_dir(home):
    (home / "approval.key").mkdir()


@pytest.mark.parametrize(
    "setup",
    [
        pytest.param(lambda h: _key(h, mode=0o644), id="mode-grupo-outros"),
        pytest.param(lambda h: _key(h, mode=0o660), id="mode-grupo"),
        pytest.param(lambda h: _key(h, text=""), id="vazia"),
        pytest.param(lambda h: _key(h, text="ab" * 8), id="curta"),
        pytest.param(lambda h: _key(h, text="zz" * 32), id="nao-hex"),
        pytest.param(lambda h: _key(h, text="ab" * 32 + "\n\n"), id="newline-extra"),
        pytest.param(_defect_symlink, id="symlink"),
        pytest.param(_defect_dangling, id="dangling"),
        pytest.param(_defect_fifo, id="fifo"),
        pytest.param(_defect_dir, id="diretorio"),
    ],
)
def test_defects_raise_fixed_key_error_without_leak(home, setup):
    setup(home)
    with pytest.raises(KeyFileError) as ei:
        tokens.load_or_create_secret(home)
    assert ei.value.__context__ is None and ei.value.__cause__ is None
    assert GOOD not in str(ei.value)
    assert not [n for n in os.listdir(home) if n.startswith(".cve-agent-tmp-")]
    if setup is _defect_dangling:
        assert not (home / "inexistente").exists()  # dangling nunca cria o alvo


def _worker(home, barrier, q):
    barrier.wait()
    q.put(tokens.load_or_create_secret(home).hex())


def test_16_processes_agree_on_one_key(tmp_path):
    h = tmp_path / "h"
    h.mkdir(mode=0o700)
    ctx = mp.get_context("fork")
    barrier, q = ctx.Barrier(16), ctx.Queue()
    procs = [ctx.Process(target=_worker, args=(h, barrier, q)) for _ in range(16)]
    for p in procs:
        p.start()
    got = {q.get(timeout=30) for _ in range(16)}
    for p in procs:
        p.join(30)
        assert p.exitcode == 0
    assert len(got) == 1
    assert sorted(os.listdir(h)) == ["approval.key"]
    assert stat.S_IMODE((h / "approval.key").stat().st_mode) == 0o600
    assert (h / "approval.key").read_text() == got.pop()


def test_reader_loop_never_sees_empty_or_partial_file(tmp_path):
    h = tmp_path / "h"
    h.mkdir(mode=0o700)
    stop, seen, errors = threading.Event(), [], []

    def reader():
        while not stop.is_set():
            try:
                seen.append(len((h / "approval.key").read_bytes()))
            except FileNotFoundError:
                pass
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

    t = threading.Thread(target=reader)
    t.start()
    try:
        tokens.load_or_create_secret(h)
    finally:
        stop.set()
        t.join()
    assert not errors
    assert set(seen) <= {64}
