"""``approval.key`` via securefs (ADR 001 D15, SEC-018/019/020). Sem rede."""

from __future__ import annotations

import errno
import os
import stat
import time

import pytest

from cve_agent import securefs
from cve_agent.securefs import KeyFileError, SecureFsError

SENT = "SENTINELA-CHAVE-24680"
GOOD = "ab" * 32  # 64 hex = 32 bytes


@pytest.fixture
def dfd(tmp_path):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    yield fd
    os.close(fd)


@pytest.fixture(autouse=True)
def _reset_warned():
    securefs._WARNED.clear()
    yield
    securefs._WARNED.clear()


def _key(tmp_path, content: bytes, mode=0o600):
    p = tmp_path / "approval.key"
    p.write_bytes(content)
    os.chmod(p, mode)
    return p


def _mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


# ------------------------------------------------------------ válidas


def test_create_when_absent(tmp_path, dfd):
    key = securefs.load_or_create_key(dfd, "approval.key")
    assert isinstance(key, bytes) and len(key) == 32
    assert (tmp_path / "approval.key").read_text() == key.hex()
    assert _mode(tmp_path / "approval.key") == 0o600
    assert os.listdir(tmp_path) == ["approval.key"]
    assert securefs.load_or_create_key(dfd, "approval.key") == key  # estável


def test_create_mode_0600_under_umask000(tmp_path, dfd):
    old = os.umask(0)
    try:
        securefs.load_or_create_key(dfd, "approval.key")
    finally:
        os.umask(old)
    assert _mode(tmp_path / "approval.key") == 0o600


@pytest.mark.parametrize("content", [GOOD.encode(), (GOOD + "\n").encode(), (GOOD * 2).encode()])
def test_existing_valid_key_accepted_a4(tmp_path, dfd, content):
    _key(tmp_path, content)
    assert securefs.load_or_create_key(dfd, "approval.key") == bytes.fromhex(
        content.decode().strip()
    )
    assert os.listdir(tmp_path) == ["approval.key"]


def test_uppercase_hex_accepted(tmp_path, dfd):
    _key(tmp_path, GOOD.upper().encode())
    assert securefs.load_or_create_key(dfd, "approval.key") == bytes.fromhex(GOOD)


# ----------------------------------------------------------- defeitos


def _plant_symlink(tmp_path):
    (tmp_path / "alvo").write_text(GOOD)
    (tmp_path / "approval.key").symlink_to(tmp_path / "alvo")


def _plant_dangling(tmp_path):
    (tmp_path / "approval.key").symlink_to(tmp_path / "alvo-inexistente")


def _plant_fifo(tmp_path):
    os.mkfifo(tmp_path / "approval.key", 0o600)


def _plant_dir(tmp_path):
    (tmp_path / "approval.key").mkdir(mode=0o700)


DEFECTS = {
    "symlink": _plant_symlink,
    "dangling": _plant_dangling,
    "fifo": _plant_fifo,
    "dir": _plant_dir,
    "empty": lambda t: _key(t, b""),
    "short": lambda t: _key(t, b"ab" * 31),
    "odd-length": lambda t: _key(t, (GOOD + "a").encode()),
    "non-hex": lambda t: _key(t, (GOOD[:-1] + "g").encode()),
    "spaces": lambda t: _key(t, " ".join([GOOD[:32], GOOD[32:]]).encode()),
    "two-newlines": lambda t: _key(t, (GOOD + "\n\n").encode()),
    "unicode-digits": lambda t: _key(t, ("٣" * 64).encode()),
    "non-utf8": lambda t: _key(t, b"\xff\xfe" + GOOD.encode()),
    "too-big": lambda t: _key(t, b"a" * 4097),
    "mode-0644": lambda t: _key(t, GOOD.encode(), 0o644),
    "mode-0640": lambda t: _key(t, GOOD.encode(), 0o640),
    "mode-0604": lambda t: _key(t, GOOD.encode(), 0o604),
}


@pytest.mark.parametrize("defect", sorted(DEFECTS))
def test_defects_are_fatal_with_fixed_message(tmp_path, dfd, defect):
    DEFECTS[defect](tmp_path)
    t0 = time.monotonic()
    with pytest.raises(KeyFileError) as ei:
        securefs.load_or_create_key(dfd, "approval.key")
    assert time.monotonic() - t0 < 5  # FIFO não trava
    err = ei.value
    assert isinstance(err, SecureFsError)
    assert err.__cause__ is None and err.__context__ is None
    assert "approval.key" in str(err) and "invalida" in str(err)  # dica de rotação


def test_dangling_never_creates_target(tmp_path, dfd):
    _plant_dangling(tmp_path)
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd, "approval.key")
    assert not (tmp_path / "alvo-inexistente").exists()
    assert [n for n in os.listdir(tmp_path) if n.startswith(".cve-agent-tmp-")] == []


def test_symlink_target_untouched(tmp_path, dfd):
    _plant_symlink(tmp_path)
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd, "approval.key")
    assert (tmp_path / "alvo").read_text() == GOOD


def test_foreign_owner_fatal(tmp_path, dfd, monkeypatch):
    p = _key(tmp_path, GOOD.encode())
    monkeypatch.setattr(os, "getuid", lambda: os.stat(p).st_uid + 1)
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd, "approval.key")


def test_sentinel_never_in_error_surfaces(tmp_path, dfd):
    _key(tmp_path, (SENT + "zz" * 40).encode())
    with pytest.raises(KeyFileError) as ei:
        securefs.load_or_create_key(dfd, "approval.key")
    blob = str(ei.value) + repr(ei.value) + repr(ei.value.args)
    assert SENT not in blob and SENT.lower() not in blob


def test_message_identical_regardless_of_invalid_char_position(tmp_path, dfd):
    msgs = set()
    for pos in (0, 7, 31, 63):
        bad = GOOD[:pos] + "z" + GOOD[pos + 1 :]
        _key(tmp_path, bad.encode())
        with pytest.raises(KeyFileError) as ei:
            securefs.load_or_create_key(dfd, "approval.key")
        msgs.add(str(ei.value))
    assert len(msgs) == 1


def test_message_same_within_defect_class(tmp_path, dfd):
    """P6: duas classes de mensagem fixas — "formato" (conteúdo) e as demais (modo etc.)."""
    fmt, other = set(), set()
    for defect, bucket in (
        ("short", fmt),
        ("non-hex", fmt),
        ("empty", fmt),
        ("mode-0644", other),
        ("mode-0640", other),
    ):
        DEFECTS[defect](tmp_path)
        with pytest.raises(KeyFileError) as ei:
            securefs.load_or_create_key(dfd, "approval.key")
        bucket.add(str(ei.value))
        os.unlink(tmp_path / "approval.key")
    assert len(fmt) == 1 and len(other) == 1 and fmt != other


def test_min_bytes_parameter(tmp_path, dfd):
    _key(tmp_path, ("ab" * 40).encode())
    assert len(securefs.load_or_create_key(dfd, "approval.key", min_bytes=40)) == 40
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd, "approval.key", min_bytes=41)


def test_invalid_name_refused(dfd):
    with pytest.raises(SecureFsError):
        securefs.load_or_create_key(dfd, "a/b")


# ----------------------------------------------------- publicação (link)


@pytest.mark.parametrize("err", [errno.EPERM, errno.ENOTSUP, errno.EXDEV])
def test_link_unavailable_is_fatal_with_manual_procedure(tmp_path, dfd, monkeypatch, err):
    def nolink(*a, **k):
        raise OSError(err, SENT)

    monkeypatch.setattr(os, "link", nolink)
    with pytest.raises(KeyFileError) as ei:
        securefs.load_or_create_key(dfd, "approval.key")
    assert "openssl rand -hex 32" in str(ei.value) and "chmod 600" in str(ei.value)
    assert SENT not in str(ei.value)
    assert ei.value.__cause__ is None and ei.value.__context__ is None
    assert os.listdir(tmp_path) == []  # nenhum tmp nem chave


def test_other_link_error_is_fatal_and_cleans_tmp(tmp_path, dfd, monkeypatch):
    def boom(*a, **k):
        raise OSError(errno.EIO, SENT)

    monkeypatch.setattr(os, "link", boom)
    with pytest.raises(SecureFsError) as ei:
        securefs.load_or_create_key(dfd, "approval.key")
    assert SENT not in str(ei.value)
    assert os.listdir(tmp_path) == []


def test_eexist_race_loser_adopts_winner_key(tmp_path, dfd, monkeypatch):
    real_link = os.link

    def racing(src, dst, **k):
        # o concorrente publica a sua chave um instante antes
        (tmp_path / dst).write_text("cd" * 32)
        os.chmod(tmp_path / dst, 0o600)
        return real_link(src, dst, **k)

    monkeypatch.setattr(os, "link", racing)
    assert securefs.load_or_create_key(dfd, "approval.key") == bytes.fromhex("cd" * 32)
    assert os.listdir(tmp_path) == ["approval.key"]


def test_eexist_loop_limited_to_three_attempts(tmp_path, dfd, monkeypatch):
    calls = {"link": 0}
    real_link = os.link

    def always_exists(src, dst, **k):
        calls["link"] += 1
        raise FileExistsError(errno.EEXIST, "x")

    monkeypatch.setattr(os, "link", always_exists)
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd, "approval.key")
    assert calls["link"] <= 3
    assert os.listdir(tmp_path) == []
    monkeypatch.setattr(os, "link", real_link)


def test_eexist_with_invalid_winner_is_fatal(tmp_path, dfd, monkeypatch):
    real_link = os.link

    def racing(src, dst, **k):
        (tmp_path / dst).write_text("curta")
        os.chmod(tmp_path / dst, 0o600)
        return real_link(src, dst, **k)

    monkeypatch.setattr(os, "link", racing)
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd, "approval.key")
    assert os.listdir(tmp_path) == ["approval.key"]  # sem tmp residual


def test_keyboardinterrupt_between_link_and_unlink_removes_tmp(tmp_path, dfd, monkeypatch):
    real_link = os.link

    def link_then_interrupt(*a, **k):
        real_link(*a, **k)
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "link", link_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        securefs.load_or_create_key(dfd, "approval.key")
    assert [n for n in os.listdir(tmp_path) if n.startswith(".cve-agent-tmp-")] == []


def test_no_nlink_check_while_published(tmp_path, dfd, monkeypatch):
    """Durante a publicação há 2 links; a validação não pode falsear fatal por nlink."""
    _key(tmp_path, GOOD.encode())
    os.link(tmp_path / "approval.key", tmp_path / "outro-link")
    assert securefs.load_or_create_key(dfd, "approval.key") == bytes.fromhex(GOOD)


def test_reader_never_sees_empty_or_partial_file(tmp_path):
    """Leitor em laço enquanto outro cria: nunca vê arquivo vazio/parcial."""
    import threading

    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    hfd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    stop = threading.Event()
    seen: list[int] = []

    def reader():
        while not stop.is_set():
            try:
                seen.append(len((home / "approval.key").read_bytes()))
            except FileNotFoundError:
                pass

    th = threading.Thread(target=reader)
    th.start()
    try:
        securefs.load_or_create_key(hfd, "approval.key")
    finally:
        time.sleep(0.05)
        stop.set()
        th.join()
        os.close(hfd)
    assert set(seen) <= {64}


def test_concurrent_creation_same_key_single_file(tmp_path):
    import concurrent.futures as cf
    import threading

    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    barrier = threading.Barrier(16)

    def work(_):
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
        try:
            barrier.wait()
            return securefs.load_or_create_key(fd, "approval.key")
        finally:
            os.close(fd)

    with cf.ThreadPoolExecutor(16) as ex:
        keys = list(ex.map(work, range(16)))
    assert len(set(keys)) == 1
    assert os.listdir(home) == ["approval.key"]
    assert _mode(home / "approval.key") == 0o600


# ------------------------------------------------------ home (SEC-020)


def test_in_home_does_not_fix_mode_of_foreign_path(tmp_path, monkeypatch):
    # SEC-040: só o home exato (home_path()) tem o modo corrigido
    monkeypatch.setenv("CVE_AGENT_HOME", str(tmp_path / "real"))
    other = tmp_path / "outro"
    other.mkdir()
    os.chmod(other, 0o755)
    securefs.load_or_create_key_in_home(other)
    assert _mode(other) == 0o755


def test_in_home_fixes_0755_to_0700_with_one_warning(tmp_path, capsys, monkeypatch):
    home = tmp_path / "h"
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    home.mkdir()
    os.chmod(home, 0o755)
    key = securefs.load_or_create_key_in_home(home)
    assert _mode(home) == 0o700 and len(key) == 32
    err = capsys.readouterr().err
    assert "0700" in err and key.hex() not in err
    os.chmod(home, 0o755)
    securefs.load_or_create_key_in_home(home)
    assert _mode(home) == 0o700
    assert capsys.readouterr().err == ""  # aviso 1x por processo


def test_in_home_does_not_touch_parent_mode(tmp_path):
    parent = tmp_path / "pai"
    parent.mkdir()
    os.chmod(parent, 0o755)
    securefs.load_or_create_key_in_home(parent / "h")
    assert _mode(parent) == 0o755 and _mode(parent / "h") == 0o700


def test_in_home_creates_home_and_ancestors_0700(tmp_path):
    securefs.load_or_create_key_in_home(tmp_path / "a" / "b")
    assert _mode(tmp_path / "a" / "b") == 0o700


def test_in_home_foreign_owner_fatal(tmp_path, monkeypatch):
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setattr(os, "getuid", lambda: os.stat(home).st_uid + 1)
    with pytest.raises(SecureFsError):
        securefs.load_or_create_key_in_home(home)


def test_in_home_symlinked_home_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "h").symlink_to(real)
    with pytest.raises(SecureFsError):
        securefs.load_or_create_key_in_home(tmp_path / "h")
    assert os.listdir(real) == []


def test_in_home_default_uses_home_path(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_AGENT_HOME", str(tmp_path / "padrao"))
    securefs.load_or_create_key_in_home()
    assert (tmp_path / "padrao" / "approval.key").exists()


def test_in_home_closes_fd(tmp_path):
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(50):
        securefs.load_or_create_key_in_home(tmp_path / "h")
    assert len(os.listdir("/proc/self/fd")) == before


def test_in_home_fd_stable_on_failures(tmp_path):
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    _key_path = home / "approval.key"
    _key_path.write_bytes(b"curta")
    os.chmod(_key_path, 0o600)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(100):
        with pytest.raises(KeyFileError):
            securefs.load_or_create_key_in_home(home)
    assert len(os.listdir("/proc/self/fd")) == before


# ------------------------------------------------------ P6 (QA D2): motivo "formato"
@pytest.mark.parametrize(
    "raw",
    [
        (GOOD + "\r\n").encode(),
        (GOOD + " ").encode(),
        (GOOD + "\n ").encode(),
        (GOOD[:-1] + "g").encode(),
    ],
    ids=["crlf", "trailing-space", "newline-space", "non-hex"],
)
def test_format_defect_names_reason_without_leaking(tmp_path, dfd, raw):
    _key(tmp_path, raw)
    with pytest.raises(KeyFileError) as ei:
        securefs.load_or_create_key(dfd, "approval.key")
    msg = str(ei.value)
    assert "formato" in msg and "CRLF" in msg
    assert GOOD[:16] not in msg and "approval.key" in msg and "invalida" in msg


def test_mode_defect_does_not_claim_format(tmp_path, dfd):
    _key(tmp_path, GOOD.encode(), 0o644)
    with pytest.raises(KeyFileError) as ei:
        securefs.load_or_create_key(dfd, "approval.key")
    assert "formato" not in str(ei.value)


# ------------------------------------------------------ P2 (OM-SEC-11): fix_mode só no home exato
@pytest.mark.parametrize("variant,fixed", [("exact", True), ("dotslash", False), ("other", False)])
def test_fix_mode_only_on_exact_home(tmp_path, monkeypatch, variant, fixed):
    home = tmp_path / "h"
    home.mkdir()
    os.chmod(home, 0o755)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    arg = {"exact": str(home), "dotslash": str(home) + "/.", "other": str(tmp_path / "o")}[variant]
    if variant == "other":
        (tmp_path / "o").mkdir()
        os.chmod(tmp_path / "o", 0o755)
        target = tmp_path / "o"
    else:
        target = home
    securefs.load_or_create_key_in_home(arg)
    assert (_mode(target) == 0o700) is fixed
