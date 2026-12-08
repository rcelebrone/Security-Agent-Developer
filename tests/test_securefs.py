"""Testes do módulo securefs (ADR 001, D1-D6). Sem rede; usa tmp_path."""

from __future__ import annotations

import errno
import os
import stat
import time
import traceback
from pathlib import Path

import pytest

from cve_agent import securefs
from cve_agent.securefs import SecureFsError

SECRET = "s3cr3t-SENTINEL-value"


@pytest.fixture
def umask000():
    old = os.umask(0)
    yield
    os.umask(old)


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def _tmps(d: Path) -> list[str]:
    return [n for n in os.listdir(d) if n.startswith(".cve-agent-tmp-")]


# ---------------------------------------------------------------- home


def test_home_requires_dir_fd(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "supports_dir_fd", set())
    with pytest.raises(SecureFsError):
        securefs.open_home(tmp_path / "h", create=True)


def test_home_symlink_to_dir_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(SecureFsError, match="link simbólico"):
        securefs.open_home(link, create=True)
    assert os.listdir(real) == []


def test_home_dangling_symlink_refused(tmp_path):
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "nowhere")
    with pytest.raises(SecureFsError):
        securefs.open_home(link, create=True)
    assert not (tmp_path / "nowhere").exists()


def test_home_regular_file_refused(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    with pytest.raises(SecureFsError):
        securefs.open_home(f, create=True)


def test_home_missing_no_create_raises_notfound(tmp_path):
    with pytest.raises(FileNotFoundError):
        securefs.open_home(tmp_path / "nope", create=False)


def test_home_swap_to_symlink_after_open_does_not_redirect(tmp_path):
    home = tmp_path / "h"
    fd = securefs.open_home(home, create=True)
    try:
        target = tmp_path / "evil"
        target.mkdir()
        home.rename(tmp_path / "h-moved")
        home.symlink_to(target)
        securefs.write_atomic(fd, "x.txt", b"data")
    finally:
        os.close(fd)
    assert os.listdir(target) == []
    assert (tmp_path / "h-moved" / "x.txt").read_bytes() == b"data"


def test_home_relative_env_becomes_absolute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CVE_AGENT_HOME", "rel-home")
    fd = securefs.open_home(create=True)
    os.close(fd)
    assert (tmp_path / "rel-home").is_dir()
    assert securefs.home_path() == tmp_path / "rel-home"


def test_home_symlinked_parent_accepted(tmp_path):
    """Resíduo aceito SEC-003: só o componente final é validado."""
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "plink").symlink_to(real)
    fd = securefs.open_home(tmp_path / "plink" / "h", create=True)
    os.close(fd)
    assert (real / "h").is_dir()


@pytest.mark.parametrize("mode", [0o755, 0o777])
def test_home_loose_mode_fixed_with_warning(tmp_path, capsys, mode):
    home = tmp_path / "h"
    home.mkdir()
    os.chmod(home, mode)
    fd = securefs.open_home(home, create=True, fix_mode=True)
    os.close(fd)
    assert _mode(home) == 0o700
    assert "0700" in capsys.readouterr().err


def test_home_no_fix_mode_keeps_mode(tmp_path, capsys):
    home = tmp_path / "h"
    home.mkdir()
    os.chmod(home, 0o755)
    fd = securefs.open_home(home, create=False, fix_mode=False)
    os.close(fd)
    assert _mode(home) == 0o755
    assert capsys.readouterr().err == ""


def test_home_foreign_owner_refused(tmp_path, monkeypatch):
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setattr(os, "getuid", lambda: os.stat(home).st_uid + 1)
    with pytest.raises(SecureFsError):
        securefs.open_home(home, create=True, fix_mode=True)


def test_home_created_with_0700_and_ancestors_under_umask000(tmp_path, umask000):
    fd = securefs.open_home(tmp_path / "a" / "b" / "h", create=True, fix_mode=True)
    os.close(fd)
    for p in (tmp_path / "a", tmp_path / "a" / "b", tmp_path / "a" / "b" / "h"):
        assert _mode(p) == 0o700


# ---------------------------------------------------------- dir_plain


def test_dir_plain_keeps_mode_and_ignores_owner(tmp_path, monkeypatch, capsys):
    d = tmp_path / "ext"
    d.mkdir()
    os.chmod(d, 0o755)
    monkeypatch.setattr(os, "getuid", lambda: os.stat(d).st_uid + 1)
    fd = securefs.open_dir_plain(d, create=False)
    os.close(fd)
    assert _mode(d) == 0o755
    assert capsys.readouterr().err == ""


def test_dir_plain_symlink_and_file_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "l").symlink_to(real)
    (tmp_path / "f").write_text("x")
    with pytest.raises(SecureFsError):
        securefs.open_dir_plain(tmp_path / "l", create=True)
    with pytest.raises(SecureFsError):
        securefs.open_dir_plain(tmp_path / "f", create=True)


def test_dir_plain_create_ancestors_0700(tmp_path, umask000):
    fd = securefs.open_dir_plain(tmp_path / "x" / "y", create=True)
    os.close(fd)
    assert _mode(tmp_path / "x") == 0o700
    assert _mode(tmp_path / "x" / "y") == 0o700


def test_dir_plain_reuses_home_fd_when_same_dir(tmp_path):
    hfd = securefs.open_home(tmp_path / "h", create=True)
    try:
        fd = securefs.open_dir_plain(tmp_path / "h", create=False, home_fd=hfd)
        assert fd == hfd
    finally:
        os.close(hfd)


def test_dir_plain_missing_no_create(tmp_path):
    with pytest.raises(FileNotFoundError):
        securefs.open_dir_plain(tmp_path / "none", create=False)


# ------------------------------------------------------------ fstatat


def test_fstatat_nofollow(tmp_path):
    (tmp_path / "f").write_text("x")
    (tmp_path / "l").symlink_to(tmp_path / "f")
    (tmp_path / "d").symlink_to(tmp_path / "missing")
    dfd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert stat.S_ISREG(securefs.fstatat_nofollow(dfd, "f").st_mode)
        assert stat.S_ISLNK(securefs.fstatat_nofollow(dfd, "l").st_mode)
        assert stat.S_ISLNK(securefs.fstatat_nofollow(dfd, "d").st_mode)
        assert securefs.fstatat_nofollow(dfd, "zzz") is None
        with pytest.raises(SecureFsError):
            securefs.fstatat_nofollow(dfd, "a/b")
    finally:
        os.close(dfd)


# ----------------------------------------------------------- sanitize


def test_sanitize_and_quote():
    assert securefs.sanitize_path("/a/b") == "/a/b"
    s = securefs.sanitize_path("/a\n\x1b[31m/b\r")
    assert "\n" not in s and "\x1b" not in s and "\r" not in s
    assert securefs.quote_path("/a b/c;d") == "'/a b/c;d'"
    assert ";" in securefs.quote_path("/x;y") and securefs.quote_path("/x;y").startswith("'")
    assert "\n" not in securefs.quote_path("/a\nb")


# -------------------------------------------------------- secure_read


@pytest.fixture
def dfd(tmp_path):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    yield fd
    os.close(fd)


def test_secure_read_ok_and_missing(tmp_path, dfd):
    (tmp_path / ".env").write_text("A=1\n", encoding="utf-8")
    assert securefs.secure_read(dfd, ".env") == "A=1\n"
    assert securefs.secure_read(dfd, "nada") is None


@pytest.mark.parametrize("raw", [b"\xff\xfe", b"\x80abc"])
def test_secure_read_invalid_utf8_warn(tmp_path, dfd, capsys, raw):
    (tmp_path / ".env").write_bytes(raw)
    assert securefs.secure_read(dfd, ".env", strict=False) is None
    err = capsys.readouterr().err
    assert "UTF-8" in err
    for bad in ("utf-8'", "codec", "0xff", "0x80", "\\xff"):
        assert bad not in err


def test_secure_read_invalid_utf8_strict_raises_without_leak(tmp_path, dfd):
    (tmp_path / ".env").write_bytes(b"\xff\xfe")
    with pytest.raises(SecureFsError) as ei:
        securefs.secure_read(dfd, ".env")
    assert "codec" not in str(ei.value) and "0xff" not in str(ei.value)
    assert ei.value.__cause__ is None and ei.value.__suppress_context__


def test_secure_read_too_big(tmp_path, dfd, capsys):
    (tmp_path / ".env").write_bytes(b"a" * 70000)
    assert securefs.secure_read(dfd, ".env", strict=False) is None
    assert "aviso" in capsys.readouterr().err
    with pytest.raises(SecureFsError):
        securefs.secure_read(dfd, ".env")
    (tmp_path / "big").write_bytes(b"a" * 70000)
    assert len(securefs.secure_read(dfd, "big", max_bytes=100000)) == 70000


def test_secure_read_size_grows_after_fstat(tmp_path, dfd):
    (tmp_path / "e").write_bytes(b"a" * 11)
    with pytest.raises(SecureFsError):
        securefs.secure_read(dfd, "e", max_bytes=10)


def test_secure_read_fifo_symlink_refused(tmp_path, dfd):
    os.mkfifo(tmp_path / "fifo")
    (tmp_path / "t").write_text("x")
    (tmp_path / "l").symlink_to(tmp_path / "t")
    with pytest.raises(SecureFsError):
        securefs.secure_read(dfd, "fifo", strict=False)
    with pytest.raises(SecureFsError):
        securefs.secure_read(dfd, "l", strict=False)


def test_secure_read_foreign_owner(tmp_path, dfd, monkeypatch):
    f = tmp_path / "e"
    f.write_text("x")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(f).st_uid + 1)
    with pytest.raises(SecureFsError):
        securefs.secure_read(dfd, "e", require_owner=True)
    assert securefs.secure_read(dfd, "e", require_owner=False) == "x"


def test_secure_read_path_in_message_is_quoted(tmp_path, dfd):
    os.mkfifo(tmp_path / "f")
    with pytest.raises(SecureFsError) as ei:
        securefs.secure_read(dfd, "f", display="/x y;z\n/f")
    msg = str(ei.value)
    assert "\n" not in msg and "'/x y;z" in msg


def test_secure_read_rejects_path_with_slash(dfd):
    with pytest.raises(SecureFsError):
        securefs.secure_read(dfd, "a/b")


# --------------------------------------------------------- tmp/orphan


@pytest.mark.parametrize("um", [0o000, 0o077])
def test_create_tmp_mode_0600(tmp_path, dfd, um):
    old = os.umask(um)
    try:
        name = securefs.create_tmp(dfd, b"abc")
    finally:
        os.umask(old)
    assert name.startswith(".cve-agent-tmp-") and len(name) == len(".cve-agent-tmp-") + 16
    assert _mode(tmp_path / name) == 0o600
    assert (tmp_path / name).read_bytes() == b"abc"


def test_create_tmp_symlink_planted_not_followed(tmp_path, dfd, monkeypatch):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    monkeypatch.setattr(securefs.secrets, "token_hex", lambda n: "0" * 16)
    (tmp_path / ".cve-agent-tmp-0000000000000000").symlink_to(victim)
    with pytest.raises(SecureFsError):
        securefs.create_tmp(dfd, b"evil")
    assert victim.read_text() == "keep"


def test_write_atomic_ok_fsync_before_replace(tmp_path, dfd, monkeypatch):
    calls: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace
    monkeypatch.setattr(os, "fsync", lambda fd: (calls.append("fsync"), real_fsync(fd))[1])
    monkeypatch.setattr(
        os, "replace", lambda *a, **k: (calls.append("replace"), real_replace(*a, **k))[1]
    )
    securefs.write_atomic(dfd, "out", b"v")
    assert (tmp_path / "out").read_bytes() == b"v"
    assert calls[0] == "fsync" and calls.index("replace") > 0
    assert calls[-1] == "fsync"  # fsync do diretório
    assert _tmps(tmp_path) == []


def test_write_atomic_dir_fsync_failure_tolerated(tmp_path, dfd, monkeypatch):
    real = os.fsync
    n = {"c": 0}

    def fs(fd):
        n["c"] += 1
        if n["c"] == 2:
            raise OSError(errno.EIO, "x")
        real(fd)

    monkeypatch.setattr(os, "fsync", fs)
    securefs.write_atomic(dfd, "out", b"v")
    assert (tmp_path / "out").read_bytes() == b"v"


@pytest.mark.parametrize("where", ["write", "fsync", "replace"])
@pytest.mark.parametrize("exc", [OSError(errno.EIO, "x"), KeyboardInterrupt()])
def test_write_atomic_failure_leaves_no_tmp(tmp_path, dfd, monkeypatch, where, exc):
    def boom(*a, **k):
        raise exc

    monkeypatch.setattr(os, where, boom)
    with pytest.raises(type(exc)):
        securefs.write_atomic(dfd, "out", b"v")
    assert _tmps(tmp_path) == []
    assert not (tmp_path / "out").exists()


def test_orphans_removed_only_old_regular_own(tmp_path, dfd):
    old = tmp_path / ".cve-agent-tmp-aaaa"
    new = tmp_path / ".cve-agent-tmp-bbbb"
    other = tmp_path / "other"
    link = tmp_path / ".cve-agent-tmp-link"
    for p in (old, new, other):
        p.write_text("x")
    link.symlink_to(other)
    past = time.time() - 7200
    os.utime(old, (past, past))
    os.utime(other, (past, past))
    securefs.remove_orphans(dfd)
    assert not old.exists()
    assert new.exists() and other.exists() and link.is_symlink()


# --------------------------------------------------------- commit_pair


def _pair(tmp_path):
    h = tmp_path / "home"
    c = tmp_path / "cfgdir"
    h.mkdir()
    c.mkdir()
    return (
        h,
        c,
        os.open(h, os.O_RDONLY | os.O_DIRECTORY),
        os.open(c, os.O_RDONLY | os.O_DIRECTORY),
    )


@pytest.fixture
def pair(tmp_path):
    h, c, hfd, cfd = _pair(tmp_path)
    yield h, c, hfd, cfd
    os.close(hfd)
    os.close(cfd)


def test_commit_pair_ok_new_files(pair):
    h, c, hfd, cfd = pair
    securefs.commit_pair(hfd, ".env", f"K={SECRET}\n".encode(), cfd, "config.yaml", b"cfg: 1\n")
    assert (h / ".env").read_text() == f"K={SECRET}\n"
    assert (c / "config.yaml").read_text() == "cfg: 1\n"
    assert _mode(h / ".env") == 0o600
    assert _tmps(h) == [] and _tmps(c) == [] and len(os.listdir(h)) == 1


def test_commit_pair_ok_replaces_existing(pair):
    h, c, hfd, cfd = pair
    (h / ".env").write_text("OLD=1\n")
    securefs.commit_pair(hfd, ".env", b"NEW=1\n", cfd, "config.yaml", b"c\n")
    assert (h / ".env").read_text() == "NEW=1\n"
    assert os.listdir(h) == [".env"]


def _fail_second_replace(monkeypatch, exc, fail_rollback=False):
    real = os.replace
    n = {"c": 0}

    def rp(src, dst, *a, **k):
        n["c"] += 1
        if n["c"] == 2:
            raise exc
        if fail_rollback and n["c"] == 3:
            raise OSError(errno.EIO, SECRET)
        return real(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", rp)


def test_commit_pair_second_replace_fails_restores_env(pair, monkeypatch):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")
    ino = os.stat(h / ".env").st_ino
    _fail_second_replace(monkeypatch, OSError(errno.EIO, SECRET))
    with pytest.raises(SecureFsError) as ei:
        securefs.commit_pair(hfd, ".env", f"K={SECRET}\n".encode(), cfd, "cfg", b"c")
    assert (h / ".env").read_bytes() == b"OLD=1\n"
    assert os.stat(h / ".env").st_ino == ino  # restaurado via link (mesmo inode)
    assert not (c / "cfg").exists()
    assert os.listdir(h) == [".env"] and os.listdir(c) == []
    assert ei.value.__cause__ is None and ei.value.__suppress_context__


def test_commit_pair_second_replace_fails_env_absent_removed(pair, monkeypatch):
    h, c, hfd, cfd = pair
    _fail_second_replace(monkeypatch, OSError(errno.EIO, SECRET))
    with pytest.raises(SecureFsError):
        securefs.commit_pair(hfd, ".env", b"K=1\n", cfd, "cfg", b"c")
    assert os.listdir(h) == [] and os.listdir(c) == []


def test_commit_pair_rollback_failure_fixed_message_no_leak(pair, monkeypatch, capsys):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")
    _fail_second_replace(monkeypatch, OSError(errno.EIO, SECRET), fail_rollback=True)
    with pytest.raises(SecureFsError) as ei:
        securefs.commit_pair(hfd, ".env", f"K={SECRET}\n".encode(), cfd, "cfg", b"c")
    assert "estado possivelmente divergente" in str(ei.value)
    blob = (
        str(ei.value)
        + repr(ei.value)
        + "".join(traceback.format_exception(ei.value))
        + capsys.readouterr().err
        + capsys.readouterr().out
    )
    assert SECRET not in blob
    assert ei.value.__cause__ is None and ei.value.__suppress_context__


def test_commit_pair_rollback_uses_no_open(pair, monkeypatch):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")
    real_open = os.open
    _fail_second_replace(monkeypatch, OSError(errno.EIO, "x"))
    state = {"armed": False}

    def op(*a, **k):
        if state["armed"]:
            raise AssertionError("open durante rollback")
        return real_open(*a, **k)

    monkeypatch.setattr(os, "open", op)
    inner = os.replace

    def arm(src, dst, *a, **k):
        if dst == "cfg":
            state["armed"] = True
        return inner(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", arm)
    with pytest.raises(SecureFsError):
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    assert (h / ".env").read_bytes() == b"OLD=1\n"


@pytest.mark.parametrize("err", [errno.EPERM, errno.EXDEV])
def test_commit_pair_link_fallback_copy(pair, monkeypatch, err):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")

    def nolink(*a, **k):
        raise OSError(err, "x")

    monkeypatch.setattr(os, "link", nolink)
    _fail_second_replace(monkeypatch, OSError(errno.EIO, "x"))
    with pytest.raises(SecureFsError):
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    assert (h / ".env").read_bytes() == b"OLD=1\n"
    assert os.listdir(h) == [".env"]


def test_commit_pair_link_inode_mismatch_aborts(pair, monkeypatch):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")
    (h / "other").write_bytes(b"zz")
    real_link = os.link

    def swap(src, dst, **k):
        return real_link("other", dst, **k)

    monkeypatch.setattr(os, "link", swap)
    with pytest.raises(SecureFsError):
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    assert (h / ".env").read_bytes() == b"OLD=1\n"
    assert not (c / "cfg").exists()
    assert sorted(os.listdir(h)) == [".env", "other"]


def test_commit_pair_hook_raises_destinations_intact(pair):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")
    (c / "cfg").write_bytes(b"oldcfg")

    def hook():
        raise RuntimeError(SECRET)

    with pytest.raises(RuntimeError):
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c", before_commit=hook)
    assert (h / ".env").read_bytes() == b"OLD=1\n"
    assert (c / "cfg").read_bytes() == b"oldcfg"
    assert os.listdir(h) == [".env"] and os.listdir(c) == ["cfg"]


def test_commit_pair_hook_runs_after_prepare_before_replace(pair):
    h, c, hfd, cfd = pair
    seen = {}

    def hook():
        seen["env"] = (h / ".env").exists()
        seen["tmps"] = len(_tmps(h))

    securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c", before_commit=hook)
    assert seen == {"env": False, "tmps": 1}


def test_commit_pair_keyboardinterrupt_in_commit_rolls_back(pair, monkeypatch):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")
    _fail_second_replace(monkeypatch, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    assert (h / ".env").read_bytes() == b"OLD=1\n"
    assert os.listdir(h) == [".env"] and os.listdir(c) == []


def test_commit_pair_first_replace_fails_nothing_changed(pair, monkeypatch):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"OLD=1\n")

    def boom(*a, **k):
        raise OSError(errno.EIO, SECRET)

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(SecureFsError) as ei:
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    assert SECRET not in str(ei.value)
    assert (h / ".env").read_bytes() == b"OLD=1\n"
    assert os.listdir(h) == [".env"] and os.listdir(c) == []


def test_commit_pair_env_symlink_refused(pair):
    h, c, hfd, cfd = pair
    (h / "t").write_text("x")
    (h / ".env").symlink_to(h / "t")
    with pytest.raises(SecureFsError):
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    assert (h / "t").read_text() == "x"


def test_commit_pair_same_dir_for_both(pair):
    h, c, hfd, cfd = pair
    securefs.commit_pair(hfd, ".env", b"E=1\n", hfd, "config.yaml", b"c\n")
    assert sorted(os.listdir(h)) == [".env", "config.yaml"]


def test_commit_pair_removes_old_orphans(pair):
    h, c, hfd, cfd = pair
    o = h / ".cve-agent-tmp-dead"
    o.write_text("x")
    past = time.time() - 7200
    os.utime(o, (past, past))
    securefs.commit_pair(hfd, ".env", b"E=1\n", cfd, "cfg", b"c")
    assert not o.exists()


# ------------------------------------------------- T001 home_path (SEC-037)


@pytest.fixture
def _no_home_env(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "userhome"))


@pytest.mark.parametrize("raw", ["", "   ", "\t", " \t "])
def test_home_path_blank_uses_default(monkeypatch, _no_home_env, tmp_path, raw):
    monkeypatch.setenv("CVE_AGENT_HOME", raw)
    assert securefs.home_path() == tmp_path / "userhome" / ".cve-agent"


def test_home_path_unset_uses_default(monkeypatch, _no_home_env, tmp_path):
    monkeypatch.delenv("CVE_AGENT_HOME", raising=False)
    assert securefs.home_path() == tmp_path / "userhome" / ".cve-agent"


def test_home_path_value_used_unchanged(monkeypatch, tmp_path):
    monkeypatch.setenv("CVE_AGENT_HOME", str(tmp_path / "x"))
    assert securefs.home_path() == tmp_path / "x"
    monkeypatch.setenv("CVE_AGENT_HOME", " /tmp/x ")  # .strip só decide "vazio"
    assert securefs.home_path() == Path(os.path.abspath(" /tmp/x "))


def test_home_path_relative_becomes_absolute(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CVE_AGENT_HOME", "rel/h")
    assert securefs.home_path() == tmp_path / "rel" / "h"


def test_home_path_blank_never_cwd(monkeypatch, _no_home_env, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CVE_AGENT_HOME", "")
    assert securefs.home_path() != tmp_path


def test_home_path_home_undefined_fixed_error(monkeypatch):
    monkeypatch.delenv("CVE_AGENT_HOME", raising=False)

    def boom(cls):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(Path, "home", classmethod(boom))
    with pytest.raises(SecureFsError) as ei:
        securefs.home_path()
    assert SECRET not in str(ei.value) and "HOME" in str(ei.value)
    assert ei.value.__cause__ is None and ei.value.__suppress_context__


# ------------------------- T002 open_dir_plain(require_owner) / check_state_files


def test_open_dir_plain_require_owner_foreign_refused(tmp_path, monkeypatch):
    d = tmp_path / "ext"
    d.mkdir()
    monkeypatch.setattr(os, "getuid", lambda: os.stat(d).st_uid + 1)
    with pytest.raises(SecureFsError):
        securefs.open_dir_plain(d, require_owner=True)
    os.close(securefs.open_dir_plain(d))  # padrão False: não exige dono


def test_open_dir_plain_require_owner_ok_and_no_chmod(tmp_path):
    d = tmp_path / "ext"
    d.mkdir()
    os.chmod(d, 0o755)
    os.close(securefs.open_dir_plain(d, require_owner=True))
    assert _mode(d) == 0o755


def test_open_dir_plain_require_owner_create_ancestors(tmp_path, umask000):
    fd = securefs.open_dir_plain(tmp_path / "n" / "d", create=True, require_owner=True)
    os.close(fd)
    assert _mode(tmp_path / "n" / "d") == 0o700


def test_state_files_constant():
    assert securefs.STATE_FILES == ("state.db", "state.db-wal", "state.db-shm", "state.db-journal")


def test_check_state_files_ok_and_absent(tmp_path, dfd):
    securefs.check_state_files(dfd)
    (tmp_path / "state.db").write_bytes(b"x")
    (tmp_path / "state.db-wal").write_bytes(b"x")
    securefs.check_state_files(dfd)


@pytest.mark.parametrize("name", securefs.STATE_FILES)
def test_check_state_files_symlink_refused(tmp_path, dfd, name):
    (tmp_path / "alvo").write_text("x")
    (tmp_path / name).symlink_to(tmp_path / "alvo")
    with pytest.raises(SecureFsError):
        securefs.check_state_files(dfd)
    assert (tmp_path / "alvo").read_text() == "x"


@pytest.mark.parametrize("name", securefs.STATE_FILES)
def test_check_state_files_dangling_refused(tmp_path, dfd, name):
    (tmp_path / name).symlink_to(tmp_path / "nao-existe")
    with pytest.raises(SecureFsError):
        securefs.check_state_files(dfd)
    assert not (tmp_path / "nao-existe").exists()


def test_check_state_files_fifo_does_not_hang(tmp_path, dfd):
    os.mkfifo(tmp_path / "state.db")
    t0 = time.monotonic()
    with pytest.raises(SecureFsError):
        securefs.check_state_files(dfd)
    assert time.monotonic() - t0 < 5


def test_check_state_files_directory_refused(tmp_path, dfd):
    (tmp_path / "state.db-shm").mkdir()
    with pytest.raises(SecureFsError):
        securefs.check_state_files(dfd)


def test_check_state_files_foreign_owner_refused(tmp_path, dfd, monkeypatch):
    (tmp_path / "state.db").write_bytes(b"x")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(tmp_path / "state.db").st_uid + 1)
    with pytest.raises(SecureFsError) as ei:
        securefs.check_state_files(dfd)
    assert "state.db" in str(ei.value)


# ------------------- T006 precreate_state_file / remove_if_same (SEC-021/029)


def test_precreate_creates_0600_under_umask000(tmp_path, dfd, umask000):
    created, ident = securefs.precreate_state_file(dfd, "state.db")
    st = os.stat(tmp_path / "state.db")
    assert created is True and ident == (st.st_dev, st.st_ino)
    assert _mode(tmp_path / "state.db") == 0o600


def test_precreate_preexisting_marked_and_tightened(tmp_path, dfd):
    p = tmp_path / "state.db"
    p.write_bytes(b"dados")
    os.chmod(p, 0o644)
    created, ident = securefs.precreate_state_file(dfd, "state.db")
    assert created is False and ident == (os.stat(p).st_dev, os.stat(p).st_ino)
    assert p.read_bytes() == b"dados" and _mode(p) == 0o600


def test_precreate_symlink_refused_target_untouched(tmp_path, dfd):
    (tmp_path / "alvo").write_bytes(b"keep")
    os.chmod(tmp_path / "alvo", 0o644)
    (tmp_path / "state.db").symlink_to(tmp_path / "alvo")
    with pytest.raises(SecureFsError):
        securefs.precreate_state_file(dfd, "state.db")
    assert (tmp_path / "alvo").read_bytes() == b"keep" and _mode(tmp_path / "alvo") == 0o644


def test_precreate_dangling_symlink_refused_target_not_created(tmp_path, dfd):
    (tmp_path / "state.db").symlink_to(tmp_path / "nao-existe")
    with pytest.raises(SecureFsError):
        securefs.precreate_state_file(dfd, "state.db")
    assert not (tmp_path / "nao-existe").exists()


def test_precreate_fifo_refused_without_hanging(tmp_path, dfd):
    os.mkfifo(tmp_path / "state.db")
    t0 = time.monotonic()
    with pytest.raises(SecureFsError):
        securefs.precreate_state_file(dfd, "state.db")
    assert time.monotonic() - t0 < 5


def test_precreate_foreign_owner_refused(tmp_path, dfd, monkeypatch):
    (tmp_path / "state.db").write_bytes(b"x")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(tmp_path / "state.db").st_uid + 1)
    with pytest.raises(SecureFsError):
        securefs.precreate_state_file(dfd, "state.db")


def test_precreate_concurrent_eexist_is_not_created_by_me(tmp_path, dfd, monkeypatch):
    real_open = os.open
    state = {"n": 0}

    def racing(path, flags, *a, **k):
        if path == "state.db" and flags & os.O_CREAT and state["n"] == 0:
            state["n"] = 1
            fd = real_open(path, flags, *a, **k)  # o concorrente criou primeiro
            os.close(fd)
        return real_open(path, flags, *a, **k)

    monkeypatch.setattr(os, "open", racing)
    created, _ident = securefs.precreate_state_file(dfd, "state.db")
    assert created is False


def test_remove_if_same_removes_main_and_satellites(tmp_path, dfd):
    _created, ident = securefs.precreate_state_file(dfd, "state.db")
    (tmp_path / "state.db-wal").write_bytes(b"w")
    (tmp_path / "state.db-shm").write_bytes(b"s")
    (tmp_path / "alvo").write_bytes(b"keep")
    (tmp_path / "state.db-journal").symlink_to(tmp_path / "alvo")
    assert securefs.remove_if_same(dfd, "state.db", ident) is True
    assert sorted(os.listdir(tmp_path)) == ["alvo"]
    assert (tmp_path / "alvo").read_bytes() == b"keep"


def test_remove_if_same_swapped_inode_survives(tmp_path, dfd):
    _created, ident = securefs.precreate_state_file(dfd, "state.db")
    os.unlink(tmp_path / "state.db")
    (tmp_path / "state.db").write_bytes(b"outro")
    (tmp_path / "state.db-wal").write_bytes(b"w")
    assert securefs.remove_if_same(dfd, "state.db", ident) is False
    assert (tmp_path / "state.db").read_bytes() == b"outro"
    assert (tmp_path / "state.db-wal").exists()  # satélites só com o principal removido


def test_remove_if_same_missing_is_false(tmp_path, dfd):
    assert securefs.remove_if_same(dfd, "state.db", (1, 2)) is False


def test_remove_if_same_symlink_main_not_followed(tmp_path, dfd):
    (tmp_path / "alvo").write_bytes(b"keep")
    st = os.stat(tmp_path / "alvo")
    (tmp_path / "state.db").symlink_to(tmp_path / "alvo")
    assert securefs.remove_if_same(dfd, "state.db", (st.st_dev, st.st_ino)) is False
    assert (tmp_path / "alvo").read_bytes() == b"keep"


def test_remove_if_same_non_state_name_has_no_satellites(tmp_path, dfd):
    (tmp_path / ".env").write_bytes(b"x")
    (tmp_path / ".env-wal").write_bytes(b"y")
    st = os.stat(tmp_path / ".env")
    assert securefs.remove_if_same(dfd, ".env", (st.st_dev, st.st_ino)) is True
    assert os.listdir(tmp_path) == [".env-wal"]


# ------------------------------ T008 copy_regular_file (SEC-030, D20)


@pytest.fixture
def cdst(tmp_path):
    d = tmp_path / "dst"
    d.mkdir()
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    yield d, fd
    os.close(fd)


def test_copy_regular_ok_0600_under_umask000(tmp_path, cdst, umask000):
    d, fd = cdst
    src = tmp_path / "src.json"
    src.write_bytes(b'{"k": 1}')
    os.chmod(src, 0o644)
    securefs.copy_regular_file(src, fd, "out.json", 1024)
    assert (d / "out.json").read_bytes() == b'{"k": 1}' and _mode(d / "out.json") == 0o600


def test_copy_regular_symlink_final_refused_target_not_read(tmp_path, cdst, monkeypatch):
    d, fd = cdst
    alvo = tmp_path / "alvo.json"
    alvo.write_bytes(b"SEGREDO")
    (tmp_path / "src.json").symlink_to(alvo)
    with pytest.raises(SecureFsError) as ei:
        securefs.copy_regular_file(tmp_path / "src.json", fd, "out.json", 1024)
    assert "SEGREDO" not in str(ei.value) and os.listdir(d) == []


def test_copy_regular_fifo_refused_without_hanging(tmp_path, cdst):
    d, fd = cdst
    os.mkfifo(tmp_path / "src.json")
    t0 = time.monotonic()
    with pytest.raises(SecureFsError):
        securefs.copy_regular_file(tmp_path / "src.json", fd, "out.json", 1024)
    assert time.monotonic() - t0 < 5 and os.listdir(d) == []


def test_copy_regular_directory_refused(tmp_path, cdst):
    d, fd = cdst
    (tmp_path / "src.json").mkdir()
    with pytest.raises(SecureFsError):
        securefs.copy_regular_file(tmp_path / "src.json", fd, "out.json", 1024)
    assert os.listdir(d) == []


def test_copy_regular_foreign_owner_refused(tmp_path, cdst, monkeypatch):
    d, fd = cdst
    src = tmp_path / "src.json"
    src.write_bytes(b"x")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(src).st_uid + 1)
    with pytest.raises(SecureFsError):
        securefs.copy_regular_file(src, fd, "out.json", 1024)
    assert os.listdir(d) == []


@pytest.mark.parametrize("size,ok", [(100, True), (101, False)])
def test_copy_regular_size_limit(tmp_path, cdst, size, ok):
    d, fd = cdst
    src = tmp_path / "src.json"
    src.write_bytes(b"a" * size)
    if ok:
        securefs.copy_regular_file(src, fd, "out.json", 100)
        assert (d / "out.json").stat().st_size == 100
    else:
        with pytest.raises(SecureFsError):
            securefs.copy_regular_file(src, fd, "out.json", 100)
        assert os.listdir(d) == []


def test_copy_regular_size_grows_after_fstat(tmp_path, cdst, monkeypatch):
    d, fd = cdst
    src = tmp_path / "src.json"
    src.write_bytes(b"a" * 10)
    real_fstat = os.fstat

    def lying(f):
        st = real_fstat(f)
        return os.stat_result(
            (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid, 1, 0, 0, 0)
        )

    monkeypatch.setattr(os, "fstat", lying)
    with pytest.raises(SecureFsError):
        securefs.copy_regular_file(src, fd, "out.json", 5)
    assert os.listdir(d) == []


def test_copy_regular_symlinked_parent_followed(tmp_path, cdst):
    d, fd = cdst
    real = tmp_path / "real"
    real.mkdir()
    (real / "src.json").write_bytes(b"dot")
    (tmp_path / "dotfiles").symlink_to(real)
    securefs.copy_regular_file(tmp_path / "dotfiles" / "src.json", fd, "out.json", 1024)
    assert (d / "out.json").read_bytes() == b"dot"


def test_copy_regular_missing_source(tmp_path, cdst):
    d, fd = cdst
    with pytest.raises(FileNotFoundError):
        securefs.copy_regular_file(tmp_path / "nada.json", fd, "out.json", 1024)
    assert os.listdir(d) == []


def test_copy_regular_dst_exists_not_overwritten_or_followed(tmp_path, cdst):
    d, fd = cdst
    src = tmp_path / "src.json"
    src.write_bytes(b"novo")
    (d / "alvo").write_bytes(b"keep")
    (d / "out.json").symlink_to(d / "alvo")
    with pytest.raises(SecureFsError):
        securefs.copy_regular_file(src, fd, "out.json", 1024)
    assert (d / "alvo").read_bytes() == b"keep"
    (d / "out.json").unlink()
    (d / "out.json").write_bytes(b"velho")
    with pytest.raises(SecureFsError):
        securefs.copy_regular_file(src, fd, "out.json", 1024)
    assert (d / "out.json").read_bytes() == b"velho"


def test_copy_regular_partial_removed_on_write_failure(tmp_path, cdst, monkeypatch):
    d, fd = cdst
    src = tmp_path / "src.json"
    src.write_bytes(b"abc")

    def boom(f, data):
        raise OSError(errno.ENOSPC, SECRET)

    monkeypatch.setattr(os, "write", boom)
    with pytest.raises(SecureFsError) as ei:
        securefs.copy_regular_file(src, fd, "out.json", 1024)
    assert SECRET not in str(ei.value) and os.listdir(d) == []
    assert ei.value.__cause__ is None and ei.value.__suppress_context__


def test_copy_regular_keyboardinterrupt_removes_partial(tmp_path, cdst, monkeypatch):
    d, fd = cdst
    src = tmp_path / "src.json"
    src.write_bytes(b"abc")

    def ki(f):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fsync", ki)
    with pytest.raises(KeyboardInterrupt):
        securefs.copy_regular_file(src, fd, "out.json", 1024)
    assert os.listdir(d) == []


def test_copy_regular_rejects_bad_dst_name(tmp_path, cdst):
    d, fd = cdst
    (tmp_path / "src.json").write_bytes(b"x")
    with pytest.raises(SecureFsError):
        securefs.copy_regular_file(tmp_path / "src.json", fd, "a/b", 1024)


def test_copy_regular_message_has_no_content(tmp_path, cdst):
    d, fd = cdst
    (tmp_path / "src.json").mkdir()
    with pytest.raises(SecureFsError) as ei:
        securefs.copy_regular_file(tmp_path / "src.json", fd, "out.json", 1024)
    assert "src.json" in str(ei.value)


# ------------------------------------------------- P2 (SEC-042): teto do _copy_backup
@pytest.mark.parametrize("size,ok", [(65536, True), (65537, False)])
def test_copy_backup_size_cap(pair, monkeypatch, size, ok):
    h, c, hfd, cfd = pair
    (h / ".env").write_bytes(b"A" * size)

    def nolink(*a, **k):
        raise OSError(errno.EPERM, "x")

    monkeypatch.setattr(os, "link", nolink)  # força o fallback de cópia
    if ok:
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
        assert (h / ".env").read_bytes() == b"N=1\n"
        return
    with pytest.raises(SecureFsError) as ei:
        securefs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    assert "limite" in str(ei.value) and "AAAA" not in str(ei.value)
    assert (h / ".env").read_bytes() == b"A" * size  # intacto
    assert os.listdir(h) == [".env"]  # sem backup/temporário residual


# ------------------------------------------------- P5: exceções tipadas
def test_secure_read_symlink_raises_typed(tmp_path):
    (tmp_path / "real").write_text("x")
    (tmp_path / "ln").symlink_to(tmp_path / "real")
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(securefs.SymlinkRefusedError):
            securefs.secure_read(fd, "ln")
    finally:
        os.close(fd)


def test_secure_read_non_regular_raises_typed(tmp_path):
    os.mkfifo(tmp_path / "ff", 0o600)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(securefs.NotRegularError):
            securefs.secure_read(fd, "ff")
    finally:
        os.close(fd)


def test_typed_errors_are_securefs_errors():
    assert issubclass(securefs.SymlinkRefusedError, SecureFsError)
    assert issubclass(securefs.NotRegularError, SecureFsError)
