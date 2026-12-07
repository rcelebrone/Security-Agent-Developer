"""Testes que matam mutantes sobreviventes de ``scripts/mutation-securefs.py`` (task 008, T034).

Cada teste cita o mutante que mata. Offline, sem rede, só o tmp_path.
"""

from __future__ import annotations

import errno
import os
import signal
import stat
import time

import pytest

from cve_agent import securefs
from cve_agent.securefs import KeyFileError, SecureFsError

REAL = {n: getattr(os, n) for n in ("open", "mkdir", "stat", "read", "listdir", "unlink")}
REAL_FSTAT = os.fstat
REAL_FCHMOD = os.fchmod
REAL_REPLACE = os.replace


@pytest.fixture
def dfd(tmp_path):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    yield fd
    os.close(fd)


@pytest.fixture(autouse=True)
def _reset():
    securefs._WARNED.clear()
    yield
    securefs._WARNED.clear()


def _mode(p) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


def _n_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


class _Alarm:
    """Evita que um mutante que trava (FIFO sem O_NONBLOCK/O_DIRECTORY) pendure a suíte."""

    def __enter__(self):
        signal.signal(signal.SIGALRM, self._boom)
        signal.alarm(5)

    def __exit__(self, *exc):
        signal.alarm(0)

    @staticmethod
    def _boom(signum, frame):
        raise AssertionError("operação travou (FIFO aberto sem O_NONBLOCK/O_DIRECTORY?)")


# ---------- modos / umask ----------


def test_create_tmp_modo_0600_sem_fchmod_e_com_umask_restritiva(tmp_path, dfd, monkeypatch):
    """Mata 0o600->0o644@create_tmp (open) e remove fchmod@create_tmp."""
    monkeypatch.setattr(os, "fchmod", lambda *a, **k: None)
    old = os.umask(0)
    try:
        name = securefs.create_tmp(dfd, b"x")
    finally:
        os.umask(old)
    assert _mode(tmp_path / name) == 0o600  # criação já é 0600, mesmo sem fchmod


def test_create_tmp_fchmod_corrige_umask_restritiva(tmp_path, dfd):
    old = os.umask(0o277)  # open() nasceria 0400
    try:
        name = securefs.create_tmp(dfd, b"x")
    finally:
        os.umask(old)
    assert _mode(tmp_path / name) == 0o600


def test_copy_regular_file_modo_0600_open_e_fchmod(tmp_path, dfd, monkeypatch):
    """Mata 0o600->0o644 e remove fchmod em copy_regular_file."""
    src = tmp_path / "src.txt"
    src.write_text("dado")
    monkeypatch.setattr(os, "fchmod", lambda *a, **k: None)
    old = os.umask(0)
    try:
        securefs.copy_regular_file(src, dfd, "dst1")
    finally:
        os.umask(old)
    assert _mode(tmp_path / "dst1") == 0o600
    monkeypatch.undo()
    old = os.umask(0o277)
    try:
        securefs.copy_regular_file(src, dfd, "dst2")
    finally:
        os.umask(old)
    assert _mode(tmp_path / "dst2") == 0o600


def test_precreate_modo_0600_no_open(tmp_path, dfd, monkeypatch):
    """Mata 0o600->0o644 no open de precreate_state_file."""
    monkeypatch.setattr(os, "fchmod", lambda *a, **k: None)
    old = os.umask(0)
    try:
        securefs.precreate_state_file(dfd, "state.db")
    finally:
        os.umask(old)
    assert _mode(tmp_path / "state.db") == 0o600


def test_open_home_fix_mode_detecta_bits_de_grupo(tmp_path):
    """Mata 0o077->0o007 em open_home (só 'outros' seria detectado)."""
    home = tmp_path / "h"
    home.mkdir()
    os.chmod(home, 0o750)
    fd = securefs.open_home(home, fix_mode=True)
    os.close(fd)
    assert _mode(home) == 0o700


def test_rollback_aperta_env_0640_para_0600(tmp_path, dfd, monkeypatch):
    """Mata 0o077->0o007 em _prepare_rollback: .env 0640 restaurado no rollback fica 0600."""
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    os.chmod(env, 0o640)
    calls = {"n": 0}

    def replace(src, dst, **kw):
        calls["n"] += 1
        if calls["n"] == 2:  # cfg
            raise OSError(errno.EIO, "boom")
        return REAL_REPLACE(src, dst, **kw)

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(SecureFsError, match="restaurado"):
        securefs.commit_pair(dfd, ".env", b"A=2\n", dfd, "config.yaml", b"c: 1\n")
    assert env.read_text() == "A=1\n"
    assert _mode(env) == 0o600


# ---------- flags de abertura ----------


def test_create_tmp_nao_reusa_nome_existente(tmp_path, dfd, monkeypatch):
    """Mata remove O_EXCL em create_tmp: nome já existente é recusado e preservado."""
    (tmp_path / ".cve-agent-tmp-fixo").write_text("ORIGINAL")
    monkeypatch.setattr(
        securefs, "_tmp_name", lambda prefix=securefs.TMP_PREFIX: ".cve-agent-tmp-fixo"
    )
    with pytest.raises(SecureFsError):
        securefs.create_tmp(dfd, b"novo")
    assert (tmp_path / ".cve-agent-tmp-fixo").read_text() == "ORIGINAL"


def test_commit_pair_env_symlink_recusado_com_mensagem_de_link(tmp_path, dfd):
    """Mata remove O_NOFOLLOW em _prepare_rollback (mensagem distingue o motivo)."""
    alvo = tmp_path / "alvo"
    alvo.write_text("ALVO")
    os.symlink(alvo, tmp_path / ".env")
    with pytest.raises(SecureFsError, match="link simbólico"):
        securefs.commit_pair(dfd, ".env", b"A=2\n", dfd, "config.yaml", b"c: 1\n")
    assert alvo.read_text() == "ALVO"


def test_commit_pair_env_fifo_nao_trava(tmp_path, dfd):
    """Mata remove O_NONBLOCK em _prepare_rollback."""
    os.mkfifo(tmp_path / ".env")
    with _Alarm(), pytest.raises(SecureFsError, match="não é um arquivo regular"):
        securefs.commit_pair(dfd, ".env", b"A=2\n", dfd, "config.yaml", b"c: 1\n")


def test_open_home_fifo_nao_trava(tmp_path):
    """Mata remove O_DIRECTORY em _OPEN_DIR."""
    os.mkfifo(tmp_path / "fifo")
    with _Alarm(), pytest.raises(SecureFsError):
        securefs.open_home(tmp_path / "fifo")


# ---------- durabilidade (fsync de diretório) ----------


def _spy_dir_fsync(monkeypatch):
    seen: set[tuple[int, int]] = set()
    real = os.fsync

    def fsync(fd):
        st = REAL_FSTAT(fd)
        if stat.S_ISDIR(st.st_mode):
            seen.add((st.st_dev, st.st_ino))
        return real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    return seen


def test_commit_pair_fsync_dos_diretorios_env_e_cfg(tmp_path, monkeypatch):
    """Mata remove _fsync_dir() em commit_pair (env e cfg em diretórios distintos)."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = os.open(tmp_path / "a", os.O_RDONLY | os.O_DIRECTORY)
    b = os.open(tmp_path / "b", os.O_RDONLY | os.O_DIRECTORY)
    seen = _spy_dir_fsync(monkeypatch)
    try:
        securefs.commit_pair(a, ".env", b"A=1\n", b, "config.yaml", b"c: 1\n")
    finally:
        os.close(a)
        os.close(b)
    assert len(seen) == 2


def test_key_publish_fsync_do_diretorio(dfd, monkeypatch):
    """Mata remove _fsync_dir() em _publish_key."""
    seen = _spy_dir_fsync(monkeypatch)
    securefs.load_or_create_key(dfd)
    assert len(seen) == 1


# ---------- limpeza em falha ----------


def test_precreate_remove_arquivo_criado_se_fchmod_falha(tmp_path, dfd, monkeypatch):
    """Mata remove _unlink_quiet e BaseException->Exception em precreate_state_file."""

    def boom(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fchmod", boom)
    with pytest.raises(KeyboardInterrupt):
        securefs.precreate_state_file(dfd, "state.db")
    assert not (tmp_path / "state.db").exists()


def test_prepare_rollback_nao_vaza_backup_se_fchmod_falha(tmp_path, dfd, monkeypatch):
    """Mata remove _unlink_quiet e BaseException->Exception em _prepare_rollback."""
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    os.chmod(env, 0o644)

    def boom(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fchmod", boom)
    with pytest.raises(KeyboardInterrupt):
        securefs.commit_pair(dfd, ".env", b"A=2\n", dfd, "config.yaml", b"c: 1\n")
    assert not [n for n in os.listdir(tmp_path) if n.startswith(securefs.BAK_PREFIX)]


def _interrupt_fstat_once(monkeypatch):
    state = {"armed": True}

    def fstat(fd):
        if state["armed"]:
            state["armed"] = False
            raise KeyboardInterrupt
        return REAL_FSTAT(fd)

    monkeypatch.setattr(os, "fstat", fstat)


def test_open_home_fecha_fd_em_interrupcao(tmp_path, monkeypatch):
    """Mata BaseException->Exception em open_home."""
    before = _n_fds()
    _interrupt_fstat_once(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        securefs.open_home(tmp_path)
    monkeypatch.undo()
    assert _n_fds() == before


def test_open_dir_plain_fecha_fd_em_interrupcao(tmp_path, monkeypatch):
    """Mata BaseException->Exception em open_dir_plain."""
    before = _n_fds()
    _interrupt_fstat_once(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        securefs.open_dir_plain(tmp_path)
    monkeypatch.undo()
    assert _n_fds() == before


def test_open_child_dir_fecha_fd_em_interrupcao(tmp_path, dfd, monkeypatch):
    """Mata BaseException->Exception em open_child_dir."""
    (tmp_path / "sub").mkdir()
    before = _n_fds()
    _interrupt_fstat_once(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        securefs.open_child_dir(dfd, "sub")
    monkeypatch.undo()
    assert _n_fds() == before


def test_commit_pair_remove_orfaos_tambem_no_diretorio_do_cfg(tmp_path):
    """Mata remove remove_orphans() do cfg_dfd e cfg_dfd != env_dfd -> ==."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    orphan = tmp_path / "b" / f"{securefs.TMP_PREFIX}velho"
    orphan.write_text("x")
    old = time.time() - 10 * securefs.ORPHAN_MAX_AGE_S
    os.utime(orphan, (old, old))
    a = os.open(tmp_path / "a", os.O_RDONLY | os.O_DIRECTORY)
    b = os.open(tmp_path / "b", os.O_RDONLY | os.O_DIRECTORY)
    try:
        securefs.commit_pair(a, ".env", b"A=1\n", b, "config.yaml", b"c: 1\n")
    finally:
        os.close(a)
        os.close(b)
    assert not orphan.exists()


def test_remove_orphans_exige_dono(tmp_path, dfd, monkeypatch):
    """Mata remoção da checagem de dono em remove_orphans."""
    orphan = tmp_path / f"{securefs.TMP_PREFIX}alheio"
    orphan.write_text("x")
    old = time.time() - 10 * securefs.ORPHAN_MAX_AGE_S
    os.utime(orphan, (old, old))
    monkeypatch.setattr(os, "getuid", lambda: os.stat(tmp_path).st_uid + 1)
    securefs.remove_orphans(dfd)
    assert orphan.exists()


# ---------- erros de E/S traduzidos (mensagem fixa) ----------


def test_fstatat_nofollow_traduz_oserror(dfd, monkeypatch):
    """Mata except OSError->KeyError em fstatat_nofollow."""

    def stat_(path, *a, **k):
        if k.get("dir_fd") is not None:
            raise OSError(errno.EACCES, "x")
        return REAL["stat"](path, *a, **k)

    monkeypatch.setattr(os, "stat", stat_)
    with pytest.raises(SecureFsError, match="EACCES"):
        securefs.fstatat_nofollow(dfd, "x")


def test_secure_read_traduz_erro_de_leitura(tmp_path, dfd, monkeypatch):
    """Mata except OSError->KeyError no laço de leitura de secure_read."""
    (tmp_path / "f").write_text("abc")

    def read(fd, n):
        raise OSError(errno.EIO, "x")

    monkeypatch.setattr(os, "read", read)
    with pytest.raises(SecureFsError, match="EIO"):
        securefs.secure_read(dfd, "f")


def test_copy_regular_file_traduz_erro_de_leitura(tmp_path, dfd, monkeypatch):
    """Mata except OSError->KeyError no laço de leitura de copy_regular_file."""
    (tmp_path / "f").write_text("abc")

    def read(fd, n):
        raise OSError(errno.EIO, "x")

    monkeypatch.setattr(os, "read", read)
    with pytest.raises(SecureFsError, match="EIO"):
        securefs.copy_regular_file(tmp_path / "f", dfd, "d")


def test_remove_orphans_tolera_listdir_e_stat_com_erro(tmp_path, dfd, monkeypatch):
    """Mata except OSError->KeyError em remove_orphans (listdir e stat/unlink por item)."""
    (tmp_path / f"{securefs.TMP_PREFIX}x").write_text("x")

    def listdir(p):
        raise OSError(errno.EIO, "x")

    monkeypatch.setattr(os, "listdir", listdir)
    securefs.remove_orphans(dfd)  # não levanta
    monkeypatch.undo()

    def stat_(path, *a, **k):
        if k.get("dir_fd") is not None:
            raise OSError(errno.EIO, "x")
        return REAL["stat"](path, *a, **k)

    monkeypatch.setattr(os, "stat", stat_)
    securefs.remove_orphans(dfd)  # não levanta


def test_remove_if_same_unlink_com_erro_devolve_false(tmp_path, dfd, monkeypatch):
    """Mata except OSError->KeyError no unlink de remove_if_same."""
    p = tmp_path / "state.db"
    p.write_text("x")
    st = os.stat(p)

    def unlink(path, *a, **k):
        raise OSError(errno.EPERM, "x")

    monkeypatch.setattr(os, "unlink", unlink)
    assert securefs.remove_if_same(dfd, "state.db", (st.st_dev, st.st_ino)) is False


def test_rollback_backup_names_tolera_listdir_com_erro(dfd, monkeypatch):
    """Mata except OSError->KeyError em rollback_backup_names."""

    def listdir(p):
        raise OSError(errno.EIO, "x")

    monkeypatch.setattr(os, "listdir", listdir)
    assert securefs.rollback_backup_names(dfd) == []


# ---------- corridas simuladas em mkdir ----------


def test_mkdir_ancestors_tolera_corrida_de_criacao(tmp_path, monkeypatch):
    """Mata except FileExistsError->KeyError em _mkdir_ancestors."""
    state = {"first": True}

    def mkdir(path, mode=0o777, *, dir_fd=None):
        if dir_fd is None and state["first"]:
            state["first"] = False
            REAL["mkdir"](path, mode)
            raise FileExistsError(errno.EEXIST, "corrida")
        return REAL["mkdir"](path, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "mkdir", mkdir)
    fd = securefs.open_home(tmp_path / "x" / "home", create=True)
    os.close(fd)
    assert (tmp_path / "x" / "home").is_dir()


def _mkdir_fails(exc):
    def mkdir(path, mode=0o777, *, dir_fd=None):
        if dir_fd is not None:
            raise exc
        return REAL["mkdir"](path, mode)

    return mkdir


def test_open_final_mkdir_existente_vira_erro_de_link(tmp_path, monkeypatch):
    """Mata except FileExistsError->KeyError em _open_final."""
    monkeypatch.setattr(os, "mkdir", _mkdir_fails(FileExistsError(errno.EEXIST, "x")))
    with pytest.raises(SecureFsError, match="link simbólico ou não é um diretório seu"):
        securefs.open_home(tmp_path / "novo", create=True)


def test_open_final_mkdir_erro_vira_securefs_error(tmp_path, monkeypatch):
    """Mata except OSError->KeyError em _open_final (mkdir)."""
    monkeypatch.setattr(os, "mkdir", _mkdir_fails(PermissionError(errno.EACCES, "x")))
    with pytest.raises(SecureFsError, match="não foi possível criar"):
        securefs.open_home(tmp_path / "novo", create=True)


def test_open_final_reabertura_com_erro_vira_securefs_error(tmp_path, monkeypatch):
    """Mata except OSError->KeyError na reabertura pós-mkdir em _open_final."""
    state = {"n": 0}

    def open_(path, flags, *a, **k):
        if str(path).endswith("novo"):
            state["n"] += 1
            if state["n"] == 2:
                raise OSError(errno.EIO, "x")
        return REAL["open"](path, flags, *a, **k)

    monkeypatch.setattr(os, "open", open_)
    with pytest.raises(SecureFsError, match="EIO"):
        securefs.open_home(tmp_path / "novo", create=True)


def test_open_child_dir_mkdir_existente_vira_erro_de_link(tmp_path, dfd, monkeypatch):
    """Mata except FileExistsError->KeyError em open_child_dir."""
    monkeypatch.setattr(os, "mkdir", _mkdir_fails(FileExistsError(errno.EEXIST, "x")))
    with pytest.raises(SecureFsError, match="link simbólico ou não é um diretório seu"):
        securefs.open_child_dir(dfd, "sub", create=True)


# ---------- approval.key ----------


def test_key_min_bytes_maior_gera_chave_do_tamanho_pedido(dfd):
    """Mata max(32, min_bytes)->min."""
    assert len(securefs.load_or_create_key(dfd, "k64", min_bytes=64)) == 64
    assert len(securefs.load_or_create_key(dfd, "k16", min_bytes=16)) == 32


def test_key_in_home_default_exige_32_bytes(tmp_path):
    """Mata min_bytes default 32->16 em load_or_create_key_in_home."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    key = home / "approval.key"
    key.write_text("ab" * 16)  # 16 bytes
    os.chmod(key, 0o600)
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key_in_home(home)


def test_key_arquivo_grande_demais_e_fatal_sem_aviso(tmp_path, dfd, capsys):
    """Mata max_bytes=4096->grande e strict=True->False em _read_key."""
    key = tmp_path / "approval.key"
    key.write_text("ab" * 3000)  # 6000 chars hex válidos, > 4096
    os.chmod(key, 0o600)
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd)
    assert capsys.readouterr().err == ""
    key.write_bytes(b"\xff\xfe" * 40)  # não-UTF-8
    with pytest.raises(KeyFileError):
        securefs.load_or_create_key(dfd)
    assert capsys.readouterr().err == ""


# ---------- commit_pair: fases divergentes ----------


def test_commit_pair_ambos_publicados_com_excecao_e_divergente(tmp_path, dfd, monkeypatch):
    """Mata diverged=True->False (combinação inesperada: ambos consumidos + Exception)."""
    calls = {"n": 0}

    def replace(src, dst, **kw):
        calls["n"] += 1
        REAL_REPLACE(src, dst, **kw)
        if calls["n"] == 2:
            raise OSError(errno.EIO, "x")

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(SecureFsError, match="divergente"):
        securefs.commit_pair(dfd, ".env", b"A=2\n", dfd, "config.yaml", b"c: 1\n")


def test_commit_pair_sem_identidade_do_tmp_e_divergente(tmp_path, dfd, monkeypatch):
    """Mata diverged=True->False quando não há backup nem identidade do .env novo."""
    real = securefs.fstatat_nofollow
    once = {"armed": True}

    def fake(d, name):
        if once["armed"] and name.startswith(securefs.TMP_PREFIX):
            once["armed"] = False  # só a captura da identidade; _present usa a real
            return None
        return real(d, name)

    monkeypatch.setattr(securefs, "fstatat_nofollow", fake)
    calls = {"n": 0}

    def replace(src, dst, **kw):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError(errno.EIO, "x")
        return REAL_REPLACE(src, dst, **kw)

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(SecureFsError, match="divergente"):
        securefs.commit_pair(dfd, ".env", b"A=2\n", dfd, "config.yaml", b"c: 1\n")


# ---------- validação de nome e pré-requisito dir_fd ----------

_BAD = "../fuga"


def test_write_atomic_nome_invalido(dfd):
    """Mata _check_simple_name no-op em write_atomic."""
    with pytest.raises(SecureFsError, match="nome de arquivo inválido"):
        securefs.write_atomic(dfd, _BAD, b"x")


def test_precreate_nome_invalido(dfd):
    """Mata _check_simple_name no-op em precreate_state_file."""
    with pytest.raises(SecureFsError, match="nome de arquivo inválido"):
        securefs.precreate_state_file(dfd, _BAD)


def test_remove_if_same_nome_invalido(dfd):
    """Mata _check_simple_name no-op em remove_if_same."""
    with pytest.raises(SecureFsError, match="nome de arquivo inválido"):
        securefs.remove_if_same(dfd, _BAD, (0, 0))


def test_copy_regular_file_nome_destino_invalido(tmp_path, dfd):
    """Mata _check_simple_name no-op em copy_regular_file."""
    (tmp_path / "s").write_text("x")
    with pytest.raises(SecureFsError, match="nome de arquivo inválido"):
        securefs.copy_regular_file(tmp_path / "s", dfd, _BAD)


def test_load_or_create_key_nome_invalido(dfd):
    """Mata _check_simple_name no-op em load_or_create_key."""
    with pytest.raises(SecureFsError, match="nome de arquivo inválido"):
        securefs.load_or_create_key(dfd, _BAD)


def test_commit_pair_nomes_invalidos(tmp_path, dfd):
    """Mata _check_simple_name no-op (env e cfg) em commit_pair."""
    with pytest.raises(SecureFsError, match="nome de arquivo inválido"):
        securefs.commit_pair(dfd, _BAD, b"a", dfd, "config.yaml", b"b")
    with pytest.raises(SecureFsError, match="nome de arquivo inválido"):
        securefs.commit_pair(dfd, ".env", b"a", dfd, "a/b", b"b")
    assert not (tmp_path / ".env").exists()


def test_sem_dir_fd_e_fail_closed(tmp_path, dfd, monkeypatch):
    """Mata require_dir_fd no-op em open_dir_plain, open_child_dir e commit_pair."""
    monkeypatch.setattr(os, "supports_dir_fd", set())
    with pytest.raises(SecureFsError, match="plataforma sem suporte"):
        securefs.open_dir_plain(tmp_path)
    with pytest.raises(SecureFsError, match="plataforma sem suporte"):
        securefs.open_child_dir(dfd, "sub")
    with pytest.raises(SecureFsError, match="plataforma sem suporte"):
        securefs.commit_pair(dfd, ".env", b"a", dfd, "config.yaml", b"b")
