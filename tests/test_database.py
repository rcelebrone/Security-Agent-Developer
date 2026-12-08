from datetime import UTC, datetime

from cve_agent.database import Database
from cve_agent.models import CVEStatus, NormalizedCVE, Severity


def cve(i="CVE-1"):
    return NormalizedCVE(
        cve_id=i,
        source="osv",
        title="t",
        description="d",
        severity=Severity.HIGH,
        cvss_score=8.1,
        published_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_upsert_is_idempotent_and_roundtrips():
    db = Database(":memory:")
    assert db.upsert_cve(cve()) is True
    assert db.upsert_cve(cve()) is False
    assert db.get_cve("CVE-1") == cve()


def test_dedup_by_cve_and_repo():
    db = Database(":memory:")
    assert not db.is_processed("CVE-1", "r")
    db.set_status("CVE-1", "r", CVEStatus.NOT_AFFECTED)
    assert db.is_processed("CVE-1", "r")
    assert not db.is_processed("CVE-1", "other")


def test_pending_approval_is_not_final():
    db = Database(":memory:")
    db.set_status("CVE-1", "r", CVEStatus.PENDING_APPROVAL)
    assert not db.is_processed("CVE-1", "r")


def test_status_update_keeps_pr_url():
    db = Database(":memory:")
    db.set_status("CVE-1", "r", CVEStatus.PR_OPEN, pr_url="https://pr/1")
    db.set_status("CVE-1", "r", CVEStatus.FIXED)
    assert db.list_processing()[0]["pr_url"] == "https://pr/1"
    assert db.status_counts() == {"FIXED": 1}


def test_cursor_and_persistence(tmp_path):
    path = tmp_path / "s.db"
    db = Database(path)
    db.set_cursor("osv", "abc")
    db.set_cursor("osv", "def")
    db.close()
    assert Database(path).get_cursor("osv") == "def"
    assert Database(path).get_cursor("nvd") is None


# --- T023/T024: protocolo por fd antes do connect (ADR D16/E2) --------------------------------
import hashlib  # noqa: E402
import os  # noqa: E402
import signal  # noqa: E402
import sqlite3  # noqa: E402
import stat  # noqa: E402

import pytest  # noqa: E402

from cve_agent import securefs  # noqa: E402


def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


def _sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def test_state_db_symlink_recusado_alvo_intacto(tmp_path):
    alvo = tmp_path / "alvo.bin"
    alvo.write_bytes(b"conteudo-alvo")
    h = _sha(alvo)
    d = tmp_path / "home"
    d.mkdir()
    (d / "state.db").symlink_to(alvo)
    with pytest.raises(securefs.SecureFsError):
        Database(d / "state.db")
    assert _sha(alvo) == h
    assert alvo.read_bytes() == b"conteudo-alvo"


def test_state_db_dangling_recusado(tmp_path):
    d = tmp_path / "home"
    d.mkdir()
    (d / "state.db").symlink_to(tmp_path / "nao-existe")
    with pytest.raises(securefs.SecureFsError):
        Database(d / "state.db")
    assert not (tmp_path / "nao-existe").exists()


def test_state_db_fifo_nao_trava(tmp_path):
    d = tmp_path / "home"
    d.mkdir()
    os.mkfifo(d / "state.db")
    signal.alarm(5)
    try:
        with pytest.raises(securefs.SecureFsError):
            Database(d / "state.db")
    finally:
        signal.alarm(0)


@pytest.mark.parametrize("sat", ["state.db-wal", "state.db-shm", "state.db-journal"])
def test_satelite_symlink_recusado(tmp_path, sat):
    alvo = tmp_path / "alvo.bin"
    alvo.write_bytes(b"x")
    d = tmp_path / "home"
    d.mkdir()
    (d / sat).symlink_to(alvo)
    with pytest.raises(securefs.SecureFsError):
        Database(d / "state.db")
    assert alvo.read_bytes() == b"x"


def test_dono_alheio_recusado(tmp_path, monkeypatch):
    d = tmp_path / "home"
    d.mkdir()
    (d / "state.db").write_bytes(b"")
    real = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: real + 1)
    with pytest.raises(securefs.SecureFsError):
        Database(d / "state.db")


def test_pai_alheio_nao_ganha_chmod(tmp_path):
    d = tmp_path / "outro"
    d.mkdir()
    os.chmod(d, 0o755)
    Database(d / "state.db").close()
    assert _mode(d) == 0o755
    assert _mode(d / "state.db") == 0o600


def test_harden_parent_so_no_home_exato(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    os.chmod(home, 0o755)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    Database(home / "state.db", harden_parent=True).close()
    assert _mode(home) == 0o700
    outro = tmp_path / "outro"
    outro.mkdir()
    os.chmod(outro, 0o755)
    Database(outro / "state.db", harden_parent=True).close()
    assert _mode(outro) == 0o755


def test_default_nao_altera_home_frouxo(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    os.chmod(home, 0o755)
    monkeypatch.setenv("CVE_AGENT_HOME", str(home))
    Database(home / "state.db").close()
    assert _mode(home) == 0o755


def test_caminho_relativo_nao_altera_cwd(tmp_path, monkeypatch):
    os.chmod(tmp_path, 0o755)
    monkeypatch.chdir(tmp_path)
    Database("state.db").close()
    assert _mode(tmp_path) == 0o755
    assert (tmp_path / "state.db").exists()


def test_cria_pai_ausente_0700_e_arquivo_0600(tmp_path):
    p = tmp_path / "a" / "b" / "state.db"
    Database(p).close()
    assert _mode(p) == 0o600
    assert _mode(p.parent) == 0o700


def test_memory_inalterado():
    db = Database(":memory:")
    assert db.status_counts() == {}


def test_troca_do_nome_apos_connect_detectada(tmp_path, monkeypatch):
    d = tmp_path / "home"
    d.mkdir()
    impostor = tmp_path / "impostor.db"
    impostor.write_bytes(b"")
    real_connect = sqlite3.connect

    def evil(target, *a, **kw):
        os.unlink(target)
        os.symlink(impostor, target)
        return real_connect(target, *a, **kw)

    monkeypatch.setattr(sqlite3, "connect", evil)
    with pytest.raises(securefs.SecureFsError):
        Database(d / "state.db")
    assert impostor.read_bytes() == b""


def test_troca_por_arquivo_regular_detectada(tmp_path, monkeypatch):
    d = tmp_path / "home"
    d.mkdir()
    real_connect = sqlite3.connect

    def evil(target, *a, **kw):
        os.unlink(target)
        open(target, "wb").close()  # novo inode
        return real_connect(target, *a, **kw)

    monkeypatch.setattr(sqlite3, "connect", evil)
    with pytest.raises(securefs.SecureFsError):
        Database(d / "state.db")
    assert os.path.getsize(d / "state.db") == 0


def _nfds():
    return len(os.listdir("/proc/self/fd"))


def test_sem_vazamento_de_fd_em_falhas(tmp_path, monkeypatch):
    d = tmp_path / "home"
    d.mkdir()
    Database(d / "state.db").close()
    real_connect = sqlite3.connect

    def evil(target, *a, **kw):
        os.unlink(target)
        open(target, "wb").close()
        return real_connect(target, *a, **kw)

    before = _nfds()
    monkeypatch.setattr(sqlite3, "connect", evil)
    for _ in range(1000):
        with pytest.raises(securefs.SecureFsError):
            Database(d / "state.db")
    monkeypatch.undo()
    # falhas por check_state_files também
    (d / "state.db").unlink()
    (d / "state.db").symlink_to(tmp_path / "x")
    for _ in range(200):
        with pytest.raises(securefs.SecureFsError):
            Database(d / "state.db")
    assert _nfds() <= before


def test_sem_vazamento_em_falha_de_migracao(tmp_path, monkeypatch):
    d = tmp_path / "home"
    before = _nfds()

    def boom(self):
        raise RuntimeError("x")

    monkeypatch.setattr(Database, "_migrate", boom)
    for _ in range(50):
        with pytest.raises(RuntimeError):
            Database(d / "state.db")
    assert _nfds() == before


def test_satelite_wal_0600_apos_uso(tmp_path):
    p = tmp_path / "home" / "state.db"
    db = Database(p)
    db._conn.execute("PRAGMA journal_mode=WAL")
    db.set_cursor("osv", "a")
    assert _mode(str(p) + "-wal") == 0o600
    db.close()
    os.chmod(str(p) + "-wal", 0o644) if os.path.exists(str(p) + "-wal") else None
    Database(p).close()
    wal = str(p) + "-wal"
    if os.path.exists(wal):
        assert _mode(wal) == 0o600


# ---------------------------------------------------------------- P7b / P4
@pytest.mark.parametrize("sat", ["state.db-wal", "state.db-shm"])  # -journal vazio: SQLite remove
def test_satelite_preexistente_frouxo_vira_0600(tmp_path, sat):
    d = tmp_path / "home"
    d.mkdir(mode=0o700)
    s = d / sat
    s.write_bytes(b"")
    os.chmod(s, 0o644)
    Database(d / "state.db").close()
    assert stat.S_IMODE(os.lstat(s).st_mode) == 0o600


def test_database_usa_check_state_files_do_securefs(tmp_path, monkeypatch):
    calls = []

    def fake(dfd, *a, **k):
        calls.append(1)
        raise securefs.SecureFsError("marcador")

    monkeypatch.setattr(securefs, "check_state_files", fake)
    d = tmp_path / "home"
    d.mkdir(mode=0o700)
    with pytest.raises(securefs.SecureFsError, match="marcador"):
        Database(d / "state.db")
    assert calls
    from cve_agent import database

    assert not hasattr(database, "_check_files")  # sem duplicata local
