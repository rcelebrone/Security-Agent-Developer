"""E/S segura do home do setup (ADR 001, D1-D6, D11).

Única porta de acesso ao home: toda operação após ``open_home`` usa ``dir_fd=`` com nomes
simples. Só stdlib; não importa de ``setup_wizard``. Mensagens de erro nunca contêm conteúdo
de arquivos, valores de segredos nem ``str(exc)``.
"""

from __future__ import annotations

import errno
import os
import re
import secrets
import shlex
import stat
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

try:  # POSIX; ausente => commit_pair segue sem lock (aviso)
    import fcntl
except ImportError:  # pragma: no cover - plataforma sem fcntl
    fcntl = None  # type: ignore[assignment]

TMP_PREFIX = ".cve-agent-tmp-"
BAK_PREFIX = ".cve-agent-rollback-"
_SAT = ("-wal", "-shm", "-journal")
STATE_FILES = ("state.db", "state.db-wal", "state.db-shm", "state.db-journal")
DEFAULT_MAX_BYTES = 65536
_BAK_NAME_RE = re.compile(r"\.cve-agent-rollback-[0-9a-f]{16}")
MAX_LISTED_BACKUPS = 5
ORPHAN_MAX_AGE_S = 3600

_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# os.replace não consta em supports_dir_fd, mas compartilha o suporte de os.rename.
_REQUIRED_DIR_FD = (os.open, os.rename, os.unlink, os.link, os.mkdir)


class SecureFsError(Exception):
    """Falha de E/S segura. A mensagem é sempre fixa e sem dados sensíveis."""


class KeyFileError(SecureFsError):
    """``approval.key`` inválida/insegura/inacessível. Fatal, mensagem fixa (D15)."""


class SymlinkRefusedError(SecureFsError):
    """Alvo é link simbólico (recusado). Chamadores decidem pelo tipo, nunca pelo texto."""


class NotRegularError(SecureFsError):
    """Alvo existe mas não é arquivo regular (FIFO, diretório, dispositivo...)."""


class InsecureModeError(SecureFsError):
    """Arquivo com bits de grupo/outros proibidos (ex.: ``.env`` fora de 0600)."""


def _fail(msg: str) -> SecureFsError:
    return SecureFsError(msg)


def _errname(code: int | None) -> str:
    return errno.errorcode.get(code or 0, "EIO")


def require_dir_fd() -> None:
    """Pré-requisito fail-closed: ``dir_fd`` suportado nas operações usadas (D1)."""
    supported = os.supports_dir_fd
    if not all(fn in supported for fn in _REQUIRED_DIR_FD) or not hasattr(os, "O_NOFOLLOW"):
        raise _fail("plataforma sem suporte a dir_fd/O_NOFOLLOW; o setup seguro não é suportado")


def sanitize_path(path: str | os.PathLike[str]) -> str:
    """Escapa caracteres de controle para uso em avisos/erros."""
    out = []
    for ch in os.fspath(path):
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(
                ch.encode("unicode_escape").decode("ascii")
                if ch in "\n\r\t"
                else f"\\x{ord(ch):02x}"
            )
        else:
            out.append(ch)
    return "".join(out)


def quote_path(path: str | os.PathLike[str]) -> str:
    """Caminho sanitizado e protegido por ``shlex.quote`` (para ``chmod 600 ...``)."""
    return shlex.quote(sanitize_path(path))


def home_path() -> Path:
    """``CVE_AGENT_HOME`` (ou ``~/.cve-agent``) como caminho absoluto, sem ``realpath``.

    Vazio/só espaços conta como não definido (``.strip()`` apenas decide isso: o valor usado
    não é alterado). ``HOME`` indefinido levanta erro fixo.
    """
    raw = os.environ.get("CVE_AGENT_HOME")
    if raw is None or not raw.strip():
        try:
            raw = str(Path.home() / ".cve-agent")
        except (RuntimeError, KeyError, OSError):
            raise _fail("HOME indefinido; defina HOME ou CVE_AGENT_HOME") from None
    return Path(os.path.abspath(raw))


_WARNED: set[str] = set()


def _warn(msg: str) -> None:
    print(msg, file=sys.stderr)


def _warn_once(key: str, msg: str) -> None:
    if key not in _WARNED:
        _WARNED.add(key)
        _warn(msg)


def _check_simple_name(name: str) -> None:
    if not name or "/" in name or name in (".", "..") or "\x00" in name:
        raise _fail("nome de arquivo inválido")


def _mkdir_ancestors(path: str) -> int:
    """Cria ancestrais ausentes com 0700 e devolve fd do pai (seguindo pais existentes)."""
    parent = os.path.dirname(path)
    missing: list[str] = []
    cur = parent
    while cur and not os.path.isdir(cur):
        missing.append(cur)
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    for p in reversed(missing):
        try:
            os.mkdir(p, 0o700)
        except FileExistsError:
            pass
    return os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)


def _open_final(path: str, create: bool, shown: str) -> int:
    try:
        return os.open(path, _OPEN_DIR)
    except FileNotFoundError:
        if not create:
            if os.path.islink(path):
                raise _fail(_not_dir_msg(shown)) from None
            raise
        if os.path.islink(path):  # dangling
            raise _fail(_not_dir_msg(shown)) from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise _fail(_not_dir_msg(shown)) from None
        raise _fail(f"não foi possível abrir {shown} ({_errname(exc.errno)})") from None
    # criar e reabrir pelo mesmo open (nunca confiar no retorno do mkdir)
    pfd = _mkdir_ancestors(path)
    try:
        try:
            os.mkdir(os.path.basename(path), 0o700, dir_fd=pfd)
        except FileExistsError:
            raise _fail(_not_dir_msg(shown)) from None
        except OSError as exc:
            raise _fail(f"não foi possível criar {shown} ({_errname(exc.errno)})") from None
    finally:
        os.close(pfd)
    try:
        return os.open(path, _OPEN_DIR)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise _fail(_not_dir_msg(shown)) from None
        raise _fail(f"não foi possível abrir {shown} ({_errname(exc.errno)})") from None


def _not_dir_msg(shown: str) -> str:
    return (
        f"{shown} é um link simbólico ou não é um diretório seu; "
        "aponte CVE_AGENT_HOME para o destino real"
    )


def open_home(
    path: str | os.PathLike[str] | None = None,
    *,
    create: bool = False,
    fix_mode: bool = False,
    warn_once_key: str | None = None,
) -> int:
    """Abre o home por fd (D1/D2). Levanta ``FileNotFoundError`` se ausente e ``create=False``.

    Com ``warn_once_key`` o aviso de correção de modo sai no máximo 1x por processo e chave.
    """
    require_dir_fd()
    p = os.path.abspath(os.fspath(path)) if path is not None else str(home_path())
    shown = sanitize_path(p)
    fd = _open_final(p, create, shown)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise _fail(_not_dir_msg(shown))
        if fix_mode and st.st_mode & 0o077:
            os.fchmod(fd, 0o700)
            msg = (
                "aviso: permissões do home corrigidas para 0700; "
                "se havia segredos, considere rotacioná-los"
            )
            if warn_once_key is None:
                _warn(msg)
            else:
                _warn_once(warn_once_key, msg)
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_dir_plain(
    path: str | os.PathLike[str],
    *,
    create: bool = False,
    home_fd: int | None = None,
    require_owner: bool = False,
) -> int:
    """Abre diretório externo (``--config``) sem fchmod; dono só é exigido com ``require_owner`` (D2).

    Se for o mesmo diretório de ``home_fd``, devolve o próprio ``home_fd`` (não fechar duas vezes).
    """
    require_dir_fd()
    p = os.path.abspath(os.fspath(path))
    shown = sanitize_path(p)
    fd = _open_final(p, create, shown)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or (require_owner and st.st_uid != os.getuid()):
            raise _fail(_not_dir_msg(shown))
        if home_fd is not None:
            hst = os.fstat(home_fd)
            if (hst.st_dev, hst.st_ino) == (st.st_dev, st.st_ino):
                os.close(fd)
                return home_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_child_dir(dfd: int, name: str, *, create: bool = False, shown: str | None = None) -> int:
    """Abre (ou cria 0700) subdiretório de ``dfd`` sem seguir link; dono = uid (D8a)."""
    require_dir_fd()
    _check_simple_name(name)
    label = sanitize_path(shown if shown is not None else name)
    for attempt in range(2):
        try:
            fd = os.open(name, _OPEN_DIR, dir_fd=dfd)
            break
        except FileNotFoundError:
            if not create or attempt:
                raise
            try:
                os.mkdir(name, 0o700, dir_fd=dfd)
            except FileExistsError:  # symlink dangling apareceu entre o open e o mkdir
                raise _fail(_not_dir_msg(label)) from None
            except OSError as exc:
                raise _fail(f"não foi possível criar {label} ({_errname(exc.errno)})") from None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise _fail(_not_dir_msg(label)) from None
            raise _fail(f"não foi possível abrir {label} ({_errname(exc.errno)})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise _fail(_not_dir_msg(label))
    except BaseException:
        os.close(fd)
        raise
    return fd


def fstatat_nofollow(dfd: int, name: str) -> os.stat_result | None:
    """``fstatat`` sem seguir link; ``None`` se não existir."""
    _check_simple_name(name)
    try:
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _fail(f"não foi possível inspecionar o arquivo ({_errname(exc.errno)})") from None


def check_state_files(dfd: int, db_name: str = "state.db") -> None:
    """Banco e satélites do SQLite: regulares e do uid, sem seguir link (D8d, D16).

    Usa só ``fstatat`` (nunca abre; FIFO não trava). Inclui symlink dangling. ``db_name``
    default = ``state.db`` (satélites ``-wal/-shm/-journal`` derivados do nome).
    """
    names = STATE_FILES if db_name == "state.db" else (db_name, *(db_name + x for x in _SAT))
    for name in names:
        st = fstatat_nofollow(dfd, name)
        if st is None:
            continue
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularError(
                f"{name} no home não é um arquivo regular (link simbólico?); recusado"
            )
        if st.st_uid != os.getuid():
            raise _fail(f"{name} no home pertence a outro usuário; recusado")


def secure_read(
    dfd: int,
    name: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    require_owner: bool = True,
    strict: bool = True,
    display: str | None = None,
    forbid_mode_bits: int = 0,
) -> str | None:
    """Lê texto UTF-8 estrito (D4). ``None`` se ausente (ou, com ``strict=False``, inválido).

    Symlink, não-regular e dono errado sempre levantam ``SecureFsError``. Não-UTF-8 e
    excesso de tamanho levantam com ``strict=True`` e avisam (retornando ``None``) senão.
    """
    _check_simple_name(name)
    shown = quote_path(display if display is not None else name)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SymlinkRefusedError(f"{shown} é um link simbólico; recusado") from None
        raise _fail(f"não foi possível ler {shown} ({_errname(exc.errno)})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularError(f"{shown} não é um arquivo regular; recusado")
        if require_owner and st.st_uid != os.getuid():
            raise _fail(f"{shown} pertence a outro usuário; recusado")
        if st.st_mode & forbid_mode_bits:
            raise InsecureModeError(f"{shown} com permissões inseguras; recusado")
        chunks: list[bytes] = []
        total = 0
        too_big = st.st_size > max_bytes
        while not too_big:
            try:
                chunk = os.read(fd, max_bytes + 1 - total)
            except OSError as exc:
                raise _fail(f"não foi possível ler {shown} ({_errname(exc.errno)})") from None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            too_big = total > max_bytes
        if too_big:
            _invalid(
                strict,
                f"{shown} excede o limite de {max_bytes} bytes",
                "ignorado (muito grande)",
                shown,
            )
            return None
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError:
            _invalid(
                strict,
                f"{shown} não é UTF-8 válido",
                "ignorado (não é UTF-8 válido); recrie com cve-agent setup",
                shown,
            )
            return None
    finally:
        os.close(fd)


def _invalid(strict: bool, err_msg: str, warn_tail: str, shown: str) -> None:
    if strict:
        raise _fail(err_msg) from None
    _warn(f"aviso: {shown} {warn_tail}")


def _tmp_name(prefix: str = TMP_PREFIX) -> str:
    return f"{prefix}{secrets.token_hex(8)}"


def _unlink_quiet(dfd: int, name: str | None) -> None:
    if name is None:
        return
    try:
        os.unlink(name, dir_fd=dfd)
    except OSError:
        pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def create_tmp(dfd: int, data: bytes, prefix: str = TMP_PREFIX) -> str:
    """Cria temporário 0600 com ``data`` e fsync (D5). Em falha, remove o que criou."""
    name = _tmp_name(prefix)
    try:
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dfd,
        )
    except OSError as exc:
        raise _fail(f"não foi possível criar temporário ({_errname(exc.errno)})") from None
    try:
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        _unlink_quiet(dfd, name)
        raise
    return name


def _fsync_dir(dfd: int) -> None:
    try:
        os.fsync(dfd)
    except OSError:
        pass


def write_atomic(dfd: int, name: str, data: bytes) -> None:
    """Grava ``name`` de forma atômica via temporário + ``replace`` (D5)."""
    _check_simple_name(name)
    tmp = create_tmp(dfd, data)
    try:
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None  # type: ignore[assignment]
    finally:
        _unlink_quiet(dfd, tmp)
    _fsync_dir(dfd)


def remove_orphans(dfd: int, max_age_s: float = ORPHAN_MAX_AGE_S) -> None:
    """Remove temporários órfãos antigos (regulares, do uid). Best-effort."""
    try:
        names = os.listdir(dfd)
    except OSError:
        return
    limit = time.time() - max_age_s
    for name in names:
        if not name.startswith(TMP_PREFIX):
            continue
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_mtime < limit:
                os.unlink(name, dir_fd=dfd)
        except OSError:
            continue


def precreate_state_file(dfd: int, name: str) -> tuple[bool, tuple[int, int]]:
    """Pré-cria ``name`` (0600) por fd e devolve ``(criado_por_mim, (st_dev, st_ino))``.

    ``O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK``: o sucesso prova "criado por esta execução".
    ``EEXIST`` reabre sem ``O_CREAT`` (marca preexistente); exige ``S_ISREG`` e dono = uid e
    aplica ``fchmod 0600`` por fd. Symlink (inclusive dangling) e FIFO são recusados sem
    seguir/travar.
    """
    _check_simple_name(name)
    base = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    created = True
    try:
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | base, 0o600, dir_fd=dfd)
        except FileExistsError:
            created = False
            fd = os.open(name, os.O_RDONLY | base, dir_fd=dfd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SymlinkRefusedError(f"{name} no home é um link simbólico; recusado") from None
        raise _fail(f"não foi possível preparar {name} ({_errname(exc.errno)})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularError(f"{name} no home não é um arquivo regular; recusado")
        if st.st_uid != os.getuid():
            raise _fail(f"{name} no home pertence a outro usuário; recusado")
        os.fchmod(fd, 0o600)
        return created, (st.st_dev, st.st_ino)
    except BaseException:
        if created:
            _unlink_quiet(dfd, name)
        raise
    finally:
        os.close(fd)


def remove_if_same(dfd: int, name: str, ident: tuple[int, int]) -> bool:
    """Remove ``name`` só se for regular e ``(st_dev, st_ino) == ident`` (nunca segue link).

    Devolve ``True`` se removeu. Para ``state.db`` remove também ``-wal/-shm/-journal``, e só
    depois de o principal ter sido removido: satélite regular do uid é removido; symlink é
    desvinculado como link (o alvo nunca é tocado); outros tipos ficam.
    """
    _check_simple_name(name)
    st = fstatat_nofollow(dfd, name)
    if st is None or not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != ident:
        return False
    try:
        os.unlink(name, dir_fd=dfd)
    except OSError:
        return False
    if name == STATE_FILES[0]:
        for sat in STATE_FILES[1:]:
            try:
                sst = fstatat_nofollow(dfd, sat)
                if sst is None:
                    continue
                if stat.S_ISLNK(sst.st_mode) or (
                    stat.S_ISREG(sst.st_mode) and sst.st_uid == os.getuid()
                ):
                    os.unlink(sat, dir_fd=dfd)
            except (OSError, SecureFsError):
                continue
    return True


def copy_regular_file(
    src: str | os.PathLike[str],
    dst_dfd: int,
    dst_name: str,
    max_bytes: int = 1_048_576,
) -> None:
    """Copia ``src`` para ``dst_dfd/dst_name`` sem seguir link no arquivo final (D20, SEC-030).

    Origem: ``O_NOFOLLOW|O_NONBLOCK`` (pai é seguido: dotfiles com diretório symlinkado são
    comuns), ``fstat`` no mesmo fd (regular, dono = uid), leitura limitada a ``max_bytes``.
    Destino: ``O_CREAT|O_EXCL|O_NOFOLLOW`` 0600 + ``fchmod`` (independe da umask); parcial é
    removido em qualquer falha (inclusive ``BaseException``). Origem ausente levanta
    ``FileNotFoundError``; qualquer outra recusa levanta ``SecureFsError`` de mensagem fixa
    (sem conteúdo).
    """
    _check_simple_name(dst_name)
    shown = quote_path(src)
    try:
        sfd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise FileNotFoundError(errno.ENOENT, "origem ausente") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SymlinkRefusedError(f"{shown} é um link simbólico; cópia recusada") from None
        raise _fail(f"não foi possível ler {shown} ({_errname(exc.errno)})") from None
    try:
        st = os.fstat(sfd)
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularError(f"{shown} não é um arquivo regular; cópia recusada")
        if st.st_uid != os.getuid():
            raise _fail(f"{shown} pertence a outro usuário; cópia recusada")
        if st.st_size > max_bytes:
            raise _fail(f"{shown} excede o limite de {max_bytes} bytes; cópia recusada")
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(sfd, max_bytes + 1 - total)
            except OSError as exc:
                raise _fail(f"não foi possível ler {shown} ({_errname(exc.errno)})") from None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise _fail(f"{shown} excede o limite de {max_bytes} bytes; cópia recusada")
    finally:
        os.close(sfd)
    data = b"".join(chunks)
    del chunks
    try:
        dfd = os.open(
            dst_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dst_dfd,
        )
    except OSError as exc:
        raise _fail(f"não foi possível criar a cópia de {shown} ({_errname(exc.errno)})") from None
    try:
        try:
            os.fchmod(dfd, 0o600)
            _write_all(dfd, data)
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as exc:
        _unlink_quiet(dst_dfd, dst_name)
        raise _fail(f"não foi possível gravar a cópia de {shown} ({_errname(exc.errno)})") from None
    except BaseException:
        _unlink_quiet(dst_dfd, dst_name)
        raise


_KEY_HOME_WARN = "approval-key-home"


def _key_error(name: str, extra: str = "") -> KeyFileError:
    return KeyFileError(
        f"{quote_path(name)} inválido ou inseguro (precisa ser regular, do seu usuário, 0600, "
        "hex de >= 32 bytes); remova o arquivo para gerar uma nova chave "
        "(invalida os links de aprovação pendentes)" + extra
    )


_FORMAT_HINT = (
    "; motivo: formato (esperado hex puro com no máx. uma quebra de linha final; "
    "sem CRLF, espaços ou outros caracteres)"
)


def _read_key(dfd: int, name: str, min_bytes: int) -> bytes | None:
    """Chave existente (bytes) ou ``None`` se ausente; ``KeyFileError`` fixa em qualquer defeito."""
    bad = False
    text: str | None = None
    try:
        text = secure_read(
            dfd, name, max_bytes=4096, require_owner=True, forbid_mode_bits=0o077, strict=True
        )
    except SecureFsError:
        bad = True
    if bad:
        raise _key_error(name)  # fora do except: sem __context__
    if text is None:
        return None
    hexs = text.removesuffix("\n")
    if re.fullmatch(rf"[0-9a-fA-F]{{{2 * min_bytes},}}", hexs) is None or len(hexs) % 2:
        raise _key_error(name, _FORMAT_HINT)
    return bytes.fromhex(hexs)


def _publish_key(dfd: int, name: str, min_bytes: int) -> bytes | None:
    """Publica chave nova por ``tmp + link`` (atômico/exclusivo). ``None`` = perdeu a corrida."""
    key = secrets.token_bytes(max(32, min_bytes))
    tmp: str | None = None
    unsupported = False
    other: int | None = None
    published = False
    try:
        tmp = create_tmp(dfd, key.hex().encode("ascii"))
        try:
            os.link(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            published = True
        except FileExistsError:
            pass
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.ENOTSUP, errno.EXDEV, errno.ENOSYS):
                unsupported = True
            else:
                other = exc.errno
    finally:
        _unlink_quiet(dfd, tmp)
    if unsupported:
        raise _key_error(
            name,
            "; este sistema de arquivos não suporta link: crie manualmente no home com "
            "`openssl rand -hex 32 > approval.key && chmod 600 approval.key`",
        )
    if other is not None:
        raise _fail(f"não foi possível publicar {quote_path(name)} ({_errname(other)})")
    if published:
        _fsync_dir(dfd)
        return key
    return None


def load_or_create_key(dfd: int, name: str = "approval.key", min_bytes: int = 32) -> bytes:
    """Lê (ou cria sem corrida) a chave HMAC de aprovação em ``dfd`` (D15, SEC-018/019).

    Defeito de qualquer tipo => ``KeyFileError`` fatal de mensagem fixa, sem conteúdo e sem
    ``__context__``. Criação: ``create_tmp`` + ``os.link`` (leitor nunca vê arquivo
    vazio/parcial); ``EEXIST`` relê (no máx. 3 tentativas); ``link`` indisponível => fatal.
    """
    _check_simple_name(name)
    for _ in range(3):
        key = _read_key(dfd, name, min_bytes)
        if key is not None:
            return key
        key = _publish_key(dfd, name, min_bytes)
        if key is not None:
            return key
    raise _key_error(name)


def load_or_create_key_in_home(
    home: str | os.PathLike[str] | None = None,
    name: str = "approval.key",
    min_bytes: int = 32,
) -> bytes:
    """``load_or_create_key`` abrindo o home (``None`` = ``home_path()``) com ``open_home``.

    ``create=True, fix_mode=True``: só o diretório do home é criado/corrigido para 0700
    (ancestrais ausentes nascem 0700; os existentes nunca mudam), aviso 1x por processo.
    ``fix_mode`` só vale para o home exato (``home_path()``); outro caminho nunca é alterado
    (SEC-040). Home de outro uid é fatal. Não usar no caminho de requisição HTTP.
    """
    exact = home is None or str(home) == str(home_path())
    fd = open_home(home, create=True, fix_mode=exact, warn_once_key=_KEY_HOME_WARN)
    try:
        return load_or_create_key(fd, name, min_bytes)
    finally:
        os.close(fd)


def rollback_backup_names(dfd: int, limit: int = MAX_LISTED_BACKUPS) -> list[str]:
    """Nomes de backups de rollback anteriores (validados por regex, ordenados, até ``limit``).

    Nomes fora do formato ``.cve-agent-rollback-<16 hex>`` nunca são devolvidos (podem conter
    sequências de controle/markup plantadas).
    """
    try:
        names = os.listdir(dfd)
    except OSError:
        return []
    return sorted(n for n in names if _BAK_NAME_RE.fullmatch(n))[:limit]


def _warn_previous_backups(dfd: int) -> None:
    names = rollback_backup_names(dfd)
    if not names:
        return
    _warn(
        "aviso: backup(s) de rollback anterior preservado(s) no home: "
        + ", ".join(names)
        + "; confira e remova (contém o .env antigo); "
        "se suspeitar de vazamento, rotacione os segredos"
    )


def _copy_backup(dfd: int, rfd: int) -> str:
    content = b""
    while True:
        chunk = os.read(rfd, DEFAULT_MAX_BYTES + 1 - len(content))
        if not chunk:
            break
        content += chunk
        if len(content) > DEFAULT_MAX_BYTES:
            del content
            raise _fail(f"o .env atual excede o limite de {DEFAULT_MAX_BYTES} bytes; recusado")
    try:
        return create_tmp(dfd, content, BAK_PREFIX)
    finally:
        del content


def _prepare_rollback(dfd: int, env_name: str) -> tuple[str | None, bool]:
    """Devolve (nome do backup, existia). ``None`` + False: não havia .env.

    O backup usa ``BAK_PREFIX`` (nunca removido como órfão), é 0600 e do uid.
    """
    try:
        rfd = os.open(
            env_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd
        )
    except FileNotFoundError:
        return None, False
    except OSError:
        raise _fail("o .env atual é um link simbólico ou ilegível; recusado") from None
    bak: str | None = None
    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularError("o .env atual não é um arquivo regular; recusado")
        if st.st_uid != os.getuid():
            bak = _copy_backup(dfd, rfd)  # inode alheio: cópia nossa (0600, dono = uid)
            return bak, True
        bak = _tmp_name(BAK_PREFIX)
        try:
            os.link(env_name, bak, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
        except OSError:
            bak = _copy_backup(dfd, rfd)
        else:
            bst = fstatat_nofollow(dfd, bak)
            if bst is None or (bst.st_dev, bst.st_ino) != (st.st_dev, st.st_ino):
                _unlink_quiet(dfd, bak)
                bak = None
                raise _fail("o .env mudou durante a preparação; abortado")
            if st.st_mode & 0o077:  # mesmo inode do .env: aperta para 0600 por fd
                os.fchmod(rfd, 0o600)
        return bak, True
    except BaseException:
        _unlink_quiet(dfd, bak)
        raise
    finally:
        os.close(rfd)


def _divergent_msg(bak: str | None) -> str:
    msg = "estado possivelmente divergente: confira .env e config.yaml no home"
    if bak is not None and _BAK_NAME_RE.fullmatch(bak):
        msg += f"; backup do .env anterior preservado como {bak} (remova após conferir)"
    return msg


def _existing(dfd: int, name: str | None) -> str | None:
    """``name`` só se o arquivo ainda existe (o rollback pode ter consumido o backup)."""
    if name is None:
        return None
    try:
        return name if _present(dfd, name) else None
    except SecureFsError:
        return name  # inspeção falhou: na dúvida, cita (o backup é preservado)


def _present(dfd: int, name: str) -> bool:
    """Existência por ``fstatat`` sem seguir link; erro de inspeção levanta ``SecureFsError``."""
    return fstatat_nofollow(dfd, name) is not None


@contextmanager
def _flock_home(dfd: int) -> Iterator[None]:
    """Lock exclusivo não bloqueante no fd do home durante ``commit_pair`` (ADR 001 E10).

    Segundo setup concorrente falha com mensagem fixa. ``flock`` indisponível (módulo ausente
    ou FS sem suporte) => aviso e segue sem lock. O kernel libera o lock em crash.
    """
    locked = False
    if fcntl is None:
        _warn("aviso: lock do home indisponível nesta plataforma; seguindo sem lock")
    else:
        try:
            fcntl.flock(dfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except BlockingIOError:
            raise _fail(
                "outro setup parece estar em andamento no home; aguarde e tente novamente"
            ) from None
        except OSError as exc:
            if exc.errno not in (errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                raise _fail(
                    f"não foi possível obter o lock do home ({_errname(exc.errno)})"
                ) from None
            _warn("aviso: lock do home indisponível neste sistema de arquivos; seguindo sem lock")
    try:
        yield
    finally:
        if locked and fcntl is not None:
            try:
                fcntl.flock(dfd, fcntl.LOCK_UN)
            except OSError:
                pass


def commit_pair(
    env_dfd: int,
    env_name: str,
    env_data: bytes,
    cfg_dfd: int,
    cfg_name: str,
    cfg_data: bytes,
    *,
    before_commit: Callable[[], None] | None = None,
) -> None:
    """Grava ``.env`` e depois ``config.yaml`` com rollback do ``.env`` (D6, D18).

    ``before_commit`` roda após o prepare e antes de qualquer ``replace`` (ex.: criação do
    banco, SEC-011); se levantar, os destinos permanecem intactos.

    Invariante: o resultado é (env antigo, cfg antigo), (env novo, cfg novo) ou "divergente"
    com o backup preservado e mensagem fixa. A fase é inferida do sistema de arquivos (o
    ``replace`` consome o temporário), nunca de flag: erro ou combinação inesperada =
    divergente.
    """
    require_dir_fd()
    _check_simple_name(env_name)
    _check_simple_name(cfg_name)
    with _flock_home(env_dfd):
        _commit_pair_locked(env_dfd, env_name, env_data, cfg_dfd, cfg_name, cfg_data, before_commit)


def _commit_pair_locked(
    env_dfd: int,
    env_name: str,
    env_data: bytes,
    cfg_dfd: int,
    cfg_name: str,
    cfg_data: bytes,
    before_commit: Callable[[], None] | None,
) -> None:
    tmp_env: str | None = None
    tmp_cfg: str | None = None
    bak: str | None = None
    keep_bak = False
    try:
        remove_orphans(env_dfd)
        if cfg_dfd != env_dfd:
            remove_orphans(cfg_dfd)
        _warn_previous_backups(env_dfd)
        bak, _existed = _prepare_rollback(env_dfd, env_name)
        tmp_env = create_tmp(env_dfd, env_data)
        tmp_cfg = create_tmp(cfg_dfd, cfg_data)
        est = fstatat_nofollow(env_dfd, tmp_env)
        env_ident = (est.st_dev, est.st_ino) if est is not None else None
        if before_commit is not None:
            before_commit()
        try:
            os.replace(tmp_env, env_name, src_dir_fd=env_dfd, dst_dir_fd=env_dfd)
            os.replace(tmp_cfg, cfg_name, src_dir_fd=cfg_dfd, dst_dir_fd=cfg_dfd)
        except BaseException as exc:
            diverged = False
            env_new = False
            try:
                env_pending = _present(env_dfd, tmp_env)
                cfg_pending = _present(cfg_dfd, tmp_cfg)
                if env_pending and cfg_pending:
                    pass  # nada publicado: destinos antigos
                elif not env_pending and cfg_pending:
                    env_new = True
                elif not env_pending and not cfg_pending and not isinstance(exc, Exception):
                    pass  # ambos publicados: consistente (novo, novo); só re-propaga
                else:
                    diverged = True
                if env_new:
                    if bak is not None:
                        os.replace(bak, env_name, src_dir_fd=env_dfd, dst_dir_fd=env_dfd)
                        bak = None
                    elif env_ident is None:
                        diverged = True
                    elif not remove_if_same(env_dfd, env_name, env_ident) and _present(
                        env_dfd, env_name
                    ):
                        diverged = True  # .env alheio na janela: nunca removido
            except BaseException:
                diverged = True
            if diverged:
                keep_bak = True
                raise _fail(_divergent_msg(_existing(env_dfd, bak))) from None
            if not isinstance(exc, Exception):
                raise
            if env_new:
                raise _fail("falha ao gravar o config.yaml; .env restaurado") from None
            raise _fail("falha ao gravar o .env; nada foi alterado") from None
        _fsync_dir(env_dfd)
        if cfg_dfd != env_dfd:
            _fsync_dir(cfg_dfd)
    finally:
        _unlink_quiet(env_dfd, tmp_env)
        _unlink_quiet(cfg_dfd, tmp_cfg)
        if not keep_bak:
            _unlink_quiet(env_dfd, bak)
