"""E/S segura do home do setup (ADR 001, D1-D6, D11).

Única porta de acesso ao home: toda operação após ``open_home`` usa ``dir_fd=`` com nomes
simples. Só stdlib; não importa de ``setup_wizard``. Mensagens de erro nunca contêm conteúdo
de arquivos, valores de segredos nem ``str(exc)``.
"""

from __future__ import annotations

import errno
import os
import secrets
import shlex
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path

TMP_PREFIX = ".cve-agent-tmp-"
DEFAULT_MAX_BYTES = 65536
ORPHAN_MAX_AGE_S = 3600

_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# os.replace não consta em supports_dir_fd, mas compartilha o suporte de os.rename.
_REQUIRED_DIR_FD = (os.open, os.rename, os.unlink, os.link, os.mkdir)


class SecureFsError(Exception):
    """Falha de E/S segura. A mensagem é sempre fixa e sem dados sensíveis."""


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
    """``CVE_AGENT_HOME`` (ou ``~/.cve-agent``) como caminho absoluto, sem ``realpath``."""
    raw = os.environ.get("CVE_AGENT_HOME", str(Path.home() / ".cve-agent"))
    return Path(os.path.abspath(raw))


def _warn(msg: str) -> None:
    print(msg, file=sys.stderr)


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
    path: str | os.PathLike[str] | None = None, *, create: bool = False, fix_mode: bool = False
) -> int:
    """Abre o home por fd (D1/D2). Levanta ``FileNotFoundError`` se ausente e ``create=False``."""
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
            _warn(
                "aviso: permissões do home corrigidas para 0700; "
                "se havia segredos, considere rotacioná-los"
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_dir_plain(
    path: str | os.PathLike[str], *, create: bool = False, home_fd: int | None = None
) -> int:
    """Abre diretório externo (``--config``) sem fchmod e sem exigir dono (D2).

    Se for o mesmo diretório de ``home_fd``, devolve o próprio ``home_fd`` (não fechar duas vezes).
    """
    require_dir_fd()
    p = os.path.abspath(os.fspath(path))
    shown = sanitize_path(p)
    fd = _open_final(p, create, shown)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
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
            raise _fail(f"{shown} é um link simbólico; recusado") from None
        raise _fail(f"não foi possível ler {shown} ({_errname(exc.errno)})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _fail(f"{shown} não é um arquivo regular; recusado")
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


def _tmp_name() -> str:
    return f"{TMP_PREFIX}{secrets.token_hex(8)}"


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


def create_tmp(dfd: int, data: bytes) -> str:
    """Cria temporário 0600 com ``data`` e fsync (D5). Em falha, remove o que criou."""
    name = _tmp_name()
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


def _prepare_rollback(dfd: int, env_name: str) -> tuple[str | None, bool]:
    """Devolve (nome do artefato de rollback, existia). ``None`` + False: não havia .env."""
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
            raise _fail("o .env atual não é um arquivo regular; recusado")
        bak = _tmp_name()
        try:
            os.link(env_name, bak, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
        except OSError:
            bak = None
            content = b""
            while True:
                chunk = os.read(rfd, 65536)
                if not chunk:
                    break
                content += chunk
            bak = create_tmp(dfd, content)
            del content
        else:
            bst = fstatat_nofollow(dfd, bak)
            if bst is None or (bst.st_dev, bst.st_ino) != (st.st_dev, st.st_ino):
                _unlink_quiet(dfd, bak)
                bak = None
                raise _fail("o .env mudou durante a preparação; abortado")
        return bak, True
    except BaseException:
        _unlink_quiet(dfd, bak)
        raise
    finally:
        os.close(rfd)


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
    """Grava ``.env`` e depois ``config.yaml`` com rollback do ``.env`` (D6).

    ``before_commit`` roda após o prepare e antes de qualquer ``replace`` (ex.: criação do
    banco, SEC-011); se levantar, os destinos permanecem intactos.
    """
    require_dir_fd()
    _check_simple_name(env_name)
    _check_simple_name(cfg_name)
    tmp_env: str | None = None
    tmp_cfg: str | None = None
    bak: str | None = None
    keep_bak = False
    try:
        remove_orphans(env_dfd)
        if cfg_dfd != env_dfd:
            remove_orphans(cfg_dfd)
        bak, _existed = _prepare_rollback(env_dfd, env_name)
        tmp_env = create_tmp(env_dfd, env_data)
        tmp_cfg = create_tmp(cfg_dfd, cfg_data)
        if before_commit is not None:
            before_commit()
        try:
            os.replace(tmp_env, env_name, src_dir_fd=env_dfd, dst_dir_fd=env_dfd)
        except OSError:
            raise _fail("falha ao gravar o .env; nada foi alterado") from None
        tmp_env = None
        try:
            os.replace(tmp_cfg, cfg_name, src_dir_fd=cfg_dfd, dst_dir_fd=cfg_dfd)
            tmp_cfg = None
        except BaseException as exc:
            try:
                if bak is not None:
                    os.replace(bak, env_name, src_dir_fd=env_dfd, dst_dir_fd=env_dfd)
                    bak = None
                else:
                    os.unlink(env_name, dir_fd=env_dfd)
            except BaseException:
                keep_bak = True
                raise _fail(
                    "estado possivelmente divergente: confira .env e config.yaml no home"
                ) from None
            if not isinstance(exc, Exception):
                raise
            raise _fail("falha ao gravar o config.yaml; .env restaurado") from None
        _fsync_dir(env_dfd)
        if cfg_dfd != env_dfd:
            _fsync_dir(cfg_dfd)
    finally:
        _unlink_quiet(env_dfd, tmp_env)
        _unlink_quiet(cfg_dfd, tmp_cfg)
        if not keep_bak:
            _unlink_quiet(env_dfd, bak)
