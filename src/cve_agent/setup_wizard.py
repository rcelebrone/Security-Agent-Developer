"""Instalador interativo (`cve-agent setup`): pré-requisitos, IA, repositório, notificação.

Segredos vão SOMENTE para `~/.cve-agent/.env` (0600); o `config.yaml` guarda apenas `${VAR}`.
Nada aqui imprime, loga ou inclui segredos em mensagens de erro.
"""

from __future__ import annotations

import asyncio
import errno
import json
import os
import re
import shutil
import stat
import sys
from collections.abc import Callable, Mapping, MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape

from cve_agent import securefs
from cve_agent.config import (
    Config,
    ConfigError,
    default_db_path,
    expand_env,
    home_dir,
)
from cve_agent.database import Database
from cve_agent.diagnostics import debug_enabled, safe_trace
from cve_agent.notifications.base import (
    NotificationError,
    NotificationEvent,
    VulnInfo,
    validate_webhook_url,
)
from cve_agent.notifications.factory import build_notifiers
from cve_agent.proc import ProcResult, run_cmd
from cve_agent.redact import Redactor

console = Console()

# Únicas chaves aceitas no .env (impede injetar PATH/LD_PRELOAD/GIT_* via arquivo adulterado)
ENV_ALLOWLIST = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "NVD_API_KEY",
        "GOOGLE_CHAT_WEBHOOK_URL",
        "SLACK_WEBHOOK_URL",
        "DISCORD_WEBHOOK_URL",
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_CHAT_ID",
        "CUSTOM_WEBHOOK_URL",
    }
)
_ENV_LINE = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$")
# C0/C1, U+2028/9, substitutos isolados e aspa simples; os separadores de `splitlines` são
# conferidos em runtime (`_value_ok`), cobrindo qualquer versão futura do Python (SEC-024).
_BAD_VALUE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff']")

_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
_GH_URL = re.compile(rf"^https://github\.com/({_NAME})/({_NAME})/?$")
_GH_SSH = re.compile(rf"^git@github\.com:({_NAME})/({_NAME})/?$")
_GH_SHORT = re.compile(rf"^({_NAME})/({_NAME})/?$")
_SAFE_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}\Z")  # mesma regra do worktree
_REPO_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

NOTIFY_KINDS = ("none", "google_chat", "slack", "discord", "telegram", "generic")
AI_CHOICES = ("claude", "gemini", "aider", "api")
_API_KEY_VAR = {
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "openai": "OPENAI_API_KEY",
}
_API_MODEL = {"anthropic": "claude-sonnet-4-6", "gemini": "gemini-2.5-pro", "openai": "gpt-4.1"}
_URL_VAR = {
    "google_chat": "GOOGLE_CHAT_WEBHOOK_URL",
    "slack": "SLACK_WEBHOOK_URL",
    "discord": "DISCORD_WEBHOOK_URL",
    "generic": "CUSTOM_WEBHOOK_URL",
}

Runner = Callable[..., ProcResult]
_MAX_CONFIG_BYTES = 1 << 20


class SetupError(securefs.SecureFsError):
    """Erro apresentável ao usuário (nunca contém segredos)."""


# ───────────────────────── .env seguro ─────────────────────────


def env_path() -> Path:
    return home_dir() / ".env"


def _parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = _ENV_LINE.match(line.strip())
        if not m:
            continue
        val = m.group(2).strip()
        if len(val) >= 2 and val[0] == val[-1] == "'":
            val = val[1:-1]
        out[m.group(1)] = val
    return out


def _value_ok(v: str) -> bool:
    return bool(v) and not _BAD_VALUE.search(v) and len(("a" + v + "b").splitlines()) == 1


def _check_value(k: str, v: str) -> None:
    if not _value_ok(v):
        raise SetupError(f"valor inválido para {k} (vazio ou com aspas/quebra de linha/controle)")


def _check_env_values(values: Mapping[str, str]) -> None:
    for k, v in values.items():
        if k not in ENV_ALLOWLIST:
            raise SetupError(f"variável não permitida no .env: {k}")
        _check_value(k, v)


def _render_env(merged: Mapping[str, str]) -> bytes:
    return "".join(f"{k}='{merged[k]}'\n" for k in sorted(merged)).encode("utf-8")


def _render_checked(merged: Mapping[str, str]) -> bytes:
    """Renderiza e confere a ida e volta `_parse_env(render) == merged` (defesa em profundidade)."""
    data = _render_env(merged)
    if _parse_env(data.decode("utf-8")) != dict(merged):
        raise SetupError("conteúdo do .env inconsistente após renderização; nada foi gravado")
    return data


def _merge_env(dfd: int, name: str, shown: Path, values: Mapping[str, str]) -> bytes:
    """Lê o .env atual (UTF-8 estrito, 64 KiB; ilegível → erro, nunca sobrescreve) e mescla.

    Valores já existentes também são validados (erro cita só a chave; arquivo intacto).
    """
    current = securefs.secure_read(dfd, name, display=str(shown))
    merged = _parse_env(current) if current else {}
    for k, v in merged.items():
        if not _value_ok(v):
            raise SetupError(
                f"valor inválido para {k} no .env atual (vazio ou com aspas/quebra de "
                f"linha/controle); remova ou corrija a linha {k}"
            )
    merged.update(values)
    return _render_checked(merged)


def write_env_file(values: Mapping[str, str], path: Path | None = None) -> Path:
    """Mescla `values` no .env (dir 0700, arquivo 0600, escrita atômica por fd; ADR 001 D1/D5).

    API pública estável; sem uso em produção (o wizard grava via `commit_pair`, que reutiliza
    o mesmo mecanismo de validação/mesclagem). Valores inválidos levantam `SetupError`.
    """
    path = path or env_path()
    _check_env_values(values)
    target = Path(os.path.abspath(path))
    failure: str | None = None
    try:
        dfd = securefs.open_home(target.parent, create=True, fix_mode=True)
        try:
            securefs.write_atomic(dfd, target.name, _merge_env(dfd, target.name, target, values))
        finally:
            os.close(dfd)
    except securefs.SecureFsError as exc:  # mensagens fixas; re-levantada fora do handler
        failure = str(exc)
    if failure is not None:
        raise SetupError(failure)
    return path


def load_env_file(
    path: Path | None = None, environ: MutableMapping[str, str] | None = None
) -> list[str]:
    """Carrega o .env no ambiente: só chaves da allowlist e nunca sobrescreve o já exportado.

    Alinhado ao setup (ADR 001 D3/D4): o diretório é aberto por fd (sem seguir symlink, dono
    = uid, sem `fchmod`) e o arquivo é lido via `securefs.secure_read` (64 KiB, UTF-8). Nunca
    é fatal: qualquer problema vira aviso fixo em stderr (sem conteúdo) e `[]`.
    """
    environ = os.environ if environ is None else environ
    if path is None:
        directory, name = securefs.home_path(), ".env"
        shown = directory / name
    else:
        shown = Path(os.path.abspath(path))
        directory, name = shown.parent, shown.name
    try:
        dfd = securefs.open_home(directory, create=False, fix_mode=False)
    except FileNotFoundError:
        return []
    except securefs.SecureFsError:
        print(
            f"aviso: {securefs.sanitize_path(directory)} ignorado "
            "(link simbólico ou dono inesperado); aponte CVE_AGENT_HOME para o destino real",
            file=sys.stderr,
        )
        return []
    except OSError:
        return []
    try:
        text = securefs.secure_read(
            dfd, name, strict=False, forbid_mode_bits=0o077, display=str(shown)
        )
    except securefs.InsecureModeError:
        print(
            f"aviso: {securefs.sanitize_path(shown)} ignorado (dono/permissões inseguras); "
            f"corrija com: chmod 600 {securefs.quote_path(shown)}",
            file=sys.stderr,
        )
        return []
    except securefs.SecureFsError:  # symlink, FIFO/não-regular, dono alheio, erro de leitura
        return []
    finally:
        os.close(dfd)
    if text is None:
        return []
    loaded = []
    for k, v in _parse_env(text).items():
        if k in ENV_ALLOWLIST and v and not environ.get(k):
            environ[k] = v
            loaded.append(k)
    return loaded


# ───────────────────────── detecção ─────────────────────────


@dataclass
class RepoRef:
    kind: str  # "github" | "local"
    owner: str = ""
    repo: str = ""
    path: Path | None = None

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"


def parse_repo_ref(text: str) -> RepoRef:
    text = text.strip()
    if not text:
        raise SetupError(
            "informe a URL do GitHub (https://github.com/org/repo) ou um caminho local"
        )
    local = Path(text).expanduser()
    if local.exists():
        if not (local / ".git").exists():
            raise SetupError(f"{local} existe mas não é um repositório git")
        return RepoRef("local", path=local.resolve())
    for rx in (_GH_URL, _GH_SSH, _GH_SHORT):
        m = rx.match(text)
        if not m:
            continue
        owner, repo = m.group(1), m.group(2)
        if repo.lower().endswith(".git"):  # remove exatamente um .git
            repo = repo[:-4]
        if repo.lower().endswith(".git"):
            raise SetupError("nome de repositório inválido (termina com .git duplicado)")
        if not repo or {owner, repo} & {".", ".."}:
            raise SetupError("referência de repositório inválida (use https://github.com/org/repo)")
        return RepoRef("github", owner=owner, repo=repo)
    raise SetupError("referência de repositório inválida (use https://github.com/org/repo)")


_ORIGIN = re.compile(
    rf"^(?:https://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)"
    rf"({_NAME})/({_NAME})/?$",
    re.IGNORECASE,
)


def _proc_env() -> dict[str, str]:
    """Ambiente dos subprocessos (D9): sem as chaves da allowlist, exceto `GITHUB_TOKEN`."""
    return {k: v for k, v in os.environ.items() if k not in ENV_ALLOWLIST or k == "GITHUB_TOKEN"}


def _origin_slug(url: str) -> str | None:
    """`owner/repo` normalizado (https/SSH, `.git` opcional, case-insensitive) ou None."""
    m = _ORIGIN.match(url.strip())
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    return f"{owner}/{repo}".lower()


def _check_state(home_fd: int) -> None:
    """`securefs.check_state_files` com `SecureFsError` convertido em `SetupError` (msg fixa)."""
    failure: str | None = None
    try:
        securefs.check_state_files(home_fd)
    except securefs.SecureFsError as exc:
        failure = str(exc)
    if failure is not None:
        raise SetupError(failure)


def _warn_rollback_backups(home_fd: int) -> None:
    """Avisa sobre backups de rollback preservados (nomes validados por regex; E4)."""
    for name in securefs.rollback_backup_names(home_fd):
        shown = escape(securefs.quote_path(securefs.home_path() / name))
        _say(
            f"  [yellow]aviso:[/yellow] backup de rollback anterior preservado em {shown} "
            "(pode conter segredos antigos, 0600); confira e remova"
        )


def _clone_in(home_fd: int, ref: RepoRef, run: Runner) -> Path:
    name = f"{ref.owner}-{ref.repo}"
    repos = securefs.home_path() / "repos"
    dest = repos / name
    shown = securefs.sanitize_path(dest)
    rfd = securefs.open_child_dir(home_fd, "repos", create=True, shown=str(repos))
    try:
        st = securefs.fstatat_nofollow(rfd, name)
        if st is not None:
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                raise SetupError(f"{shown} não é um diretório seu (link simbólico?); recusado")
            cfd = securefs.open_child_dir(rfd, name, shown=str(dest))
            try:
                gst = securefs.fstatat_nofollow(cfd, ".git")
            finally:
                os.close(cfd)
            if gst is not None:
                if not stat.S_ISDIR(gst.st_mode):
                    raise SetupError(f"{shown}/.git não é um diretório real; recusado")
                res = run(
                    ["git", "-C", str(dest), "remote", "get-url", "origin"],
                    timeout=30,
                    env=_proc_env(),
                )
                if not res.ok or _origin_slug(res.stdout) != ref.slug.lower():
                    raise SetupError(f"o diretório {shown} pertence a outro repositório")
                return dest
    finally:
        os.close(rfd)
    env = _proc_env()
    res = run(["gh", "repo", "clone", ref.slug, str(dest)], timeout=600, env=env)
    if not res.ok:
        res = run(
            ["git", "clone", f"https://github.com/{ref.slug}.git", str(dest)],
            timeout=600,
            env=env,
        )
    if not res.ok:
        raise SetupError(
            f"não consegui clonar {ref.slug}: rode `gh auth login` (ou verifique o acesso) "
            "e tente de novo, ou informe o caminho de um clone local"
        )
    return dest


def clone_repo(ref: RepoRef, run: Runner = run_cmd, *, home_fd: int | None = None) -> Path:
    """Clona em ~/.cve-agent/repos/<owner>-<repo>; reutiliza só se o `origin` for o mesmo repo."""
    failure = ""
    own = home_fd is None
    try:
        fd = securefs.open_home(create=True, fix_mode=True) if home_fd is None else home_fd
        try:
            return _clone_in(fd, ref, run)
        finally:
            if own:
                os.close(fd)
    except SetupError:
        raise
    except securefs.SecureFsError as exc:
        failure = str(exc)
    raise SetupError(failure)


def detect_default_branch(path: Path, run: Runner = run_cmd) -> str:
    env = _proc_env()
    res = run(["git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"], cwd=path, env=env)
    if res.ok and res.stdout.strip().startswith("origin/"):
        return res.stdout.strip().removeprefix("origin/")
    res = run(["git", "branch", "--show-current"], cwd=path, env=env)
    return res.stdout.strip() if res.ok and res.stdout.strip() else "main"


def detect_test_command(path: Path) -> str | None:
    pkg = path / "package.json"
    if pkg.exists():
        try:
            scripts = json.loads(pkg.read_text()).get("scripts", {})
        except (OSError, ValueError, AttributeError):
            scripts = {}
        if isinstance(scripts, dict) and "test" in scripts:
            if (path / "yarn.lock").exists():
                return "yarn test"
            if (path / "pnpm-lock.yaml").exists():
                return "pnpm test"
            return "npm test"
    if (path / "go.mod").exists():
        return "go test ./..."
    if (path / "Cargo.toml").exists():
        return "cargo test"
    if any((path / f).exists() for f in ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini")):
        return "pytest"
    return None


@dataclass
class Check:
    name: str
    ok: bool
    required: bool
    hint: str = ""


def check_prereqs(
    which: Callable[[str], str | None] = shutil.which, run: Runner = run_cmd
) -> list[Check]:
    gh = which("gh") is not None
    gh_auth = gh and run(["gh", "auth", "status"], env=_proc_env()).ok
    return [
        Check("git", which("git") is not None, True, "instale o git (apt install git)"),
        Check("gh", gh, False, "instale o GitHub CLI: https://cli.github.com"),
        Check(
            "gh autenticado", bool(gh_auth), False, "rode: gh auth login (ou exporte GITHUB_TOKEN)"
        ),
        Check("bwrap (sandbox)", which("bwrap") is not None, False, "apt install bubblewrap"),
        Check(
            "rg (opcional)", which("rg") is not None, False, "apt install ripgrep (acelera a busca)"
        ),
        Check("claude", which("claude") is not None, False, "https://claude.com/claude-code"),
        Check("gemini", which("gemini") is not None, False, "só necessário se escolher gemini"),
        Check("aider", which("aider") is not None, False, "só necessário se escolher aider"),
    ]


# ───────────────────────── wizard ─────────────────────────


@dataclass
class SetupOptions:
    config_path: Path
    yes: bool = False
    repo: str | None = None
    name: str | None = None
    base_branch: str | None = None
    test_command: str | None = None
    policy: str | None = None
    ai: str | None = None
    notify: str | None = None


@dataclass
class SetupResult:
    config_path: Path
    run_scan: bool = False
    secrets_saved: list[str] = field(default_factory=list)


Sender = Callable[[Config, str], str | None]


def _send_test(cfg: Config, kind: str) -> str | None:
    """Testa o webhook do tipo `kind` (o recém-configurado). None se ok, senão o erro (sem URL)."""

    async def go() -> str | None:
        async with httpx.AsyncClient() as client:
            notifiers = build_notifiers(
                [w for w in cfg.notifications.webhooks if w.type == kind], client
            )
            if not notifiers:
                return "nenhum webhook habilitado"
            ev = NotificationEvent(
                event="vulnerability_detected",
                repository="cve-agent-setup",
                vulnerability=VulnInfo(id="TESTE-SETUP", severity="INFO", source="setup"),
                details="Mensagem de teste do `cve-agent setup`: a notificação está funcionando.",
            )
            try:
                await notifiers[0].send(ev)
            except (NotificationError, ValueError) as exc:
                return str(exc)
            return None

    return asyncio.run(go())


def _redact(text: str, env: Mapping[str, str] | None = None) -> str:
    """Mascara qualquer segredo conhecido (ambiente da allowlist + overlay) + padrões genéricos."""
    env = os.environ if env is None else env
    return Redactor([env.get(k, "") for k in ENV_ALLOWLIST])(text)


def _say(msg: str) -> None:
    console.print(msg)


def _ask(text: str, default: str | None, opts: SetupOptions) -> str:
    if opts.yes:
        if default is None:
            raise SetupError(f"modo --yes: informe {text!r} por flag")
        return default
    return (
        str(typer.prompt(text, default=default)) if default is not None else str(typer.prompt(text))
    )


def _confirm(text: str, default: bool, opts: SetupOptions) -> bool:
    return default if opts.yes else bool(typer.confirm(text, default=default))


def _secret(var: str, label: str, opts: SetupOptions, secrets: dict[str, str]) -> None:
    """Obtém segredo: já exportado/no .env → reaproveita; senão pergunta com entrada oculta.

    O valor digitado vive só no overlay local `secrets` (nunca em `os.environ`; D9).
    """
    if os.environ.get(var):
        if opts.yes or typer.confirm(f"  {var} já está definida. Reaproveitar?", default=True):
            _say(f"  [green]✓[/green] {var} já definida (reaproveitando)")
            return
    elif opts.yes:
        raise SetupError(f"modo --yes: exporte {var} antes de rodar")
    secrets[var] = str(typer.prompt(label, hide_input=True)).strip()


def _effective_env(secrets: Mapping[str, str]) -> dict[str, str]:
    return {**os.environ, **secrets}


def _safe_yaml(text: str, shown: str) -> dict[str, Any]:
    ok = True
    data: Any = None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        ok = False
    if not ok:  # fora do handler: o erro do YAML cita trechos do arquivo
        raise SetupError(f"YAML inválido em {shown}; corrija ou remova o arquivo")
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise SetupError(f"{shown}: o topo do arquivo deve ser um mapeamento")
    return data


def _read_base(dirs: _Dirs, config_path: Path) -> tuple[dict[str, Any], bool]:
    """Config atual via `secure_read` (1 MiB; dono só no home) ou o exemplo. (dados, existia)."""
    shown = securefs.sanitize_path(config_path)
    text = securefs.secure_read(
        dirs.cfg_fd,
        config_path.name,
        max_bytes=_MAX_CONFIG_BYTES,
        require_owner=dirs.cfg_fd == dirs.home_fd,
        display=str(config_path),
    )
    if text is not None:
        return _safe_yaml(text, shown), True
    example = Path(__file__).resolve().parents[2] / "config.example.yaml"
    data = yaml.safe_load(example.read_text()) if example.exists() else {}
    return (data if isinstance(data, dict) else {}), False


class _Dirs:
    """fds do home e do diretório do config (iguais quando o config vive no home)."""

    def __init__(self) -> None:
        self.home_fd = -1
        self.cfg_fd = -1

    def open(self, config_path: Path) -> None:
        self.home_fd = securefs.open_home(create=True, fix_mode=True)
        self.cfg_fd = securefs.open_dir_plain(config_path.parent, create=True, home_fd=self.home_fd)

    def close(self) -> None:
        if self.cfg_fd >= 0 and self.cfg_fd != self.home_fd:
            os.close(self.cfg_fd)
        if self.home_fd >= 0:
            os.close(self.home_fd)
        self.home_fd = self.cfg_fd = -1


def _set_webhook(raw: dict[str, Any], entry: dict[str, Any]) -> None:
    hooks = raw.setdefault("notifications", {}).setdefault("webhooks", []) or []
    for h in hooks:
        if h.get("type") == entry["type"]:
            h.clear()
            h.update(entry)
            break
    else:
        hooks.append(entry)
    raw["notifications"]["webhooks"] = hooks


def _validate(raw: dict[str, Any], env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env
    detail: str | None = None
    try:
        return Config.model_validate(expand_env(raw, dict(env)))
    except ValidationError as exc:  # sem input_value: o config expandido contém segredos
        detail = "; ".join(
            f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}"
            for e in exc.errors(include_input=False)
        )
    except ConfigError:
        detail = "variável de ambiente ausente ou vazia"
    raise SetupError(f"configuração gerada é inválida: {detail}")


def _fixed_failure(exc: BaseException, home: Path) -> str:
    """Mensagem fixa (D7): só classe e nome simbólico do errno; nunca `str(exc)`."""
    code = getattr(exc, "errno", None)
    kind = type(exc).__name__
    if isinstance(code, int) and code in errno.errorcode:
        kind += f"/{errno.errorcode[code]}"
    return (
        f"falha ao gravar/ler a configuração em {securefs.sanitize_path(home)} ({kind}); "
        "nada sensível foi exibido"
    )


def run_wizard(
    opts: SetupOptions, *, run: Runner = run_cmd, sender: Sender | None = None
) -> SetupResult:
    secrets: dict[str, str] = {}
    dirs = _Dirs()
    failure: str | None = None
    trace: str | None = None
    try:
        return _wizard(opts, run, sender or _send_test, secrets, dirs)
    except (KeyboardInterrupt, typer.Abort, typer.Exit):
        raise
    except securefs.SecureFsError as exc:  # inclui SetupError: mensagens fixas, sem segredo
        env = _effective_env(secrets)
        failure = _redact(str(exc), env)
        trace = _debug_trace(exc, env)
    except Exception as exc:  # 2ª camada (D7): OSError, ConfigError, sqlite3, Unicode, YAML, ...
        env = _effective_env(secrets)
        failure = _fixed_failure(exc, securefs.home_path())
        trace = _debug_trace(exc, env)
    finally:
        dirs.close()
    # fora dos handlers: sem __context__/__cause__ (a exceção original pode ter dados sensíveis)
    if trace is not None:
        print(trace, file=sys.stderr)
    raise SetupError(failure)


def _debug_trace(exc: BaseException, env: Mapping[str, str]) -> str | None:
    """Só classe + `arquivo:linha em função` (nunca mensagem/locals), redigido; só com DEBUG=1."""
    if not debug_enabled():
        return None
    return _redact(safe_trace(exc), env)


def _wizard(
    opts: SetupOptions, run: Runner, sender: Sender, secrets: dict[str, str], dirs: _Dirs
) -> SetupResult:
    _say("[bold]cve-agent setup[/bold] — vamos deixar tudo pronto em poucos passos.\n")

    # 1) pré-requisitos
    _say("[bold]1/5 Ambiente[/bold]")
    checks = check_prereqs(run=run)
    for c in checks:
        mark = (
            "[green]✓[/green]" if c.ok else ("[red]✗[/red]" if c.required else "[yellow]–[/yellow]")
        )
        _say(f"  {mark} {c.name}" + ("" if c.ok else f"  → {c.hint}"))
    have = {c.name: c.ok for c in checks}
    if not have["git"]:
        raise SetupError("git é obrigatório. Instale e rode o setup novamente.")

    dirs.open(opts.config_path)  # home por fd: recusa symlink/dono alheio (D1/D2)
    _warn_rollback_backups(dirs.home_fd)
    _check_state(dirs.home_fd)
    raw, existed = _read_base(dirs, opts.config_path)
    if existed and not _confirm(
        f"\nJá existe config em {escape(securefs.sanitize_path(opts.config_path))}. "
        "Atualizar (mantém o que você não alterar)?",
        True,
        opts,
    ):
        raise SetupError("setup cancelado; nada foi alterado")

    # 2) IA
    _say("\n[bold]2/5 Agente de IA[/bold]")
    ai = opts.ai or _ask("Qual IA vai corrigir as CVEs? (claude/gemini/aider/api)", "claude", opts)
    if ai not in AI_CHOICES:
        raise SetupError(f"IA inválida: {ai} (use {', '.join(AI_CHOICES)})")
    agent = raw.setdefault("ai_agent", {})
    prev_driver = agent.get("driver")
    agent.pop("allow_unrestricted_cli", None)  # nunca herdar afrouxamento de execução anterior
    if ai == "api":
        provider = _ask("Provedor (anthropic/gemini/openai)", "anthropic", opts)
        if provider not in _API_KEY_VAR:
            raise SetupError(f"provedor inválido: {provider}")
        agent.update(
            driver="api",
            api_provider=provider,
            model=_ask("Modelo", _API_MODEL[provider], opts),
        )
        _secret(_API_KEY_VAR[provider], f"Chave {_API_KEY_VAR[provider]} (oculta)", opts, secrets)
    else:
        agent.pop("api_provider", None)
        if prev_driver == "api":
            agent.pop("model", None)  # volta ao modelo padrão do driver cli
        agent.update(driver="cli", cli_tool=ai)
        if not have.get(ai, False):
            _say(
                f"  [yellow]aviso:[/yellow] `{ai}` não está no PATH; instale e faça login antes do scan."
            )
        if ai != "claude":
            _say(
                "  [yellow]aviso:[/yellow] gemini/aider não têm allowlist de ferramentas verificada."
            )
            if not _confirm("  Aceita rodar sem allowlist (allow_unrestricted_cli)?", False, opts):
                raise SetupError("use claude ou api para manter a allowlist de ferramentas")
            agent["allow_unrestricted_cli"] = True
    if have["bwrap (sandbox)"]:
        agent["sandbox"] = "auto"
    else:
        _say("  [yellow]sem bubblewrap:[/yellow] o agente precisa de sandbox (fail-closed).")
        if not _confirm("  Continuar com sandbox: none (sem isolamento do SO)?", False, opts):
            raise SetupError("instale bubblewrap (apt install bubblewrap) e rode o setup de novo")
        agent["sandbox"] = "none"

    # 3) repositório
    _say("\n[bold]3/5 Repositório alvo[/bold]")
    ref = parse_repo_ref(
        opts.repo or _ask("URL do GitHub ou caminho local do repositório", None, opts)
    )
    if ref.kind == "github":
        if not (have["gh"] or have["gh autenticado"]):
            _say("  [yellow]gh ausente:[/yellow] tentarei `git clone` via https.")
        _say(f"  clonando {ref.slug} ...")
        path = clone_repo(ref, run, home_fd=dirs.home_fd)
    else:
        if ref.path is None:
            raise SetupError("caminho local do repositório ausente")
        path = ref.path
    name = opts.name or _ask(
        "Nome do repositório", re.sub(r"[^A-Za-z0-9_.-]", "-", path.name), opts
    )
    if not _REPO_NAME.match(name):
        raise SetupError("nome inválido (use letras, números, . _ -)")
    branch = opts.base_branch or _ask("Branch base", detect_default_branch(path, run), opts)
    if not _SAFE_BRANCH.match(branch) or ".." in branch:
        raise SetupError("nome de branch inválido (letras, números, . _ - /)")
    tests = opts.test_command or _ask(
        "Comando de testes (vazio = nenhum)", detect_test_command(path) or "", opts
    )
    policy = opts.policy or _ask(
        "Política (notify_only = só avisa · auto_pr = abre PR de correção)", "notify_only", opts
    )
    if policy not in ("notify_only", "auto_pr"):
        raise SetupError("política inválida (notify_only | auto_pr)")
    if (
        policy == "auto_pr"
        and not opts.yes
        and not typer.confirm(
            "  auto_pr abrirá PRs reais nesse repositório. Confirma?", default=False
        )
    ):
        policy = "notify_only"
    repo_cfg: dict[str, Any] = {
        "name": name,
        "path": str(path),
        "base_branch": branch,
        "policy": policy,
    }
    if tests.strip():
        repo_cfg["test_command"] = tests.strip()
    repos = raw.get("repositories") or []
    existing = next((r for r in repos if r.get("name") == name), None)
    if existing is not None:
        if not _confirm(f"  Repositório '{name}' já cadastrado. Substituir?", False, opts):
            _say("  mantendo o cadastro existente")
        else:
            existing.clear()
            existing.update(repo_cfg)
    else:
        repos.append(repo_cfg)
    raw["repositories"] = repos

    # 4) notificação
    _say("\n[bold]4/5 Notificação[/bold]")
    kind = opts.notify or _ask(f"Onde avisar? ({'/'.join(NOTIFY_KINDS)})", "none", opts)
    if kind not in NOTIFY_KINDS:
        raise SetupError(f"tipo de notificação inválido: {kind}")
    if kind in _URL_VAR:
        var = _URL_VAR[kind]
        _secret(var, f"URL do webhook {kind} (oculta)", opts, secrets)
        try:
            validate_webhook_url(_effective_env(secrets)[var])
        except ValueError:
            raise SetupError("a URL do webhook deve usar https") from None
        _set_webhook(raw, {"type": kind, "url": f"${{{var}}}", "enabled": True})
    elif kind == "telegram":
        _secret("TELEGRAM_BOT_TOKEN", "Token do bot Telegram (oculto)", opts, secrets)
        _secret("TELEGRAM_CHAT_ID", "Chat ID do Telegram (oculto)", opts, secrets)
        _set_webhook(
            raw,
            {
                "type": "telegram",
                "bot_token": "${TELEGRAM_BOT_TOKEN}",
                "chat_id": "${TELEGRAM_CHAT_ID}",
                "enabled": True,
            },
        )
    cfg = _validate(raw, _effective_env(secrets))
    if kind != "none" and _confirm("  Enviar uma mensagem de teste agora?", not opts.yes, opts):
        err = sender(cfg, kind)
        if err is None:
            _say("  [green]✓ mensagem de teste enviada[/green]")
        else:
            _say(f"  [red]✗ falhou:[/red] {escape(_redact(err, _effective_env(secrets)))}")
            if not _confirm("  Salvar mesmo assim?", False, opts):
                raise SetupError("setup cancelado; confira o webhook e rode de novo")

    # 5) gravar (prepare/commit com rollback do .env; Database criado no prepare — D6)
    _say("\n[bold]5/5 Salvando[/bold]")
    cfg_bytes = yaml.safe_dump(raw, sort_keys=False, allow_unicode=True).encode("utf-8")
    home_fd = dirs.home_fd

    created: tuple[int, int] | None = None

    def prepare_db() -> None:
        nonlocal created
        _check_state(home_fd)
        mine, ident = securefs.precreate_state_file(home_fd, "state.db")
        if mine:
            created = ident  # só o que esta execução criou pode ser desfeito (SEC-028)
        Database(default_db_path(), harden_parent=True).close()

    try:
        if secrets:
            _check_env_values(secrets)
            env_bytes = _merge_env(home_fd, ".env", env_path(), secrets)
            securefs.commit_pair(
                home_fd,
                ".env",
                env_bytes,
                dirs.cfg_fd,
                opts.config_path.name,
                cfg_bytes,
                before_commit=prepare_db,
            )
            del env_bytes
            _say(
                f"  segredos em {escape(securefs.sanitize_path(env_path()))} "
                f"(permissão 0600): {', '.join(sorted(secrets))}"
            )
        else:
            securefs.remove_orphans(dirs.cfg_fd)
            prepare_db()
            securefs.write_atomic(dirs.cfg_fd, opts.config_path.name, cfg_bytes)
    except BaseException:
        if created is not None:
            try:
                securefs.remove_if_same(home_fd, "state.db", created)
            except securefs.SecureFsError:
                pass  # limpeza é best-effort: a falha original é a que importa
        raise
    _say(f"  config em {escape(securefs.sanitize_path(opts.config_path))}")

    _say("\n[bold green]Pronto![/bold green] Próximos passos:")
    _say("  cve-agent status     # confere a configuração")
    _say("  cve-agent scan-now   # um ciclo agora")
    _say("  cve-agent start      # daemon contínuo")
    scan = _confirm("\nRodar um scan agora?", False, opts) if not opts.yes else False
    return SetupResult(opts.config_path, run_scan=scan, secrets_saved=sorted(secrets))
