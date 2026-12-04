"""Instalador interativo (`cve-agent setup`): pré-requisitos, IA, repositório, notificação.

Segredos vão SOMENTE para `~/.cve-agent/.env` (0600); o `config.yaml` guarda apenas `${VAR}`.
Nada aqui imprime, loga ou inclui segredos em mensagens de erro.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import stat
import sys
import tempfile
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

from cve_agent.config import (
    Config,
    ConfigError,
    default_db_path,
    expand_env,
    home_dir,
    load_raw,
)
from cve_agent.database import Database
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
_BAD_VALUE = re.compile(r"[\x00\r\n']")

_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
_GH_URL = re.compile(rf"^https://github\.com/({_NAME})/({_NAME}?)(?:\.git)?/?$")
_GH_SSH = re.compile(rf"^git@github\.com:({_NAME})/({_NAME}?)(?:\.git)?$")
_GH_SHORT = re.compile(rf"^({_NAME})/({_NAME}?)(?:\.git)?$")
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


class SetupError(Exception):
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


def write_env_file(values: Mapping[str, str], path: Path | None = None) -> Path:
    """Mescla `values` no .env (dir 0700, arquivo 0600, escrita atômica)."""
    path = path or env_path()
    for k, v in values.items():
        if k not in ENV_ALLOWLIST:
            raise SetupError(f"variável não permitida no .env: {k}")
        if not v or _BAD_VALUE.search(v):
            raise SetupError(f"valor inválido para {k} (vazio ou com aspas/quebra de linha)")
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    merged = _parse_env(path.read_text()) if path.exists() else {}
    merged.update(values)
    body = "".join(f"{k}='{merged[k]}'\n" for k in sorted(merged))
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".env.")  # mkstemp já cria com 0600
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(body)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path


def load_env_file(
    path: Path | None = None, environ: MutableMapping[str, str] | None = None
) -> list[str]:
    """Carrega o .env no ambiente: só chaves da allowlist e nunca sobrescreve o já exportado."""
    environ = os.environ if environ is None else environ
    path = path or env_path()
    try:
        # O_NOFOLLOW: sem symlink · O_NONBLOCK: FIFO não trava o open · fstat no mesmo fd:
        # só arquivo regular, do próprio usuário e sem acesso de grupo/outros (0600) — senão ignora.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return []
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            print(
                f"aviso: {path} ignorado (dono/permissões inseguras); corrija com: chmod 600 {path}",
                file=sys.stderr,
            )
            return []
        with os.fdopen(fd) as fh:  # assume a posse do fd (fecha ao sair)
            fd = -1
            data = _parse_env(fh.read())
    except (OSError, UnicodeDecodeError):
        return []
    finally:
        if fd >= 0:
            os.close(fd)
    loaded = []
    for k, v in data.items():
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
        if m and ".." not in (m.group(1), m.group(2)):
            return RepoRef("github", owner=m.group(1), repo=m.group(2))
    raise SetupError("referência de repositório inválida (use https://github.com/org/repo)")


def clone_repo(ref: RepoRef, run: Runner = run_cmd) -> Path:
    """Clona em ~/.cve-agent/repos/<owner>-<repo> (reutiliza se já existir)."""
    dest = home_dir() / "repos" / f"{ref.owner}-{ref.repo}"
    if (dest / ".git").exists():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = run(["gh", "repo", "clone", ref.slug, str(dest)], timeout=600)
    if not res.ok:
        res = run(["git", "clone", f"https://github.com/{ref.slug}.git", str(dest)], timeout=600)
    if not res.ok:
        raise SetupError(
            f"não consegui clonar {ref.slug}: rode `gh auth login` (ou verifique o acesso) "
            "e tente de novo, ou informe o caminho de um clone local"
        )
    return dest


def detect_default_branch(path: Path, run: Runner = run_cmd) -> str:
    res = run(["git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"], cwd=path)
    if res.ok and res.stdout.strip().startswith("origin/"):
        return res.stdout.strip().removeprefix("origin/")
    res = run(["git", "branch", "--show-current"], cwd=path)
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
    gh_auth = gh and run(["gh", "auth", "status"]).ok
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


def _redact(text: str) -> str:
    """Mascara qualquer segredo conhecido (ambiente da allowlist) + padrões genéricos."""
    return Redactor([os.environ.get(k, "") for k in ENV_ALLOWLIST])(text)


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
    """Obtém segredo: já exportado/no .env → reaproveita; senão pergunta com entrada oculta."""
    if os.environ.get(var):
        if opts.yes or typer.confirm(f"  {var} já está definida. Reaproveitar?", default=True):
            _say(f"  [green]✓[/green] {var} já definida (reaproveitando)")
            return
    elif opts.yes:
        raise SetupError(f"modo --yes: exporte {var} antes de rodar")
    value = str(typer.prompt(label, hide_input=True)).strip()
    secrets[var] = value
    os.environ[var] = value  # só nesta execução (teste de envio/validação)


def _load_base(path: Path) -> dict[str, Any]:
    if path.exists():
        return load_raw(path)
    example = Path(__file__).resolve().parents[2] / "config.example.yaml"
    data = yaml.safe_load(example.read_text()) if example.exists() else {}
    return data if isinstance(data, dict) else {}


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


def _validate(raw: dict[str, Any]) -> Config:
    try:
        return Config.model_validate(expand_env(raw, dict(os.environ)))
    except ValidationError as exc:  # sem input_value: o config expandido contém segredos
        det = "; ".join(
            f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}"
            for e in exc.errors(include_input=False)
        )
        raise SetupError(f"configuração gerada é inválida: {det}") from None
    except ConfigError as exc:
        raise SetupError(f"configuração gerada é inválida: {exc}") from None


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".config.")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def run_wizard(
    opts: SetupOptions, *, run: Runner = run_cmd, sender: Sender | None = None
) -> SetupResult:
    try:
        return _wizard(opts, run, sender or _send_test, {})
    except SetupError as exc:
        raise SetupError(_redact(str(exc))) from None


def _wizard(
    opts: SetupOptions, run: Runner, sender: Sender, secrets: dict[str, str]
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

    raw = _load_base(opts.config_path)
    if opts.config_path.exists() and not _confirm(
        f"\nJá existe config em {opts.config_path}. Atualizar (mantém o que você não alterar)?",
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
        path = clone_repo(ref, run)
    else:
        assert ref.path is not None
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
            validate_webhook_url(os.environ[var])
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
    cfg = _validate(raw)
    if kind != "none" and _confirm("  Enviar uma mensagem de teste agora?", not opts.yes, opts):
        err = sender(cfg, kind)
        if err is None:
            _say("  [green]✓ mensagem de teste enviada[/green]")
        else:
            _say(f"  [red]✗ falhou:[/red] {escape(_redact(err))}")
            if not _confirm("  Salvar mesmo assim?", False, opts):
                raise SetupError("setup cancelado; confira o webhook e rode de novo")

    # 5) gravar
    _say("\n[bold]5/5 Salvando[/bold]")
    if secrets:
        write_env_file(secrets)
        _say(f"  segredos em {env_path()} (permissão 0600): {', '.join(sorted(secrets))}")
    _atomic_write(opts.config_path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True))
    _say(f"  config em {opts.config_path}")
    Database(default_db_path()).close()

    _say("\n[bold green]Pronto![/bold green] Próximos passos:")
    _say("  cve-agent status     # confere a configuração")
    _say("  cve-agent scan-now   # um ciclo agora")
    _say("  cve-agent start      # daemon contínuo")
    scan = _confirm("\nRodar um scan agora?", False, opts) if not opts.yes else False
    return SetupResult(opts.config_path, run_scan=scan, secrets_saved=sorted(secrets))
