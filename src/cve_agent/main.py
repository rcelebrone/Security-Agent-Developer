"""Entrypoint da CLI: init, add-repo, status, scan-now, start."""

from __future__ import annotations

import asyncio
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from cve_agent import diagnostics, securefs
from cve_agent.agents.base import AgentError
from cve_agent.config import (
    ConfigError,
    default_config_path,
    default_db_path,
    load_config,
    load_raw,
)
from cve_agent.daemon import run_forever
from cve_agent.database import Database
from cve_agent.logging_setup import setup_logging
from cve_agent.models import RepoConfig
from cve_agent.runtime import build_runtime
from cve_agent.sandbox import SandboxError
from cve_agent.setup_wizard import SetupError, SetupOptions, load_env_file, run_wizard

app = typer.Typer(
    help="Agente autônomo de detecção e remediação de CVEs.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    pretty_exceptions_show_locals=False,
)
console = Console()
err = Console(stderr=True)

_EXAMPLE = Path(__file__).resolve().parents[2] / "config.example.yaml"
_FALLBACK_CONFIG = "daemon:\n  poll_interval_minutes: 15\nrepositories: []\n"

ConfigOpt = Annotated[Path | None, typer.Option("--config", "-c", help="Caminho do config.yaml")]


@app.callback()
def _main() -> None:
    """Agente autônomo de detecção e remediação de CVEs."""
    diagnostics.install_excepthook()  # tracebacks não tratados saem redigidos
    load_env_file()  # segredos do `cve-agent setup` (~/.cve-agent/.env); não sobrescreve o ambiente


def _fail(msg: str) -> typer.Exit:
    err.print(f"[red]erro:[/red] {escape(msg)}")
    return typer.Exit(code=1)


@contextmanager
def _secure_errors() -> Iterator[None]:
    """``SecureFsError`` (mensagem fixa, sem dados) vira erro limpo, exit 1, sem traceback."""
    failure: str | None = None
    try:
        yield
    except securefs.SecureFsError as exc:
        failure = str(exc)
    if failure is not None:
        raise _fail(failure)


_SYMLINK_MSG = "{} é um link simbólico; use o caminho real (o config.yaml não é seguido/recriado)"


def _refuse_non_regular(dfd: int, name: str, shown: Path) -> bool:
    """``True`` se ``name`` existe (regular). Symlink/não-regular => erro limpo [A16]."""
    st = securefs.fstatat_nofollow(dfd, name)
    if st is None:
        return False
    if stat.S_ISLNK(st.st_mode):
        raise _fail(_SYMLINK_MSG.format(securefs.sanitize_path(shown)))
    if not stat.S_ISREG(st.st_mode):
        raise _fail(f"{securefs.sanitize_path(shown)} não é um arquivo regular")
    return True


@app.command()
def init(config: ConfigOpt = None, force: bool = False) -> None:
    """Cria ~/.cve-agent, o config.yaml inicial e o banco de estado."""
    try:
        with _secure_errors():
            path = Path(config or default_config_path()).absolute()
            dfd = securefs.open_dir_plain(path.parent, create=True)
            try:
                exists = _refuse_non_regular(dfd, path.name, path)
                if exists and not force:
                    console.print(
                        f"config já existe: {escape(str(path))} (use --force para sobrescrever)"
                    )
                else:
                    text = _EXAMPLE.read_text() if _EXAMPLE.exists() else _FALLBACK_CONFIG
                    securefs.write_atomic(dfd, path.name, text.encode())
                    console.print(f"config criado: {escape(str(path))}")
            finally:
                os.close(dfd)
            with _secure_errors():
                Database(default_db_path(), harden_parent=True).close()
            console.print(f"estado: {escape(str(default_db_path()))}")
    except ConfigError as exc:
        raise _fail(str(exc)) from None


@app.command("add-repo")
def add_repo(
    name: Annotated[str, typer.Option(help="Nome único do repositório")],
    path: Annotated[Path, typer.Option(help="Caminho local do repositório (git)")],
    base_branch: str = "main",
    test_command: Annotated[str | None, typer.Option(help="Comando de testes")] = None,
    policy: Annotated[str, typer.Option(help="auto_pr | notify_only")] = "auto_pr",
    config: ConfigOpt = None,
) -> None:
    """Cadastra um repositório alvo no config.yaml."""
    try:
        cfg_path = Path(config or default_config_path()).absolute()
    except ConfigError as exc:
        raise _fail(str(exc)) from None
    resolved = path.expanduser().resolve()
    if not (resolved / ".git").exists():
        raise _fail(f"{resolved} não é um repositório git")
    try:
        repo = RepoConfig(
            name=name,
            path=str(resolved),
            base_branch=base_branch,
            test_command=test_command,
            policy=policy,
        )
        with _secure_errors():
            dfd = securefs.open_dir_plain(cfg_path.parent)
            try:
                _refuse_non_regular(dfd, cfg_path.name, cfg_path)
            finally:
                os.close(dfd)
            raw = load_raw(cfg_path)
    except (ValidationError, ConfigError) as exc:
        raise _fail(str(exc)) from exc
    repos = raw.setdefault("repositories", []) or []
    if any(r.get("name") == name for r in repos):
        raise _fail(f"já existe repositório com o nome '{name}'")
    repos.append(repo.model_dump(exclude_none=True))
    raw["repositories"] = repos
    data = yaml.safe_dump(raw, sort_keys=False, allow_unicode=True).encode()
    with _secure_errors():
        dfd = securefs.open_dir_plain(cfg_path.parent)
        try:
            securefs.write_atomic(dfd, cfg_path.name, data)
        finally:
            os.close(dfd)
    console.print(f"repositório '{escape(name)}' adicionado")


@app.command()
def setup(
    config: ConfigOpt = None,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Sem perguntas (usa flags/defaults)")
    ] = False,
    repo: Annotated[str | None, typer.Option(help="URL do GitHub ou caminho local")] = None,
    name: Annotated[str | None, typer.Option(help="Nome do repositório no cve-agent")] = None,
    base_branch: Annotated[str | None, typer.Option(help="Branch base")] = None,
    test_command: Annotated[str | None, typer.Option(help="Comando de testes")] = None,
    policy: Annotated[str | None, typer.Option(help="notify_only | auto_pr")] = None,
    ai: Annotated[str | None, typer.Option(help="claude | gemini | aider | api")] = None,
    notify: Annotated[
        str | None, typer.Option(help="none | google_chat | slack | discord | telegram | generic")
    ] = None,
) -> None:
    """Assistente interativo: configura IA, repositório e notificação em poucos passos."""
    opts = SetupOptions(
        config_path=config or default_config_path(),
        yes=yes,
        repo=repo,
        name=name,
        base_branch=base_branch,
        test_command=test_command,
        policy=policy,
        ai=ai,
        notify=notify,
    )
    try:
        result = run_wizard(opts)
    except SetupError as exc:
        raise _fail(str(exc)) from exc
    if result.run_scan:
        _run(config, forever=False)


@app.command()
def status(config: ConfigOpt = None) -> None:
    """Mostra repositórios, fontes e o estado das CVEs processadas."""
    try:
        with _secure_errors():
            cfg = load_config(config)
            db = Database(default_db_path(), harden_parent=True)
    except ConfigError as exc:
        raise _fail(str(exc)) from None
    try:
        console.print(
            f"repositórios: {len(cfg.repositories)} · fontes ativas: "
            f"{sum(1 for s in cfg.sources if s.enabled)}"
        )
        counts = db.status_counts()
        console.print(
            "estados: "
            + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "nenhuma CVE processada")
        )
        rows = db.list_processing()[:20]
        if rows:
            table = Table("CVE", "Repo", "Status", "PR")
            for r in rows:
                table.add_row(r["cve_id"], r["repo"], r["status"], r["pr_url"] or "-")
            console.print(table)
    finally:
        db.close()


def _run(config: Path | None, forever: bool) -> None:
    try:
        cfg = load_config(config)
        setup_logging(cfg)
        rt = build_runtime(cfg, default_db_path())
    except securefs.SecureFsError as exc:
        raise _fail(str(exc)) from None
    except (ConfigError, AgentError, SandboxError, PermissionError, ValueError) as exc:
        raise _fail(str(exc)) from exc

    async def main() -> None:
        try:
            if forever:
                await run_forever(rt.orchestrator, cfg.daemon.poll_interval_minutes * 60)
            else:
                rep = await rt.orchestrator.run_cycle()
                console.print(
                    f"buscadas={rep.fetched} novas={rep.new_cves} "
                    f"resultados={rep.results} erros_fonte={rep.source_errors}"
                )
        finally:
            await rt.aclose()

    asyncio.run(main())


@app.command("scan-now")
def scan_now(config: ConfigOpt = None) -> None:
    """Executa um ciclo de coleta, análise e remediação imediatamente."""
    _run(config, forever=False)


@app.command()
def start(config: ConfigOpt = None) -> None:
    """Inicia o daemon de polling contínuo (Ctrl+C / SIGTERM encerram com graça)."""
    _run(config, forever=True)


def _decide(approval_id: int, approve: bool) -> None:
    with _secure_errors():
        db = Database(default_db_path(), harden_parent=True)
    try:
        ok = db.decide_approval(approval_id, approve, via="cli")
    finally:
        db.close()
    if not ok:
        raise _fail(f"pedido {approval_id} inexistente, já decidido ou expirado")
    console.print(f"pedido {approval_id} {'aprovado' if approve else 'negado'}")


@app.command()
def approve(approval_id: int) -> None:
    """Aprova um pedido de permissão pendente (vale só para a ação pedida)."""
    _decide(approval_id, True)


@app.command()
def deny(approval_id: int) -> None:
    """Nega um pedido de permissão pendente."""
    _decide(approval_id, False)


@app.command()
def approvals(
    all_: Annotated[bool, typer.Option("--all", help="Inclui decididos")] = False,
) -> None:
    """Lista pedidos de aprovação (pendentes por padrão)."""
    with _secure_errors():
        db = Database(default_db_path(), harden_parent=True)
    try:
        rows = db.list_approvals(None if all_ else "pending")
    finally:
        db.close()
    table = Table("ID", "CVE", "Repo", "Ação", "Status", "Expira")
    for r in rows:
        table.add_row(
            str(r["id"]), r["cve_id"], r["repo"], r["action"], r["status"], r["expires_at"]
        )
    console.print(table)


if __name__ == "__main__":
    app()
