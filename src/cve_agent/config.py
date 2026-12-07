"""Carga e validação do config.yaml (Pydantic) com expansão de ${VAR}."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator

from cve_agent import securefs
from cve_agent.models import RepoConfig

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    """Erro de configuração com mensagem apresentável ao usuário."""


def home_dir() -> Path:
    try:
        return securefs.home_path()
    except securefs.SecureFsError as exc:
        raise ConfigError(str(exc)) from None


def default_config_path() -> Path:
    return home_dir() / "config.yaml"


def default_db_path() -> Path:
    return home_dir() / "state.db"


class DaemonConfig(BaseModel):
    poll_interval_minutes: int = Field(default=15, ge=1)
    worktree_base_dir: str = "/tmp/cve-agent-worktrees"
    initial_lookback_hours: int = Field(default=24, ge=1)
    max_remediations_per_cycle: int = Field(default=5, ge=1)


class AIAgentConfig(BaseModel):
    driver: Literal["cli", "api"] = "cli"
    cli_tool: Literal["claude", "gemini", "aider"] = "claude"
    model: str = "claude-sonnet-4-6"
    max_retries_on_test_fail: int = Field(default=2, ge=0, le=5)
    api_provider: Literal["anthropic", "gemini", "openai"] = "anthropic"
    timeout_minutes: int = Field(default=30, ge=1)
    sandbox: Literal["auto", "bwrap", "none"] = "auto"
    sandbox_extra_ro: list[str] = Field(default_factory=list)
    pass_env: list[str] = Field(default_factory=list)
    allow_unrestricted_cli: bool = False


class _Source(BaseModel):
    enabled: bool = True


class OSVSource(_Source):
    type: Literal["osv"]
    min_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = "MEDIUM"


class GitHubAdvisoriesSource(_Source):
    type: Literal["github_advisories"]
    min_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"


class NVDSource(_Source):
    type: Literal["nvd"]
    min_cvss: float = Field(default=7.0, ge=0, le=10)


class RSSSource(_Source):
    type: Literal["rss"]
    name: str
    url: str


SourceConfig = Annotated[
    OSVSource | GitHubAdvisoriesSource | NVDSource | RSSSource, Field(discriminator="type")
]


class _Webhook(BaseModel):
    enabled: bool = True


class GoogleChatWebhook(_Webhook):
    type: Literal["google_chat"]
    url: str


class TelegramWebhook(_Webhook):
    type: Literal["telegram"]
    bot_token: str
    chat_id: str


class SlackDiscordWebhook(_Webhook):
    type: Literal["slack", "discord"]
    url: str


class GenericWebhook(_Webhook):
    type: Literal["generic"]
    url: str


WebhookConfig = Annotated[
    GoogleChatWebhook | TelegramWebhook | SlackDiscordWebhook | GenericWebhook,
    Field(discriminator="type"),
]


class NotificationsConfig(BaseModel):
    webhooks: list[WebhookConfig] = Field(default_factory=list)


class ApprovalsConfig(BaseModel):
    enabled: bool = True
    timeout_minutes: int = Field(default=30, ge=1)
    listen_host: str = "127.0.0.1"
    listen_port: int = Field(default=8765, ge=0, le=65535)
    public_base_url: str | None = None
    retry_after_hours: int = Field(default=24, ge=1)


class Config(BaseModel):
    daemon: DaemonConfig = Field(default_factory=DaemonConfig)
    ai_agent: AIAgentConfig = Field(default_factory=AIAgentConfig)
    sources: list[SourceConfig] = Field(default_factory=list)
    repositories: list[RepoConfig] = Field(default_factory=list)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    approvals: ApprovalsConfig = Field(default_factory=ApprovalsConfig)

    @model_validator(mode="after")
    def _unique_repo_names(self) -> Config:
        names = [r.name for r in self.repositories]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"nomes de repositório duplicados: {sorted(dupes)}")
        return self


def expand_env(value: Any, env: dict[str, str] | None = None) -> Any:
    """Expande ${VAR} recursivamente. Itens com `enabled: false` são mantidos crus."""
    env = dict(os.environ) if env is None else env
    if isinstance(value, str):

        def sub(m: re.Match[str]) -> str:
            name = m.group(1)
            if name not in env or env[name] == "":
                raise ConfigError(f"variável de ambiente ausente ou vazia: {name}")
            return env[name]

        return _VAR.sub(sub, value)
    if isinstance(value, list):
        return [expand_env(v, env) for v in value]
    if isinstance(value, dict):
        if value.get("enabled") is False:
            return value
        return {k: expand_env(v, env) for k, v in value.items()}
    return value


_CONFIG_MAX_BYTES = 1024 * 1024


def load_raw(path: Path) -> dict[str, Any]:
    p = os.path.abspath(os.fspath(path))
    shown = securefs.sanitize_path(p)
    missing = ConfigError(f"config não encontrado: {shown} (rode `cve-agent init`)")
    try:
        dfd = securefs.open_dir_plain(os.path.dirname(p))
    except FileNotFoundError:
        raise missing from None
    except securefs.SecureFsError as exc:
        raise ConfigError(str(exc)) from None
    try:
        text = securefs.secure_read(
            dfd,
            os.path.basename(p),
            max_bytes=_CONFIG_MAX_BYTES,
            require_owner=False,
            display=p,
        )
    except securefs.SecureFsError as exc:
        if "link simbólico" in str(exc):
            raise ConfigError(
                f"{shown} é um link simbólico; recusado (use o caminho real do arquivo)"
            ) from None
        raise ConfigError(str(exc)) from None
    finally:
        os.close(dfd)
    if text is None:
        raise missing
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (linha {mark.line + 1}, coluna {mark.column + 1})" if mark else ""
        raise ConfigError(f"YAML inválido em {shown}{where}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{shown}: o topo do arquivo deve ser um mapeamento")
    return data


def load_config(path: Path | None = None, env: dict[str, str] | None = None) -> Config:
    path = path or default_config_path()
    data = expand_env(load_raw(path), env)
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        lines = [f"  - {'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        raise ConfigError("config inválido:\n" + "\n".join(lines)) from exc
