"""Allowlist de comandos do agente (S1), validação de argumentos e ambiente mínimo (S4)."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Sequence

from cve_agent.agents.argcheck import dangerous_token
from cve_agent.agents.base import RemediationTask

# Instalações sempre sem scripts de ciclo de vida (postinstall etc.)
_BY_ECOSYSTEM = {
    "npm": [
        "npm install --ignore-scripts",
        "npm ci --ignore-scripts",
        "npm update --ignore-scripts",
        "npm ls",
        "npm view",
        "npm audit",
        "yarn install --ignore-scripts",
        "yarn upgrade --ignore-scripts",
        "yarn add --ignore-scripts",
        "yarn why",
        "pnpm install --ignore-scripts",
        "pnpm update --ignore-scripts",
        "pnpm why",
    ],
    "pypi": [
        "pip install",
        "pip show",
        "pip list",
        "uv lock",
        "uv pip install",
        "uv sync",
        "poetry lock",
        "poetry update",
        "poetry show",
    ],
    "go": ["go get", "go mod tidy", "go mod download", "go list", "go build", "go vet"],
    "crates.io": ["cargo update", "cargo build", "cargo check", "cargo tree"],
}
_READONLY = ["npm ls", "npm view", "pip list", "pip show", "go list", "cargo tree"]

_ENV_ALLOW = {
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LANGUAGE",
    "TERM",
    "TZ",
    "SHELL",
    "TMPDIR",
    "LC_ALL",
    "LC_CTYPE",
    "NO_COLOR",
    "CI",
}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_META = re.compile(r"[;&|<>$`\\*?(){}\[\]!~'\"#]")
MAX_CMD = 200


def allowed_bash_prefixes(task: RemediationTask) -> list[str]:
    prefixes: list[str] = []
    for m in task.scan.matches:
        prefixes += _BY_ECOSYSTEM.get(m.split(":", 1)[0].lower(), [])
    if not task.scan.matches:
        prefixes += _READONLY
    if task.repo.test_command:
        prefixes.append(task.repo.test_command)
    return list(dict.fromkeys(prefixes))


def bash_allowed(command: str, prefixes: list[str], extra_rules: list[str]) -> bool:
    if f"Bash({command})" in extra_rules and approvable(command):
        return True
    if _CONTROL.search(command) or len(command) > 2000:
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    for p in prefixes:
        pt = shlex.split(p)
        if not pt or tokens[: len(pt)] != pt:
            continue
        rest = tokens[len(pt) :]
        if any(dangerous_token(t) for t in rest):
            return False
        return True
    return False


def approvable(command: str) -> bool:
    """Só comandos curtos, sem metacaracteres/controle e sem tokens perigosos viram pedido."""
    if not command or len(command) > MAX_CMD or _CONTROL.search(command) or _META.search(command):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    return bool(tokens) and not any(dangerous_token(t) for t in tokens[1:])


def safe_env(extra: Sequence[str] = (), cache_env: dict[str, str] | None = None) -> dict[str, str]:
    """Allowlist de variáveis (nunca chaves de API, tokens, SSH_AUTH_SOCK...), + `pass_env`."""
    names = _ENV_ALLOW | set(extra)
    env = {k: v for k, v in os.environ.items() if k in names}
    env.update(cache_env or {})
    return env


def sanitize_line(text: str, limit: int = 300) -> str:
    return _CONTROL.sub(" ", text)[:limit]
