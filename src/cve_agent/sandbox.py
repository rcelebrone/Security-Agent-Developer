"""Sandbox bubblewrap para agente e testes (SEC-002): raiz somente leitura, HOME oculto,
só o worktree gravável. Fail-closed: sem bwrap o operador precisa declarar `sandbox: none`."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path

from cve_agent import securefs

log = logging.getLogger(__name__)

CRED_MAX_BYTES = 1 * 1024 * 1024
CLAUDE_JSON_MAX_BYTES = 16 * 1024 * 1024

# Toolchains sob $HOME expostas SOMENTE leitura (para node/python/cargo existirem no sandbox)
TOOLCHAIN_DIRS = [".nvm", ".volta", ".pyenv", ".asdf", ".rustup", ".cargo", ".bun", ".local"]
# Estado de autenticação dos CLIs de IA (leitura/escrita) — só no perfil do agente
CLI_STATE = {
    "claude": [],  # SEC-017: claude usa um perfil DESCARTÁVEL (cli_profile), nunca o real em RW
    "gemini": [".gemini"],
    "aider": [".aider", ".aider.conf.yml"],
}
CLAUDE_CFG = "/tmp/.claude-config"  # onde o perfil descartável aparece dentro do sandbox
HOOK_PATH = "/tmp/.cve-hook/argcheck.py"  # hook PreToolUse (somente leitura no sandbox)
# Caches redirecionados para o tmpfs (HOME não é gravável)
CACHE_ENV = {
    "npm_config_cache": "/tmp/.npm",
    "YARN_CACHE_FOLDER": "/tmp/.yarn",
    "PIP_CACHE_DIR": "/tmp/.pip",
    "UV_CACHE_DIR": "/tmp/.uv",
    "GOCACHE": "/tmp/.gocache",
    "GOMODCACHE": "/tmp/.gomod",
    "GOFLAGS": "-modcacherw",
}


class SandboxError(Exception):
    pass


@lru_cache(maxsize=1)
def bwrap_usable() -> bool:
    exe = shutil.which("bwrap")
    if not exe:
        return False
    try:
        r = subprocess.run([exe, "--ro-bind", "/", "/", "true"], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


class Sandbox:
    def __init__(self, mode: str = "auto", extra_ro: Sequence[str] = ()) -> None:
        if mode not in ("auto", "bwrap", "none"):
            raise SandboxError(f"modo de sandbox inválido: {mode}")
        self.enabled = mode != "none"
        self.extra_ro = [Path(p) for p in extra_ro]
        if self.enabled and not bwrap_usable():
            raise SandboxError(
                "sandbox exige `bwrap` (bubblewrap) funcional. Instale-o, ou declare "
                "conscientemente `ai_agent.sandbox: none` (execução sem isolamento; use apenas "
                "dentro de um container/VM descartável)."
            )

    @property
    def cache_env(self) -> dict[str, str]:
        return dict(CACHE_ENV) if self.enabled else {}

    @contextmanager
    def cli_profile(self, tool: str) -> Iterator[Path | None]:
        """Perfil descartável do claude: só as credenciais são copiadas; settings/hooks/MCP que o
        agente escrever morrem com o diretório (não persistem no perfil real do usuário)."""
        if not self.enabled or tool != "claude":
            yield None
            return
        home = Path.home()
        with tempfile.TemporaryDirectory(prefix="cve-agent-cli-") as d:
            dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                for src, dst, limit in (
                    (home / ".claude" / ".credentials.json", ".credentials.json", CRED_MAX_BYTES),
                    (home / ".claude.json", ".claude.json", CLAUDE_JSON_MAX_BYTES),
                ):
                    try:
                        securefs.copy_regular_file(src, dfd, dst, max_bytes=limit)
                    except FileNotFoundError:
                        continue  # origem ausente: comportamento atual (não é erro)
                    except (securefs.SecureFsError, OSError):
                        log.warning("cópia de %s para o perfil do CLI pulada (recusada)", dst)
            finally:
                os.close(dfd)
            yield Path(d)

    def wrap(
        self,
        argv: Sequence[str],
        worktree: Path | str,
        *,
        cli_tool: str | None = None,
        profile: Path | None = None,
        hook: Path | None = None,
    ) -> list[str]:
        if not self.enabled:
            return list(argv)
        wt = str(Path(worktree).resolve())
        home = Path.home()
        cmd = [
            "bwrap",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            str(home),
        ]
        for hidden in ("/run/user", "/mnt", "/media", "/root"):
            if Path(hidden).is_dir():
                cmd += ["--tmpfs", hidden]
        for d in [*(home / t for t in TOOLCHAIN_DIRS), *self.extra_ro]:
            if d.exists():
                cmd += ["--ro-bind", str(d), str(d)]
        if cli_tool:
            for name in CLI_STATE.get(cli_tool, []):
                p = home / name
                if p.exists():
                    cmd += ["--bind", str(p), str(p)]
        if profile:
            cmd += ["--bind", str(profile), CLAUDE_CFG]
        if hook:
            cmd += ["--ro-bind", str(hook), HOOK_PATH]
        cmd += [
            "--bind",
            wt,
            wt,
            "--chdir",
            wt,
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--",
            *argv,
        ]
        return cmd
