"""Git worktrees temporários e isolados para o agente trabalhar (S3, SEC-001).

Todo git roda com hooks desligados (`core.hooksPath=/dev/null`, `--no-verify`) e ambiente mínimo:
o worktree contém código escrito/alterado pelo agente e hooks dele nunca devem executar aqui.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cve_agent.agents.argcheck import dangerous_token
from cve_agent.agents.permissions import safe_env
from cve_agent.proc import ProcResult, Runner, run_cmd

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,80}\Z")
_SAFE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}\Z")
_HARDEN = [
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "commit.gpgsign=false",
]
_GIT_ENV_EXTRA = (
    "SSH_AUTH_SOCK",
    "GIT_SSH_COMMAND",
    "XDG_CONFIG_HOME",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_HOST",
)
# SEC-018: ALLOWLIST — só o que uma correção de dependência legitimamente toca.
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "uv.lock", "Cargo.lock", "go.sum", "requirements.txt", "requirements-dev.txt",
}  # fmt: skip
MANIFESTS = {"package.json", "pyproject.toml", "Cargo.toml", "go.mod"}
SOURCE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".rb",
    ".php", ".cs", ".md", ".txt",
}  # fmt: skip
# arquivos de código que são, na verdade, configuração executada por ferramentas/CI
_EXECUTED_CONFIG = re.compile(
    r"(^|/)(conftest\.py|setup\.py|noxfile\.py|build\.rs|manage\.py|"
    r"[^/]*\.config\.[cm]?[jt]s|\.[^/]*rc\.[cm]?js|sitecustomize\.py|usercustomize\.py|"
    r"[^/]*\.pth)$"
)
_HIDDEN_CFG = re.compile(r"(^|/)\.[^/]+(/|$)")  # qualquer diretório/arquivo oculto
_DEP_KEYS = {
    "package.json": {"dependencies", "devDependencies", "optionalDependencies",
                     "peerDependencies", "overrides", "resolutions"},
}  # fmt: skip
_TOML_DEP_PATHS = [
    ("project", "dependencies"), ("project", "optional-dependencies"),
    ("tool", "poetry", "dependencies"), ("tool", "poetry", "group"),
    ("tool", "poetry", "dev-dependencies"), ("dependency-groups",),
    ("dependencies",), ("dev-dependencies",), ("build-dependencies",),
]  # fmt: skip


def _strip_dep_keys(name: str, data: dict[str, Any]) -> dict[str, Any]:
    d: dict[str, Any] = json.loads(json.dumps(data))
    if name == "package.json":
        for k in _DEP_KEYS[name]:
            d.pop(k, None)
        return d
    for path in _TOML_DEP_PATHS:
        cur: Any = d
        for k in path[:-1]:
            cur = cur.get(k, {}) if isinstance(cur, dict) else {}
        if isinstance(cur, dict):
            cur.pop(path[-1], None)
    return d


def _dep_values(name: str, data: dict[str, Any]) -> list[str]:
    out: list[str] = []
    if name == "package.json":
        for k in _DEP_KEYS[name]:
            blob = json.dumps(data.get(k, {}))
            out += re.findall(r'"([^"]*)"', blob)
    return out


class WorktreeError(Exception):
    pass


@dataclass
class Worktree:
    repo_path: Path
    path: Path
    branch: str
    base_branch: str
    git_pointer: str = ""  # conteúdo original do arquivo .git do worktree


def branch_name(cve_id: str) -> str:
    if not _SAFE_ID.match(cve_id) or ".." in cve_id or cve_id.endswith(".lock"):
        raise WorktreeError(f"id de CVE inválido para nome de branch: {cve_id!r}")
    return f"fix/security-{cve_id}"


def git_env() -> dict[str, str]:
    env = safe_env(_GIT_ENV_EXTRA)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


class WorktreeManager:
    def __init__(self, base_dir: Path | str, runner: Runner = run_cmd) -> None:
        self.base_dir = Path(base_dir)
        self.run = runner

    def _git(self, repo: Path, *args: str, timeout: float = 120) -> ProcResult:
        return self.run(["git", *_HARDEN, "-C", str(repo), *args], env=git_env(), timeout=timeout)

    def branch_exists(self, repo_path: Path | str, cve_id: str) -> bool:
        ref = f"refs/heads/{branch_name(cve_id)}"
        return self._git(Path(repo_path), "rev-parse", "--verify", "--quiet", ref).ok

    def commits_ahead(self, repo_path: Path | str, base_branch: str, cve_id: str) -> int:
        out = self._git(
            Path(repo_path), "rev-list", "--count", f"{base_branch}..{branch_name(cve_id)}"
        ).stdout.strip()
        return int(out) if out.isdigit() else 0

    def last_commit_body(self, repo_path: Path | str, cve_id: str) -> str:
        return self._git(Path(repo_path), "log", "-1", "--format=%b", branch_name(cve_id)).stdout

    def create(
        self, repo_path: Path | str, base_branch: str, cve_id: str, *, reuse_existing: bool = False
    ) -> Worktree:
        repo = Path(repo_path)
        branch = branch_name(cve_id)
        if branch == base_branch:  # defesa em profundidade: nunca na base
            raise WorktreeError("branch de correção não pode ser a branch base")
        if not _SAFE_REF.match(base_branch) or ".." in base_branch:
            raise WorktreeError(f"nome de branch base inválido: {base_branch!r}")
        if not self._git(repo, "rev-parse", "--verify", "--quiet", base_branch).ok:
            raise WorktreeError(f"branch base '{base_branch}' não existe em {repo}")
        exists = self.branch_exists(repo, cve_id)
        if exists and not reuse_existing:
            raise WorktreeError(f"branch {branch} já existe em {repo}")
        self.base_dir.mkdir(parents=True, exist_ok=True)
        path = Path(tempfile.mkdtemp(prefix=f"{repo.name}-{cve_id}-", dir=self.base_dir))
        args = (
            ["worktree", "add", str(path), branch]
            if exists
            else ["worktree", "add", "-b", branch, str(path), base_branch]
        )
        res = self._git(repo, *args)
        if not res.ok:
            shutil.rmtree(path, ignore_errors=True)
            raise WorktreeError(f"git worktree add falhou: {res.stderr.strip()[:300]}")
        pointer = (path / ".git").read_text() if (path / ".git").is_file() else ""
        return Worktree(
            repo_path=repo, path=path, branch=branch, base_branch=base_branch, git_pointer=pointer
        )

    def verify_git_pointer(self, wt: Worktree) -> None:
        """O agente não pode redirecionar o gitdir do worktree para outro repositório."""
        f = wt.path / ".git"
        if wt.git_pointer and (not f.is_file() or f.read_text() != wt.git_pointer):
            raise WorktreeError("o arquivo .git do worktree foi alterado pelo agente")

    def has_changes(self, wt: Worktree) -> bool:
        self.verify_git_pointer(wt)
        return bool(self._git(wt.path, "status", "--porcelain").stdout.strip())

    def _identity_args(self, wt: Worktree) -> list[str]:
        if self._git(wt.path, "config", "user.email").stdout.strip():
            return []
        return ["-c", "user.name=cve-agent", "-c", "user.email=cve-agent@localhost"]

    def commit_all(self, wt: Worktree, message: str) -> bool:
        """Commita tudo na branch de correção. Retorna False se não havia mudanças."""
        self.verify_git_pointer(wt)
        head = self._git(wt.path, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        if head != wt.branch:
            raise WorktreeError(f"HEAD do worktree é '{head}', esperado '{wt.branch}'")
        if not self.has_changes(wt):
            return False
        steps = (
            ["add", "-A"],
            [*self._identity_args(wt), "commit", "-q", "--no-verify", "-m", message],
        )
        for args in steps:
            res = self._git(wt.path, *args)
            if not res.ok:
                raise WorktreeError(
                    f"git {args[-1] if args[0] == '-c' else args[0]} falhou: "
                    f"{res.stderr.strip()[:300]}"
                )
        return True

    def changed_files(self, wt: Worktree) -> list[str]:
        out = self._git(wt.path, "diff", "--name-only", f"{wt.base_branch}...HEAD").stdout
        return [ln for ln in out.splitlines() if ln]

    def risky_changes(self, wt: Worktree) -> list[str]:
        """Allowlist (SEC-018): tudo que não é lockfile/manifesto (só deps) ou código-fonte comum."""
        self.verify_git_pointer(wt)
        names = self._git(wt.path, "status", "--porcelain", "-z", "--untracked-files=all").stdout
        changed = [e[3:] for e in names.split("\0") if len(e) > 3]
        risky: list[str] = []
        for f in changed:
            name = Path(f).name
            if name in MANIFESTS:
                if self._manifest_risky(wt, f):
                    risky.append(f"{f} (campos fora de dependências alterados)")
            elif name in LOCKFILES:
                continue
            elif (
                _EXECUTED_CONFIG.search(f)
                or _HIDDEN_CFG.search(f)
                or Path(f).suffix not in SOURCE_EXT
            ):
                risky.append(f)
        return sorted(set(risky))

    def _manifest_risky(self, wt: Worktree, f: str) -> bool:
        name = Path(f).name
        if name not in ("package.json", "pyproject.toml"):
            return False  # Cargo.toml/go.mod: sem execução declarativa fora de build.rs (já risky)
        base = self._git(wt.path, "show", f"{wt.base_branch}:{f}").stdout
        try:
            if name == "package.json":
                old, new = json.loads(base or "{}"), json.loads((wt.path / f).read_text())
            else:
                import tomllib

                old = tomllib.loads(base or "")
                new = tomllib.loads((wt.path / f).read_text())
        except (ValueError, OSError):
            return True
        if _strip_dep_keys(name, old) != _strip_dep_keys(name, new):
            return True
        return any(
            dangerous_token(v)
            for v in _dep_values(name, new)
            if v and v[0] not in "^~<>=*0123456789"
        )

    def remove(self, wt: Worktree, *, delete_branch: bool = False) -> None:
        self._git(wt.repo_path, "worktree", "remove", "--force", str(wt.path))
        shutil.rmtree(wt.path, ignore_errors=True)
        self._git(wt.repo_path, "worktree", "prune")
        if delete_branch:
            self._git(wt.repo_path, "branch", "-D", wt.branch)
