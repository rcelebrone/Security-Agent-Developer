"""Abertura de Pull Request no GitHub via `gh` (push + gh pr create)."""

from __future__ import annotations

from cve_agent.git_ops.worktree import _HARDEN, Worktree, git_env
from cve_agent.models import NormalizedCVE, PRResult, ScanResult
from cve_agent.proc import Runner, run_cmd
from cve_agent.redact import md_safe, redact


class PRCreationError(Exception):
    pass


def _code(text: str) -> str:
    return redact(text).replace("`", "'").replace("\n", " ")[:200]


def _safe_url(url: str) -> bool:
    return url.startswith("https://") and not any(c.isspace() or c in "<>()[]`" for c in url)


def primary_package(cve: NormalizedCVE, scan: ScanResult | None = None) -> str:
    if scan and scan.matches:
        return scan.matches[0].split("@")[0].split(":", 1)[-1]
    return str(cve.affected_packages[0].get("name")) if cve.affected_packages else "dependências"


def build_pr_title(cve: NormalizedCVE, scan: ScanResult | None = None) -> str:
    return f"fix(security): remediação de {cve.cve_id} em {primary_package(cve, scan)}"


def build_pr_body(
    cve: NormalizedCVE,
    scan: ScanResult,
    ai_summary: str,
    tests_passed: bool | None,
    files_modified: list[str],
) -> str:
    if tests_passed is True:
        tests = "✅ Passou"
    elif tests_passed is False:
        tests = "⚠️ Falhou (revisão manual necessária)"
    else:
        tests = "ℹ️ Sem suíte de testes configurada"
    score = f" (CVSS {cve.cvss_score})" if cve.cvss_score is not None else ""
    exposed = "\n".join(f"- `{_code(m)}`" for m in scan.matches) or "- (nenhuma dependência direta)"
    files = "\n".join(f"- `{_code(f)}`" for f in files_modified) or "- (nenhum)"
    refs = "\n".join(f"- {r}" for r in cve.references[:5] if _safe_url(r))
    return (
        f"## {cve.cve_id}\n\n"
        f"**Severidade:** {cve.severity.value}{score}  \n**Fonte:** {cve.source}\n\n"
        f"### Análise de Impacto\n{md_safe(ai_summary)}\n\n"
        f"**Dependências expostas:**\n{exposed}\n\n"
        f"### Alterações Realizadas\n{files}\n\n"
        f"### Status dos Testes\n{tests}\n\n"
        + (f"### Referências\n{refs}\n\n" if refs else "")
        + "> PR gerado automaticamente pelo cve-agent. Revisão humana obrigatória; sem auto-merge."
    )


class PRCreator:
    def __init__(self, runner: Runner = run_cmd, remote: str = "origin") -> None:
        self.run = runner
        self.remote = remote

    def create(
        self,
        wt: Worktree,
        cve: NormalizedCVE,
        scan: ScanResult,
        ai_summary: str,
        tests_passed: bool | None,
        files_modified: list[str],
    ) -> PRResult:
        env = git_env()
        if env.get("GITHUB_TOKEN") and not env.get("GH_TOKEN"):
            env["GH_TOKEN"] = env["GITHUB_TOKEN"]
        push = self.run(
            ["git", *_HARDEN, "push", "--no-verify", "-u", self.remote, wt.branch],
            cwd=wt.path, env=env, timeout=300,
        )  # fmt: skip
        if not push.ok:
            raise PRCreationError(f"git push falhou: {redact(push.stderr.strip())[:300]}")
        draft = tests_passed is False
        argv = [
            "gh",
            "pr",
            "create",
            "--head",
            wt.branch,
            "--base",
            wt.base_branch,
            "--title",
            build_pr_title(cve, scan),
            "--body",
            build_pr_body(cve, scan, ai_summary, tests_passed, files_modified),
        ]
        if draft:
            argv.append("--draft")
        res = self.run(argv, cwd=wt.path, env=env, timeout=120)
        if not res.ok:
            raise PRCreationError(f"gh pr create falhou: {redact(res.stderr.strip())[:300]}")
        lines = [ln for ln in res.stdout.splitlines() if ln.startswith("http")]
        if not lines:
            raise PRCreationError("gh pr create não retornou a URL do PR")
        return PRResult(
            url=lines[-1].strip(), branch=wt.branch, draft=draft, tests_passed=tests_passed
        )
