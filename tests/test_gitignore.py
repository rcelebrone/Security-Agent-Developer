"""Harness: configuração local (repo alvo, webhooks, chaves, estado) nunca pode ser versionada."""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

LOCAL_ONLY = [
    ".env",
    ".env.local",
    "config.yaml",
    "state.db",
    "state.db-wal",
    "approval.key",
    ".cve-agent/config.yaml",
    ".cve-agent/.env",
    ".cve-agent/repos/x/package.json",
    # SEC-004-R1: backups/temporários do securefs contêm o .env anterior
    ".cve-agent-rollback-0123456789abcdef",
    ".cve-agent-tmp-0123456789abcdef",
    # SEC-004-R2/R3: variantes de chave/config, cache de auditoria, venvs alternativos
    "approval.key.bak",
    "approval.key.old",
    "config.yaml.bak",
    "config.yaml~",
    "chave.pem",
    "algo.key",
    ".envrc",
    ".pip-audit-cache/x",
    "venv/bin/python",
    "env/bin/python",
]
TRACKED_OK = [".env.example", "config.example.yaml"]


def _ignored(path: str) -> bool:
    r = subprocess.run(
        ["git", "check-ignore", "-q", "--no-index", path], cwd=ROOT, capture_output=True
    )
    return r.returncode == 0


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="fora de um checkout git")
@pytest.mark.parametrize("path", LOCAL_ONLY)
def test_local_config_is_ignored(path):
    assert _ignored(path), f"{path} deveria estar no .gitignore"


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="fora de um checkout git")
@pytest.mark.parametrize("path", TRACKED_OK)
def test_examples_stay_tracked(path):
    assert not _ignored(path), f"{path} é exemplo versionado e não pode ser ignorado"


def test_securefs_prefixes_are_in_gitignore():
    """Contrato: todo prefixo de arquivo temporário/backup do securefs deve estar ignorado."""
    from cve_agent import securefs

    text = (ROOT / ".gitignore").read_text()
    for prefix in (securefs.TMP_PREFIX, securefs.BAK_PREFIX):
        assert f"{prefix}*" in text.splitlines()
