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
