from pathlib import Path

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


def test_no_url_placeholder():
    assert "<url-do-repositorio>" not in README


def test_real_clone_url_and_cd():
    assert "https://github.com/rcelebrone/Security-Agent-Developer.git" in README
    assert "cd Security-Agent-Developer" in README


def test_documents_audit_deps():
    assert "scripts/audit-deps.sh" in README
    assert ".pip-audit-ignore" in README


def test_audit_uses_environment_pins():
    assert "ambiente instalado" not in README
    assert "pins do ambiente" in README


def test_documents_check_script():
    assert "scripts/check.sh" in README
    script = Path(__file__).resolve().parent.parent / "scripts" / "check.sh"
    assert script.is_file()
    assert script.stat().st_mode & 0o111
    text = script.read_text(encoding="utf-8")
    assert "set -euo pipefail" in text
    for gate in ("ruff check", "ruff format --check", "mypy", "pytest"):
        assert gate in text


def test_documents_rollback_backup_retention():
    assert ".cve-agent-rollback-" in README
    assert "remoção manual" in README


def test_documents_state_file_hardening():
    assert "config.yaml" in README and "0600" in README
    assert "outro uid" in README
    assert "symlink" in README
    assert "approval.key" in README


def test_documents_debug_and_home_env():
    assert "CVE_AGENT_DEBUG=1" in README
    assert "CVE_AGENT_HOME" in README
    assert "vazio" in README


def test_documents_env_value_rejections():
    assert "\\t" in README
    assert "Unicode" in README


def test_cli_runner_keeps_strict_mcp_config():
    """A1 (task 009): copiar .claude.json inteiro só é aceitável porque os MCPs não são carregados."""
    from pathlib import Path

    src = (
        Path(__file__).resolve().parent.parent / "src/cve_agent/agents/cli_runner.py"
    ).read_text()
    assert "--strict-mcp-config" in src
