import logging

import httpx
import pytest
from typer.testing import CliRunner

from cve_agent.agents.base import AgentError
from cve_agent.config import Config
from cve_agent.logging_setup import RedactingFormatter, collect_secrets
from cve_agent.main import app
from cve_agent.runtime import build_driver


def test_redaction(monkeypatch):
    monkeypatch.setenv("MY_API_KEY", "abcdefgh12345")
    monkeypatch.setenv("SHORT_TOKEN", "x")
    secrets = collect_secrets()
    assert "abcdefgh12345" in secrets and "x" not in secrets
    fmt = RedactingFormatter(secrets)
    rec = logging.LogRecord(
        "n", logging.ERROR, "f", 1, "falhou em https://h/abcdefgh12345 ok", None, None
    )
    assert "abcdefgh12345" not in fmt.format(rec) and "***" in fmt.format(rec)


def test_driver_selection_errors(monkeypatch):  # CA9
    for k in ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    api = Config.model_validate({"ai_agent": {"driver": "api"}})
    with pytest.raises(AgentError, match="ANTHROPIC_API_KEY"):
        build_driver(api, httpx.AsyncClient())
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    build_driver(api, httpx.AsyncClient())  # com chave: ok
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(AgentError, match="PATH"):
        build_driver(
            Config.model_validate(
                {"ai_agent": {"cli_tool": "gemini", "allow_unrestricted_cli": True}}
            ),
            httpx.AsyncClient(),
        )


def test_scan_now_and_start_fail_cleanly_without_config():
    r = CliRunner()
    for cmd in ("scan-now", "start"):
        res = r.invoke(app, [cmd])
        assert res.exit_code == 1 and "init" in res.output
