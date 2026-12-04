import pytest


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_AGENT_HOME", str(tmp_path / "home"))
