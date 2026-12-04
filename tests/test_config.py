import pytest

from cve_agent.config import ConfigError, load_config

BASE = """
sources:
  - type: nvd
    min_cvss: 7.0
repositories:
  - name: a
    path: /x
notifications:
  webhooks:
    - type: generic
      url: "${HOOK}"
      enabled: ENABLED
"""


def write(tmp_path, text):
    p = tmp_path / "c.yaml"
    p.write_text(text)
    return p


def test_valid_config_expands_env(tmp_path):
    cfg = load_config(write(tmp_path, BASE.replace("ENABLED", "true")), env={"HOOK": "https://h"})
    assert cfg.notifications.webhooks[0].url == "https://h"
    assert cfg.repositories[0].base_branch == "main"


def test_missing_env_var_is_error(tmp_path):
    with pytest.raises(ConfigError, match="HOOK"):
        load_config(write(tmp_path, BASE.replace("ENABLED", "true")), env={})


def test_disabled_entry_does_not_require_env(tmp_path):
    cfg = load_config(write(tmp_path, BASE.replace("ENABLED", "false")), env={})
    assert cfg.notifications.webhooks[0].enabled is False


def test_invalid_values_give_readable_error(tmp_path):
    p = write(tmp_path, "ai_agent:\n  driver: banana\n")
    with pytest.raises(ConfigError, match="ai_agent.driver"):
        load_config(p, env={})


def test_duplicate_repo_names_rejected(tmp_path):
    p = write(tmp_path, "repositories:\n  - {name: a, path: /x}\n  - {name: a, path: /y}\n")
    with pytest.raises(ConfigError, match="duplicados"):
        load_config(p, env={})


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="init"):
        load_config(tmp_path / "nope.yaml", env={})
