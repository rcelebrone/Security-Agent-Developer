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


# --- T022: home_dir delega a securefs.home_path; load_raw por fd ------------------------------
import os  # noqa: E402

from cve_agent import securefs  # noqa: E402
from cve_agent.config import default_config_path, home_dir, load_raw  # noqa: E402


@pytest.mark.parametrize("val", ["", "   ", "\t"])
def test_home_dir_vazio_usa_padrao(monkeypatch, val):
    monkeypatch.setenv("CVE_AGENT_HOME", val)
    assert home_dir() == securefs.home_path()
    assert home_dir().name == ".cve-agent"


def test_home_dir_valor_inalterado_e_absoluto(monkeypatch, tmp_path):
    monkeypatch.setenv("CVE_AGENT_HOME", str(tmp_path / "x"))
    assert home_dir() == tmp_path / "x"
    assert default_config_path() == tmp_path / "x" / "config.yaml"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CVE_AGENT_HOME", "rel")
    assert home_dir() == tmp_path / "rel"


def test_yaml_invalido_nao_vaza_trecho(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("a: SENTINELA_SEGREDO\nb: [unclosed\n  - x: : :\n")
    with pytest.raises(ConfigError) as ei:
        load_raw(p)
    msg = str(ei.value)
    assert "SENTINELA_SEGREDO" not in msg
    assert "linha" in msg and "coluna" in msg


def test_symlink_recusado_com_dica(tmp_path):
    real = tmp_path / "real.yaml"
    real.write_text("daemon: {}\n")
    link = tmp_path / "c.yaml"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="caminho real"):
        load_raw(link)


def test_load_raw_ausente_mantem_mensagem(tmp_path):
    with pytest.raises(ConfigError, match="init"):
        load_raw(tmp_path / "nope.yaml")
    with pytest.raises(ConfigError, match="init"):
        load_raw(tmp_path / "semdir" / "c.yaml")


def test_load_raw_grande_ou_nao_utf8(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_bytes(b"a: " + b"x" * (1024 * 1024 + 10))
    with pytest.raises(ConfigError):
        load_raw(p)
    p.write_bytes(b"a: \xff\xfe\n")
    with pytest.raises(ConfigError):
        load_raw(p)


def test_load_raw_topo_nao_mapeamento_e_vazio(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("- a\n")
    with pytest.raises(ConfigError, match="mapeamento"):
        load_raw(p)
    p.write_text("")
    assert load_raw(p) == {}


def test_load_raw_aceita_dono_qualquer_modo_0644(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("daemon: {}\n")
    os.chmod(p, 0o644)
    assert load_raw(p) == {"daemon": {}}


def test_load_raw_symlink_decided_by_type_not_message(tmp_path, monkeypatch):
    """P5: a dica de symlink depende do tipo da exceção, não do texto da mensagem."""
    p = tmp_path / "c.yaml"
    p.write_text("daemon: {}\n")

    def boom(*a, **k):
        raise securefs.SecureFsError("texto qualquer com link simbólico")

    monkeypatch.setattr(securefs, "secure_read", boom)
    with pytest.raises(ConfigError) as ei:
        load_raw(p)
    assert "caminho real" not in str(ei.value)  # mensagem coincidente não dispara a dica

    def boom2(*a, **k):
        raise securefs.SymlinkRefusedError("qualquer")

    monkeypatch.setattr(securefs, "secure_read", boom2)
    with pytest.raises(ConfigError, match="caminho real"):
        load_raw(p)
