"""T029 (I15, CA-15): E2E com subprocess real do CLI; 2º `os.replace` falha por injeção."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SENT = "SENTINELA-E2E-86420"
WEBHOOK = f"https://hooks.test/{SENT}"

SITECUSTOMIZE = """
import atexit, json, os

_calls = []
_real = os.replace


def _replace(src, dst, **kw):
    _calls.append(dst)
    if len(_calls) == 2:
        raise OSError(5, "falha injetada SENT_PLACEHOLDER")
    return _real(src, dst, **kw)


os.replace = _replace
_dump = os.environ.get("E2E_ENV_DUMP")
if _dump:
    atexit.register(lambda: open(_dump, "w").write(json.dumps(dict(os.environ))))
""".replace("SENT_PLACEHOLDER", SENT)


def _shims(d: Path) -> Path:
    d.mkdir()
    for name in ("git", "gh", "bwrap", "claude", "rg"):
        p = d / name
        p.write_text('#!/bin/sh\n[ "$1" = "--version" ] && echo "x 1"\necho main\nexit 0\n')
        p.chmod(0o755)
    return d


@pytest.fixture
def scenario(tmp_path):
    shims = _shims(tmp_path / "bin")
    site = tmp_path / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(SITECUSTOMIZE)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    dump = tmp_path / "environ.json"
    src = str(Path(__file__).resolve().parents[1] / "src")
    env = {
        "PATH": str(shims) + os.pathsep + "/usr/bin:/bin",
        "HOME": str(tmp_path),
        "CVE_AGENT_HOME": str(home),
        "PYTHONPATH": os.pathsep.join([str(site), src]),
        "E2E_ENV_DUMP": str(dump),
        "TERM": "dumb",
        "COLUMNS": "200",
    }
    return {"env": env, "repo": repo, "home": home, "dump": dump}


def _answers(repo):
    items = ["claude", str(repo), "", "", "", "", "generic", WEBHOOK, "n", "n"]
    return "\n".join(items) + "\n"


def test_failed_second_replace_restores_state_and_leaks_nothing(scenario):
    home: Path = scenario["home"]
    (home / ".env").write_text("NVD_API_KEY='antigo'\n")
    (home / ".env").chmod(0o600)
    before_env = (home / ".env").read_bytes()
    before_ls = sorted(os.listdir(home))
    r = subprocess.run(
        [sys.executable, "-m", "cve_agent.main", "setup"],
        input=_answers(scenario["repo"]),
        capture_output=True,
        text=True,
        env=scenario["env"],
        timeout=120,
        start_new_session=True,  # sem tty de controle: getpass cai para stdin
        cwd=str(home.parent),
    )
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert SENT not in r.stdout and SENT not in r.stderr
    dumped = json.loads(scenario["dump"].read_text())
    assert SENT not in json.dumps(dumped)  # segredo nunca entra em os.environ (D9)
    assert (home / ".env").read_bytes() == before_env
    assert sorted(os.listdir(home)) == before_ls  # sem state.db/tmp/backup; config ausente
    assert stat.S_IMODE((home / ".env").stat().st_mode) == 0o600


def test_success_path_writes_files_with_modes(scenario):
    env = dict(scenario["env"])
    env["PYTHONPATH"] = env["PYTHONPATH"].split(os.pathsep, 1)[1]  # sem a falha injetada
    r = subprocess.run(
        [sys.executable, "-m", "cve_agent.main", "setup"],
        input=_answers(scenario["repo"]),
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        start_new_session=True,
        cwd=str(scenario["home"].parent),
    )
    assert r.returncode == 0, (r.stdout, r.stderr)
    home: Path = scenario["home"]
    assert SENT not in r.stdout and SENT not in r.stderr
    assert stat.S_IMODE((home / ".env").stat().st_mode) == 0o600
    assert SENT in (home / ".env").read_text()
    assert SENT not in (home / "config.yaml").read_text()
