"""Smoke do instalador (P17): so valida sintaxe do script e a documentacao (sem rede)."""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "scripts" / "smoke-install.sh"


def test_smoke_script_is_executable_and_strict():
    assert SMOKE.is_file()
    assert SMOKE.stat().st_mode & 0o111
    text = SMOKE.read_text(encoding="utf-8")
    assert "set -euo pipefail" in text
    assert "mktemp -d" in text and "trap" in text


def test_smoke_script_bash_syntax():
    r = subprocess.run(["bash", "-n", str(SMOKE)], capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(
        ["bash", "-n", str(ROOT / "install.sh")], capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stderr


def test_readme_mentions_smoke_install():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "scripts/smoke-install.sh" in readme
    assert "rede" in readme
