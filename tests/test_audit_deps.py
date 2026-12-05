"""Testes offline (sem rede) da trava de dependencias D13 / CA-13."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tomllib
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "audit-deps.sh"
PARSER = ROOT / "scripts" / "audit_ignore.py"
TODAY = date(2026, 12, 4)

BASELINE_DEPS = [
    "pydantic>=2.6",
    "pyyaml>=6.0",
    "typer>=0.12",
    "rich>=13.7",
    "httpx>=0.27",
    "packaging>=24",
    "defusedxml>=0.7",
]


def _load():
    spec = importlib.util.spec_from_file_location("audit_ignore", PARSER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def ai():
    return _load()


def test_parser_valid_line(ai):
    text = "# comentario\n\nGHSA-aaaa-bbbb-cccc  expira 2027-01-31  sem correcao upstream\n"
    assert ai.parse_ignore(text, TODAY) == ["GHSA-aaaa-bbbb-cccc"]


def test_parser_cve_id_accepted(ai):
    assert ai.parse_ignore("CVE-2026-0001  expira 2027-01-01  motivo x", TODAY) == ["CVE-2026-0001"]


def test_parser_empty_and_comments_ok(ai):
    assert ai.parse_ignore("", TODAY) == []
    assert ai.parse_ignore("# so comentario\n   \n", TODAY) == []


def test_parser_rejects_missing_reason(ai):
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore("CVE-2026-0001  expira 2027-01-01", TODAY)


def test_parser_rejects_missing_date(ai):
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore("CVE-2026-0001  motivo qualquer", TODAY)


def test_parser_rejects_expired_with_injected_clock(ai):
    line = "CVE-2026-0001  expira 2026-12-03  motivo"
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore(line, TODAY)
    # no proprio dia ainda vale; relogio anterior tambem
    assert ai.parse_ignore("CVE-2026-0001  expira 2026-12-04  motivo", TODAY)
    assert ai.parse_ignore(line, date(2026, 12, 1)) == ["CVE-2026-0001"]


@pytest.mark.parametrize(
    "line",
    [
        "nao-e-id  expira 2027-01-01  motivo",
        "CVE-2026-0001  expira 2027-13-99  motivo",
        "CVE-2026-0001  expira 27-01-01  motivo",
        "CVE-2026-0001 --ignore-vuln X expira 2027-01-01 motivo",
        "CVE-2026-0001  expira2027-01-01  motivo",
    ],
)
def test_parser_rejects_malformed(ai, line):
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore(line, TODAY)


def test_parser_cli_emits_flags_and_fails_closed(tmp_path):
    ok = tmp_path / "ok"
    ok.write_text("CVE-2099-0001  expira 2099-01-01  motivo\n", encoding="utf-8")
    r = subprocess.run([sys.executable, "-I", str(PARSER), str(ok)], capture_output=True, text=True)
    assert r.returncode == 0
    assert r.stdout.split() == ["--ignore-vuln", "CVE-2099-0001"]
    bad = tmp_path / "bad"
    bad.write_text("CVE-2099-0001  expira 2099-01-01\n", encoding="utf-8")
    r = subprocess.run(
        [sys.executable, "-I", str(PARSER), str(bad)], capture_output=True, text=True
    )
    assert r.returncode != 0
    assert r.stdout == ""
    missing = subprocess.run(
        [sys.executable, "-I", str(PARSER), str(tmp_path / "nope")],
        capture_output=True,
        text=True,
    )
    assert missing.returncode != 0


def test_repo_ignore_file_is_valid(ai):
    text = (ROOT / ".pip-audit-ignore").read_text(encoding="utf-8")
    ai.parse_ignore(text, date.today())


def test_wrapper_exists_executable_and_strict():
    assert SCRIPT.is_file()
    assert os.access(SCRIPT, os.X_OK)
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    assert lines[0] in ("#!/usr/bin/env bash", "#!/bin/bash")
    assert "set -euo pipefail" in lines[:10]
    body = "\n".join(lines)
    assert "pip-audit" in body and "--strict" in body
    assert "audit_ignore.py" in body


def test_pyproject_pip_audit_only_in_dev_extra():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["dependencies"] == BASELINE_DEPS
    dev = data["project"]["optional-dependencies"]["dev"]
    assert any(d.startswith("pip-audit>=") for d in dev)
    others = {k: v for k, v in data["project"]["optional-dependencies"].items() if k != "dev"}
    assert not any("pip-audit" in d for v in others.values() for d in v)
