"""Contratos da task 009 (P9, P10): lista TESTS da mutacao, hash do securefs e README."""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "mutation-securefs.py"
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _tests_tuple() -> tuple[str, ...]:
    spec = importlib.util.spec_from_file_location("mutation_securefs", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mutation_securefs"] = mod  # dataclasses exige o modulo registrado
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop("mutation_securefs", None)
    return tuple(mod.TESTS)


def test_every_securefs_test_is_in_mutation_tests():
    listed = set(_tests_tuple())
    candidates = {
        f"tests/{p.name}"
        for pattern in (
            "test_securefs*.py",
            "test_setup_commit.py",
            "test_commit_pair_invariants.py",
        )
        for p in (ROOT / "tests").glob(pattern)
    }
    # test_securefs_guardrail.py e AST/estatico: nao mata mutantes de comportamento.
    candidates.discard("tests/test_securefs_guardrail.py")
    assert candidates, "nenhum teste candidato encontrado"
    missing = sorted(candidates - listed)
    assert not missing, f"fora de TESTS em scripts/mutation-securefs.py: {missing}"


def test_mutation_tests_exist():
    for rel in _tests_tuple():
        assert (ROOT / rel).is_file(), rel


def test_hash_file_format_and_check_script_warns_without_failing():
    hf = ROOT / "scripts" / ".securefs.sha256"
    token = hf.read_text(encoding="utf-8").split()[0]
    assert len(token) == 64 and all(c in "0123456789abcdef" for c in token)
    check = (ROOT / "scripts" / "check.sh").read_text(encoding="utf-8")
    assert ".securefs.sha256" in check
    assert "reexecute a mutação" in check
    assert "--cov=cve_agent" in check and "--cov-fail-under=93" in check


def test_hash_matches_securefs_or_check_only_warns():
    expected = (ROOT / "scripts" / ".securefs.sha256").read_text(encoding="utf-8").split()[0]
    actual = hashlib.sha256((ROOT / "src" / "cve_agent" / "securefs.py").read_bytes()).hexdigest()
    # divergencia nao falha o teste: so o aviso do check.sh (contrato P9).
    if expected != actual:
        out = subprocess.run(
            ["bash", "-c", _hash_snippet()], cwd=ROOT, capture_output=True, text=True, check=False
        )
        assert out.returncode == 0
        assert "reexecute a mutação" in out.stderr + out.stdout


def _hash_snippet() -> str:
    check = (ROOT / "scripts" / "check.sh").read_text(encoding="utf-8")
    start = check.index("# --- aviso mutação")
    end = check.index("# --- fim aviso mutação")
    return "set -euo pipefail\nPY=python3\n" + check[start:end]


def test_readme_environment_pins_contract():
    assert "versões efetivamente instaladas" in README
    assert "sem o projeto editável" in README
    assert "fixadas pelo projeto" not in README


def test_readme_warns_claude_json_copied_to_sandbox():
    assert "~/.claude.json" in README
    assert "mcpServers" in README
