"""Guardrail AST (CA-11): todo Typer(...) em src/ desliga locals em tracebacks."""

import ast
from pathlib import Path

from cve_agent.main import app

SRC = Path(__file__).resolve().parents[1] / "src"
FLAG = "pretty_exceptions_show_locals"


def _is_typer_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    f = node.func
    return (isinstance(f, ast.Name) and f.id == "Typer") or (
        isinstance(f, ast.Attribute)
        and f.attr == "Typer"
        and isinstance(f.value, ast.Name)
        and f.value.id == "typer"
    )


def find_violations(source: str, filename: str = "<src>") -> list[str]:
    bad = []
    for node in ast.walk(ast.parse(source, filename)):
        if _is_typer_call(node):
            ok = any(
                kw.arg == FLAG and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
            if not ok:
                bad.append(f"{filename}:{node.lineno}")
    return bad


def test_all_src_typer_calls_disable_locals():
    files = list(SRC.rglob("*.py"))
    assert files
    violations = []
    for p in files:
        violations += find_violations(p.read_text(encoding="utf-8"), str(p))
    assert violations == []


def test_detector_flags_missing_flag():
    assert find_violations("import typer\napp = typer.Typer()\n")
    assert find_violations(
        "from typer import Typer\napp = Typer(pretty_exceptions_show_locals=True)\n"
    )
    assert not find_violations(
        "import typer\napp = typer.Typer(pretty_exceptions_show_locals=False)\n"
    )


def test_app_flags():
    assert app.pretty_exceptions_show_locals is False
    assert app.pretty_exceptions_enable is False
