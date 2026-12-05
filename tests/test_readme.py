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
