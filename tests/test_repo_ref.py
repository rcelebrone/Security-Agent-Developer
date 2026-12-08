"""``parse_repo_ref``: tabela de casos (OM-REV-2 da task 002; task 009 P19)."""

from __future__ import annotations

import pytest

from cve_agent import setup_wizard as sw

OK = [
    ("https://github.com/org/repo", "org/repo"),
    ("https://github.com/org/repo.git", "org/repo"),
    ("https://github.com/org/repo/", "org/repo"),
    ("https://github.com/org/repo.git/", "org/repo"),
    ("  https://github.com/org/repo  ", "org/repo"),
    ("git@github.com:org/repo", "org/repo"),
    ("git@github.com:org/repo.git", "org/repo"),
    ("org/repo", "org/repo"),
    ("org/repo.git", "org/repo"),
    ("org/repo/", "org/repo"),
    ("org/my.repo", "org/my.repo"),
    ("o-r_g/r.e-p_o", "o-r_g/r.e-p_o"),
]

BAD = [
    "ssh://git@github.com/org/repo.git",  # forma ssh:// não é aceita pelo parser (só scp-like)
    "http://github.com/org/repo",  # somente https
    "",
    "   ",
    "repo",
    "org/",
    "/repo",
    "org/repo/extra/more",
    "org/repo.git.git",
    "org/..",
    "org/.",
    "../repo",
    "./repo",
    "org/.git",
    "https://github.com/org/..",
    "https://github.com/../repo",
    "git@github.com:org/..",
    "git@github.com:../repo",
    "https://gitlab.com/org/repo-inexistente-xyz",
    "org/re po",
    "org/repo;rm -rf",
    "org/repo\nx",
]


@pytest.mark.parametrize("raw,slug", OK)
def test_github_refs_normalize(raw, slug, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # evita colidir com caminho local existente
    ref = sw.parse_repo_ref(raw)
    assert ref.kind == "github" and ref.slug == slug


@pytest.mark.parametrize("raw", BAD)
def test_invalid_refs_raise_setup_error(raw, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(sw.SetupError):
        sw.parse_repo_ref(raw)


def test_error_message_does_not_echo_input(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        sw.parse_repo_ref("org/..")
    assert "org/.." not in str(ei.value)
