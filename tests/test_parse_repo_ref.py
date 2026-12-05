"""parse_repo_ref (ADR 001 D10 / SEC-012 / CA-5): normalização de .git e barra final."""

import pytest

from cve_agent import setup_wizard as sw

FORMS = {
    "url": "https://github.com/{o}/{r}",
    "ssh": "git@github.com:{o}/{r}",
    "short": "{o}/{r}",
}


def _ref(form: str, repo: str) -> str:
    return FORMS[form].format(o="org", r=repo)


@pytest.mark.parametrize("form", ["url", "ssh", "short"])
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("repo", "repo"),
        ("repo.git", "repo"),
        ("repo.GIT", "repo"),
        ("repo.gitx", "repo.gitx"),
        ("repo.git/", "repo"),
        ("repo/", "repo"),
        ("my.repo", "my.repo"),
    ],
)
def test_normalizes(form, raw, expected):
    r = sw.parse_repo_ref(_ref(form, raw))
    assert (r.owner, r.repo, r.slug) == ("org", expected, f"org/{expected}")


@pytest.mark.parametrize("form", ["url", "ssh", "short"])
@pytest.mark.parametrize(
    "raw", ["repo.git.git", "repo.GIT.git", "repo.git.GIT", "repo.git.git/", ".", "..", ".git"]
)
def test_rejects(form, raw):
    with pytest.raises(sw.SetupError):
        sw.parse_repo_ref(_ref(form, raw))


@pytest.mark.parametrize("owner", [".", ".."])
def test_rejects_dot_owner(owner):
    with pytest.raises(sw.SetupError):
        sw.parse_repo_ref(f"https://github.com/{owner}/repo")


def test_collision_a_b_c_vs_a_slash_b_c():
    x = sw.parse_repo_ref("a-b/c")
    y = sw.parse_repo_ref("a/b-c")
    assert x.slug != y.slug
    assert (x.owner, x.repo) == ("a-b", "c") and (y.owner, y.repo) == ("a", "b-c")
