import pytest

from cve_agent.git_ops.worktree import WorktreeError, WorktreeManager, branch_name
from tests.test_scanner import git, init_git


def test_branch_name_rejects_injection():
    assert branch_name("CVE-2026-1234") == "fix/security-CVE-2026-1234"
    for bad in ["../x", "a b", "x;rm -rf", "--force", "CVE/../../main", ""]:
        with pytest.raises(WorktreeError):
            branch_name(bad)


def test_worktree_lifecycle_never_touches_main_checkout(tmp_path):
    repo = init_git(tmp_path)
    mgr = WorktreeManager(tmp_path / "wts")
    wt = mgr.create(repo, "main", "CVE-2026-1")
    assert wt.branch == "fix/security-CVE-2026-1" and wt.path.exists()
    assert not mgr.has_changes(wt)
    assert mgr.commit_all(wt, "nada") is False
    (wt.path / "a.txt").write_text("2")
    (wt.path / "b.txt").write_text("new")
    assert mgr.commit_all(wt, "fix") is True
    assert sorted(mgr.changed_files(wt)) == ["a.txt", "b.txt"]
    assert (repo / "a.txt").read_text() == "1"  # working dir do usuário intacto
    main_sha = git_out(repo, "rev-parse", "main")
    assert main_sha != git_out(wt.path, "rev-parse", "HEAD")  # main não avançou
    mgr.remove(wt, delete_branch=True)
    assert not wt.path.exists()
    assert "fix/security" not in git_out(repo, "branch")


def git_out(repo, *a):
    import subprocess

    return subprocess.run(
        ["git", "-C", str(repo), *a], check=True, capture_output=True, text=True
    ).stdout


def test_create_errors(tmp_path):
    repo = init_git(tmp_path)
    mgr = WorktreeManager(tmp_path / "wts")
    with pytest.raises(WorktreeError, match="não existe"):
        mgr.create(repo, "nope", "CVE-2026-1")
    git(repo, "branch", "fix/security-CVE-2026-2")
    with pytest.raises(WorktreeError, match="já existe"):
        mgr.create(repo, "main", "CVE-2026-2")
