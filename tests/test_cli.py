import subprocess

from typer.testing import CliRunner

from cve_agent.main import app

runner = CliRunner()


def git_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    return repo


def test_init_creates_config_and_db(tmp_path):
    r = runner.invoke(app, ["init"])
    assert r.exit_code == 0
    assert (tmp_path / "home" / "config.yaml").exists()
    assert (tmp_path / "home" / "state.db").exists()
    assert "já existe" in runner.invoke(app, ["init"]).output


def test_add_repo_and_status(tmp_path):
    runner.invoke(app, ["init"])
    repo = git_repo(tmp_path)
    r = runner.invoke(
        app, ["add-repo", "--name", "novo", "--path", str(repo), "--test-command", "pytest"]
    )
    assert r.exit_code == 0, r.output
    dup = runner.invoke(app, ["add-repo", "--name", "novo", "--path", str(repo)])
    assert dup.exit_code == 1
    assert "já existe" in dup.output
    s = runner.invoke(app, ["status"])
    assert s.exit_code == 0, s.output
    assert "repositórios: 1" in s.output


def test_add_repo_rejects_non_git(tmp_path):
    runner.invoke(app, ["init"])
    r = runner.invoke(app, ["add-repo", "--name", "x", "--path", str(tmp_path)])
    assert r.exit_code == 1


def test_add_repo_rejects_bad_policy(tmp_path):
    runner.invoke(app, ["init"])
    r = runner.invoke(
        app, ["add-repo", "--name", "x", "--path", str(git_repo(tmp_path)), "--policy", "yolo"]
    )
    assert r.exit_code == 1


def test_status_without_init_fails_cleanly():
    r = runner.invoke(app, ["status"])
    assert r.exit_code == 1
    assert "init" in r.output


def test_example_config_is_valid_and_has_no_placeholder_repo(tmp_path):
    from cve_agent.config import load_config

    runner.invoke(app, ["init"])
    cfg = load_config(tmp_path / "home" / "config.yaml", env={})
    assert cfg.repositories == [] and cfg.approvals.timeout_minutes == 30
    assert cfg.ai_agent.api_provider == "anthropic" and len(cfg.sources) == 4
