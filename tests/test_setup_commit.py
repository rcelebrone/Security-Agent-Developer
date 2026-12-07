"""G6 — home seguro, filhos do home e commit transacional do setup (ADR 001 D1/D2/D5/D6/D8)."""

import errno
import os
import re as _re
import stat
import subprocess
import time as _time

import pytest
from typer.testing import CliRunner

from cve_agent import securefs as _sfs
from cve_agent import setup_wizard as sw
from cve_agent.main import app
from cve_agent.proc import ProcResult

runner = CliRunner()
SENTINEL = "SENTINELA-COMMIT-13579"
WEBHOOK = f"https://hooks.test/{SENTINEL}"


def make_repo(tmp_path, name="repo", branch="main"):
    repo = tmp_path / name
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", branch, str(repo)], check=True)
    return repo


def _prereqs_ok():
    names = [
        "gh",
        "gh autenticado",
        "bwrap (sandbox)",
        "rg (opcional)",
        "claude",
        "gemini",
        "aider",
    ]
    return [sw.Check("git", True, True), *[sw.Check(n, True, False) for n in names]]


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for k in sw.ENV_ALLOWLIST:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(sw, "check_prereqs", lambda **k: _prereqs_ok())


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


def _typed_secret_answers(repo):
    # IA, repo, nome, branch, testes, política, notificação, URL (oculta), enviar teste?, scan?
    return "\n".join(["claude", str(repo), "", "", "", "", "generic", WEBHOOK, "n", "n"]) + "\n"


def _snapshot(directory):
    return {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}


# ───────────── T013: home e leitura no setup ─────────────


def test_setup_refuses_symlinked_home_without_following(tmp_path, monkeypatch, home):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    (real / ".env").write_text(f"GITHUB_TOKEN='{SENTINEL}'\n")
    home.symlink_to(real)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 1
    assert "link simbólico" in r.output
    assert SENTINEL not in r.output
    assert sorted(p.name for p in real.iterdir()) == [".env"]  # nada criado pelo setup


def test_setup_refuses_dangling_symlinked_home(tmp_path, home):
    home.symlink_to(tmp_path / "nao-existe")
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 1 and "link simbólico" in r.output
    assert not (tmp_path / "nao-existe").exists()


def test_setup_refuses_symlinked_config_without_echo(tmp_path, home):
    home.mkdir(mode=0o700)
    target = tmp_path / "alvo.yaml"
    target.write_text(f"segredo: {SENTINEL}\n")
    (home / "config.yaml").symlink_to(target)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 1
    assert SENTINEL not in r.output
    assert target.read_text() == f"segredo: {SENTINEL}\n"
    assert (home / "config.yaml").is_symlink()


def test_setup_invalid_yaml_config_has_fixed_message_without_content(tmp_path, home):
    home.mkdir(mode=0o700)
    (home / "config.yaml").write_text(f"a: [{SENTINEL}\n")
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 1
    assert SENTINEL not in r.output and "config.yaml" in r.output
    assert (home / "config.yaml").read_text() == f"a: [{SENTINEL}\n"


def test_setup_non_utf8_env_aborts_and_keeps_file(tmp_path, home):
    home.mkdir(mode=0o700)
    env = home / ".env"
    env.write_bytes(b"GITHUB_TOKEN='\xff\xfe'\n")
    env.chmod(0o600)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    assert r.exit_code == 1
    assert SENTINEL not in r.output
    assert env.read_bytes() == b"GITHUB_TOKEN='\xff\xfe'\n"
    assert not (home / "config.yaml").exists()


def test_setup_fifo_env_aborts_without_hanging(tmp_path, home):
    import signal

    home.mkdir(mode=0o700)
    os.mkfifo(home / ".env")
    repo = make_repo(tmp_path)
    signal.signal(signal.SIGALRM, lambda *a: (_ for _ in ()).throw(TimeoutError("travou")))
    signal.alarm(10)
    try:
        r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    finally:
        signal.alarm(0)
    assert r.exit_code == 1
    assert not (home / "config.yaml").exists()


def test_setup_oversized_env_aborts_and_keeps_file(tmp_path, home):
    home.mkdir(mode=0o700)
    env = home / ".env"
    env.write_text("GITHUB_TOKEN='x'\n" + "A=" + "b" * 70000 + "\n")
    env.chmod(0o600)
    before = env.read_bytes()
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    assert r.exit_code == 1
    assert env.read_bytes() == before


def test_setup_loose_home_is_fixed_to_0700(tmp_path, home):
    home.mkdir()
    home.chmod(0o755)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 0, r.output
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


def test_setup_foreign_owner_home_refused(tmp_path, home, monkeypatch):
    home.mkdir(mode=0o700)
    real_getuid = os.getuid
    monkeypatch.setattr(os, "getuid", lambda: real_getuid() + 1)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 1
    assert not (home / "config.yaml").exists()


def test_setup_external_config_dir_mode_is_untouched(tmp_path, home):
    ext = tmp_path / "ext"
    ext.mkdir()
    ext.chmod(0o755)
    repo = make_repo(tmp_path)
    cfg = ext / "meu.yaml"
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo), "--config", str(cfg)])
    assert r.exit_code == 0, r.output
    assert cfg.exists()
    assert stat.S_IMODE(ext.stat().st_mode) == 0o755


def test_setup_external_config_dir_symlink_refused(tmp_path, home):
    real = tmp_path / "real-ext"
    real.mkdir()
    link = tmp_path / "ext-link"
    link.symlink_to(real)
    repo = make_repo(tmp_path)
    r = runner.invoke(
        app, ["setup", "--yes", "--repo", str(repo), "--config", str(link / "meu.yaml")]
    )
    assert r.exit_code == 1
    assert list(real.iterdir()) == []


def test_setup_existing_config_is_merged(tmp_path, home):
    repo = make_repo(tmp_path)
    args = ["setup", "--yes", "--repo", str(repo), "--name", "a"]
    assert runner.invoke(app, args).exit_code == 0
    repo2 = make_repo(tmp_path, "repo2")
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo2), "--name", "b"])
    assert r.exit_code == 0, r.output
    import yaml

    names = [x["name"] for x in yaml.safe_load((home / "config.yaml").read_text())["repositories"]]
    assert names == ["a", "b"]


# ───────────── T014: filhos do home ─────────────


def _origin_runner(origin, calls=None, create=None):
    """Runner falso: `remote get-url` devolve `origin`; clone cria dest/.git."""

    def fake(argv, **kw):
        if calls is not None:
            calls.append((list(argv), kw))
        if "get-url" in argv:
            return ProcResult(0, origin + "\n", "")
        if "clone" in argv and create is not None:
            dest = create(argv)
            (dest / ".git").mkdir(parents=True)
        return ProcResult(0, "", "")

    return fake


def test_repos_dir_symlink_refused(tmp_path, home):
    home.mkdir(mode=0o700)
    real = tmp_path / "outro"
    real.mkdir()
    (home / "repos").symlink_to(real)
    with pytest.raises(sw.SetupError):
        sw.clone_repo(sw.RepoRef("github", owner="o", repo="r"), _origin_runner(""))
    assert list(real.iterdir()) == []


def test_dest_symlink_to_dir_with_git_refused(tmp_path, home):
    (home / "repos").mkdir(parents=True, mode=0o700)
    real = tmp_path / "clone-real"
    (real / ".git").mkdir(parents=True)
    (home / "repos" / "o-r").symlink_to(real)
    with pytest.raises(sw.SetupError):
        sw.clone_repo(sw.RepoRef("github", owner="o", repo="r"), _origin_runner("o/r"))


def test_dest_git_must_be_real_directory(tmp_path, home):
    (home / "repos" / "o-r").mkdir(parents=True)
    (home / "repos" / "o-r" / ".git").symlink_to(tmp_path)
    calls = []

    def fake(argv, **kw):
        calls.append(list(argv))
        return ProcResult(1, "", "")

    with pytest.raises(sw.SetupError):
        sw.clone_repo(sw.RepoRef("github", owner="o", repo="r"), fake)
    assert not any("get-url" in c for c in calls)  # não confiou no .git symlink


def test_name_collision_does_not_reuse_other_repos_clone(tmp_path, home):
    def create(argv):
        return home / "repos" / "a-b-c"

    first = sw.clone_repo(
        sw.RepoRef("github", owner="a-b", repo="c"),
        _origin_runner("https://github.com/a-b/c.git", create=create),
    )
    assert first.name == "a-b-c"
    with pytest.raises(sw.SetupError, match="pertence a outro repositório"):
        sw.clone_repo(
            sw.RepoRef("github", owner="a", repo="b-c"),
            _origin_runner("https://github.com/a-b/c.git"),
        )


@pytest.mark.parametrize(
    "origin",
    [
        "https://github.com/Org/Repo",
        "https://github.com/org/repo.git",
        "git@github.com:ORG/repo.git",
        "https://github.com/org/repo/",
    ],
)
def test_same_repo_other_spelling_is_reused(tmp_path, home, origin):
    (home / "repos" / "org-repo" / ".git").mkdir(parents=True)
    calls = []
    dest = sw.clone_repo(
        sw.RepoRef("github", owner="org", repo="repo"), _origin_runner(origin, calls)
    )
    assert dest == home / "repos" / "org-repo"
    assert all("clone" not in c[0] for c in calls)


@pytest.mark.parametrize("origin", ["", "https://evil.test/org/repo", "https://github.com/x/y"])
def test_unverifiable_or_foreign_origin_refused(tmp_path, home, origin):
    (home / "repos" / "org-repo" / ".git").mkdir(parents=True)
    with pytest.raises(sw.SetupError, match="pertence a outro repositório"):
        sw.clone_repo(sw.RepoRef("github", owner="org", repo="repo"), _origin_runner(origin))


def test_origin_check_failure_is_refused(tmp_path, home):
    (home / "repos" / "org-repo" / ".git").mkdir(parents=True)
    with pytest.raises(sw.SetupError):
        sw.clone_repo(
            sw.RepoRef("github", owner="org", repo="repo"), lambda a, **k: ProcResult(1, "", "x")
        )


@pytest.mark.parametrize("suffix", ["", "-wal", "-shm", "-journal"])
def test_state_db_dangling_symlink_refused_and_target_not_created(tmp_path, home, suffix):
    home.mkdir(mode=0o700)
    target = tmp_path / "alvo-db"
    (home / f"state.db{suffix}").symlink_to(target)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 1
    assert not target.exists()
    assert not (home / "config.yaml").exists()


def test_state_db_symlink_to_existing_file_not_followed(tmp_path, home):
    home.mkdir(mode=0o700)
    target = tmp_path / "alvo-db"
    target.write_bytes(b"x")
    (home / "state.db").symlink_to(target)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 1
    assert target.read_bytes() == b"x"


def test_clone_passes_explicit_env_to_every_call(tmp_path, home, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok-sentinela")
    monkeypatch.setenv("ANTHROPIC_API_KEY", SENTINEL)
    calls = []
    sw.clone_repo(
        sw.RepoRef("github", owner="o", repo="r"),
        _origin_runner("", calls, create=lambda argv: home / "repos" / "o-r"),
    )
    assert calls and all(kw.get("env") is not None for _, kw in calls)
    for _, kw in calls:
        assert "ANTHROPIC_API_KEY" not in kw["env"] and kw["env"]["GITHUB_TOKEN"] == "tok-sentinela"


# ───────────── T015: commit transacional ─────────────


def _setup_env_failing_second_replace(monkeypatch):
    real = os.replace
    state = {"n": 0}

    def flaky(src, dst, **kw):
        state["n"] += 1
        if state["n"] == 2:
            raise OSError(errno.ENOSPC, "sem espaço")
        return real(src, dst, **kw)

    monkeypatch.setattr(os, "replace", flaky)


def test_second_write_failure_keeps_both_previous(tmp_path, home, monkeypatch):
    home.mkdir(mode=0o700)
    (home / ".env").write_text("NVD_API_KEY='antigo'\n")
    (home / ".env").chmod(0o600)
    (home / "config.yaml").write_text("daemon:\n  poll_interval_minutes: 7\n")
    before = _snapshot(home)
    _setup_env_failing_second_replace(monkeypatch)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    assert r.exit_code == 1
    assert SENTINEL not in r.output
    monkeypatch.undo()
    after = {k: v for k, v in _snapshot(home).items() if not k.startswith("state.db")}
    assert after == before  # .env e config.yaml byte-idênticos
    assert not [p for p in home.iterdir() if p.name.startswith(".cve-agent-tmp-")]


def test_second_write_failure_removes_env_when_it_did_not_exist(tmp_path, home, monkeypatch):
    _setup_env_failing_second_replace(monkeypatch)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    assert r.exit_code == 1
    monkeypatch.undo()
    assert not (home / ".env").exists() and not (home / "config.yaml").exists()
    assert not [p for p in home.iterdir() if p.name.startswith(".cve-agent-tmp-")]


def test_database_failure_leaves_destinations_untouched(tmp_path, home, monkeypatch):
    home.mkdir(mode=0o700)
    (home / ".env").write_text("NVD_API_KEY='antigo'\n")
    (home / ".env").chmod(0o600)
    import sqlite3

    def boom(path):
        raise sqlite3.OperationalError(f"disk I/O {SENTINEL}")

    monkeypatch.setattr(sw, "Database", boom)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    assert r.exit_code == 1
    assert SENTINEL not in r.output
    assert (home / ".env").read_text() == "NVD_API_KEY='antigo'\n"
    assert not (home / "config.yaml").exists()
    assert not [p for p in home.iterdir() if p.name.startswith(".cve-agent-tmp-")]


def test_rollback_failure_gives_fixed_message(tmp_path, home, monkeypatch):
    real = os.replace
    state = {"n": 0}

    def flaky(src, dst, **kw):
        state["n"] += 1
        if state["n"] >= 2:
            raise OSError(errno.EIO, f"io {SENTINEL}")
        return real(src, dst, **kw)

    monkeypatch.setattr(os, "replace", flaky)
    real_unlink = os.unlink

    def no_env_unlink(p, **kw):
        if p == ".env":
            raise OSError(errno.EIO, f"io {SENTINEL}")
        return real_unlink(p, **kw)

    monkeypatch.setattr(os, "unlink", no_env_unlink)
    repo = make_repo(tmp_path)
    with pytest.raises(sw.SetupError) as ei:
        _run_with_typed_secret(home, repo, monkeypatch)
    assert "estado possivelmente divergente" in str(ei.value)
    assert SENTINEL not in str(ei.value) and SENTINEL not in repr(ei.value)
    assert ei.value.__cause__ is None


def _run_with_typed_secret(home, repo, monkeypatch):
    answers = iter(["claude", str(repo), "", "", "", "", "generic", WEBHOOK, "n", "n"])
    monkeypatch.setattr("typer.prompt", lambda text, default=None, **k: next(answers) or default)
    monkeypatch.setattr("typer.confirm", lambda *a, **k: next(answers) == "y")
    return sw.run_wizard(sw.SetupOptions(config_path=home / "config.yaml"))


def test_keyboard_interrupt_during_commit_cleans_tmp_and_restores(tmp_path, home, monkeypatch):
    home.mkdir(mode=0o700)
    (home / ".env").write_text("NVD_API_KEY='antigo'\n")
    (home / ".env").chmod(0o600)
    real = os.replace
    state = {"n": 0}

    def interrupt(src, dst, **kw):
        state["n"] += 1
        if state["n"] == 2:
            raise KeyboardInterrupt
        return real(src, dst, **kw)

    monkeypatch.setattr(os, "replace", interrupt)
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    monkeypatch.undo()
    assert r.exit_code != 0
    assert (home / ".env").read_text() == "NVD_API_KEY='antigo'\n"
    assert not [p for p in home.iterdir() if p.name.startswith(".cve-agent-tmp-")]


def test_env_mode_is_0600_even_under_umask_000(tmp_path, home):
    repo = make_repo(tmp_path)
    old = os.umask(0)
    try:
        r = runner.invoke(app, ["setup"], input=_typed_secret_answers(repo))
    finally:
        os.umask(old)
    assert r.exit_code == 0, r.output
    assert stat.S_IMODE((home / ".env").stat().st_mode) == 0o600
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    assert f"'{WEBHOOK}'" in (home / ".env").read_text()
    assert SENTINEL not in (home / "config.yaml").read_text()


def test_setup_without_secrets_does_not_create_env(tmp_path, home):
    repo = make_repo(tmp_path)
    r = runner.invoke(app, ["setup", "--yes", "--repo", str(repo)])
    assert r.exit_code == 0, r.output
    assert not (home / ".env").exists()
    assert (home / "config.yaml").exists()
    assert (home / "state.db").exists()


def test_write_env_file_default_path_uses_home_policy(tmp_path, home):
    p = sw.write_env_file({"GITHUB_TOKEN": "ghp_x"})
    assert p == home / ".env"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


def test_write_env_file_refuses_symlinked_dir(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(sw.SetupError):
        sw.write_env_file({"GITHUB_TOKEN": "ghp_x"}, link / ".env")
    assert list(real.iterdir()) == []


def test_write_env_file_non_utf8_existing_env_refused(tmp_path):
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    (d / ".env").write_bytes(b"\xff")
    with pytest.raises(sw.SetupError):
        sw.write_env_file({"GITHUB_TOKEN": "ghp_x"}, d / ".env")
    assert (d / ".env").read_bytes() == b"\xff"


# ───────────── securefs.open_child_dir (usado por D8a/D8b) ─────────────


def test_open_child_dir_create_open_and_refusals(tmp_path):
    from cve_agent import securefs

    base = tmp_path / "base"
    base.mkdir(mode=0o700)
    dfd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(FileNotFoundError):
            securefs.open_child_dir(dfd, "novo")  # sem create: ausente
        fd = securefs.open_child_dir(dfd, "novo", create=True)
        os.close(fd)
        assert stat.S_IMODE((base / "novo").stat().st_mode) == 0o700
        os.close(securefs.open_child_dir(dfd, "novo"))  # reabre o existente
        (base / "arquivo").write_text("x")
        (base / "link").symlink_to(base / "novo")
        (base / "dangling").symlink_to(base / "nada")
        for bad in ("arquivo", "link", "dangling"):
            with pytest.raises(
                securefs.SecureFsError, match="link simbólico ou não é um diretório"
            ):
                securefs.open_child_dir(dfd, bad, create=True)
        with pytest.raises(securefs.SecureFsError):
            securefs.open_child_dir(dfd, "a/b")  # só nomes simples
    finally:
        os.close(dfd)


def test_open_child_dir_foreign_owner_and_mkdir_error(tmp_path, monkeypatch):
    from cve_agent import securefs

    base = tmp_path / "base"
    base.mkdir(mode=0o700)
    (base / "sub").mkdir()
    dfd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        real_getuid = os.getuid
        monkeypatch.setattr(os, "getuid", lambda: real_getuid() + 1)
        with pytest.raises(securefs.SecureFsError):
            securefs.open_child_dir(dfd, "sub")
        monkeypatch.undo()

        def deny(*a, **k):
            raise OSError(errno.EACCES, "x")

        monkeypatch.setattr(os, "mkdir", deny)
        with pytest.raises(securefs.SecureFsError, match="EACCES"):
            securefs.open_child_dir(dfd, "outro", create=True)
    finally:
        os.close(dfd)


def test_secure_read_forbid_mode_bits(tmp_path):
    from cve_agent import securefs

    (tmp_path / "f").write_text("x")
    (tmp_path / "f").chmod(0o640)
    dfd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(securefs.InsecureModeError):
            securefs.secure_read(dfd, "f", forbid_mode_bits=0o077)
        assert securefs.secure_read(dfd, "f") == "x"
    finally:
        os.close(dfd)


# ───────────── T003/T004: backup de rollback (BAK_PREFIX, 0600, nome citado) ─────────────

_BAK_RE = _re.compile(r"^\.cve-agent-rollback-[0-9a-f]{16}$")


def _fd_pair(tmp_path):
    h = tmp_path / "bh"
    c = tmp_path / "bc"
    h.mkdir()
    c.mkdir()
    return h, c, os.open(h, os.O_RDONLY | os.O_DIRECTORY), os.open(c, os.O_RDONLY | os.O_DIRECTORY)


@pytest.fixture
def fdp(tmp_path):
    h, c, hfd, cfd = _fd_pair(tmp_path)
    yield h, c, hfd, cfd
    os.close(hfd)
    os.close(cfd)


def _fail_nth_replace(monkeypatch, n_fail, exc, fail_rollback=False):
    real = os.replace
    n = {"c": 0}

    def rp(src, dst, *a, **k):
        n["c"] += 1
        if n["c"] == n_fail:
            raise exc
        if fail_rollback and n["c"] == n_fail + 1:
            raise OSError(errno.EIO, "x")
        return real(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", rp)


def test_bak_prefix_differs_from_tmp_prefix():
    assert _sfs.BAK_PREFIX == ".cve-agent-rollback-"
    assert not _sfs.BAK_PREFIX.startswith(_sfs.TMP_PREFIX)


def test_create_tmp_accepts_prefix(fdp):
    h, _c, hfd, _cfd = fdp
    name = _sfs.create_tmp(hfd, b"abc", prefix=_sfs.BAK_PREFIX)
    assert _BAK_RE.match(name)
    assert stat.S_IMODE((h / name).stat().st_mode) == 0o600


def test_orphan_cleanup_never_removes_rollback_backup(fdp):
    h, _c, hfd, _cfd = fdp
    bak = h / ".cve-agent-rollback-0123456789abcdef"
    bak.write_bytes(b"OLD=1\n")
    past = _time.time() - 7200
    os.utime(bak, (past, past))
    _sfs.remove_orphans(hfd)
    assert bak.read_bytes() == b"OLD=1\n"


def test_divergent_state_backup_survives_orphan_cleanup(fdp, monkeypatch):
    h, c, hfd, cfd = fdp
    (h / ".env").write_bytes(b"OLD=1\n")
    _fail_nth_replace(monkeypatch, 2, OSError(errno.EIO, "x"), fail_rollback=True)
    with pytest.raises(_sfs.SecureFsError):
        _sfs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    baks = [n for n in os.listdir(h) if n.startswith(_sfs.BAK_PREFIX)]
    assert len(baks) == 1
    past = _time.time() - 7200
    os.utime(h / baks[0], (past, past))
    _sfs.remove_orphans(hfd)
    assert (h / baks[0]).read_bytes() == b"OLD=1\n"


@pytest.mark.parametrize("err", [errno.EPERM, errno.EXDEV])
def test_rollback_prefix_in_link_fallback_copy(fdp, monkeypatch, err):
    h, c, hfd, cfd = fdp
    (h / ".env").write_bytes(b"OLD=1\n")

    def nolink(*a, **k):
        raise OSError(err, "x")

    monkeypatch.setattr(os, "link", nolink)
    _fail_nth_replace(monkeypatch, 2, OSError(errno.EIO, "x"), fail_rollback=True)
    with pytest.raises(_sfs.SecureFsError):
        _sfs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    names = os.listdir(h)
    assert [n for n in names if n.startswith(_sfs.BAK_PREFIX)]
    assert not [n for n in names if n.startswith(_sfs.TMP_PREFIX)]


def test_rollback_prefix_in_link_path(fdp, monkeypatch):
    h, c, hfd, cfd = fdp
    (h / ".env").write_bytes(b"OLD=1\n")
    _fail_nth_replace(monkeypatch, 2, OSError(errno.EIO, "x"), fail_rollback=True)
    with pytest.raises(_sfs.SecureFsError):
        _sfs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    names = os.listdir(h)
    assert [n for n in names if _BAK_RE.match(n)]
    assert not [n for n in names if n.startswith(_sfs.TMP_PREFIX)]


def _divergent_msg(fdp, monkeypatch, old=b"OLD=1\n", mode=None):
    h, c, hfd, cfd = fdp
    (h / ".env").write_bytes(old)
    if mode is not None:
        os.chmod(h / ".env", mode)
    _fail_nth_replace(monkeypatch, 2, OSError(errno.EIO, SENTINEL), fail_rollback=True)
    with pytest.raises(_sfs.SecureFsError) as ei:
        _sfs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    return h, ei.value


def test_backup_mode_0600_even_if_env_was_0644(fdp, monkeypatch):
    h, _ = _divergent_msg(fdp, monkeypatch, mode=0o644)
    (bak,) = [n for n in os.listdir(h) if n.startswith(_sfs.BAK_PREFIX)]
    st = os.stat(h / bak)
    assert st.st_mode & 0o077 == 0 and st.st_uid == os.getuid()


def test_divergent_message_cites_backup_name_not_content(fdp, monkeypatch):
    h, err = _divergent_msg(fdp, monkeypatch, old=f"K={SENTINEL}\n".encode())
    (bak,) = [n for n in os.listdir(h) if n.startswith(_sfs.BAK_PREFIX)]
    msg = str(err)
    assert "estado possivelmente divergente" in msg
    assert bak in msg and _BAK_RE.match(bak)
    assert SENTINEL not in msg + repr(err)
    assert err.__cause__ is None and err.__suppress_context__


def test_previous_backup_warned_at_start_of_commit(fdp, capsys):
    h, c, hfd, cfd = fdp
    old = ".cve-agent-rollback-0123456789abcdef"
    (h / old).write_bytes(b"K=1\n")
    _sfs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    err = capsys.readouterr().err
    assert old in err and "K=1" not in err
    assert (h / old).exists()  # nunca removido automaticamente


def test_previous_backup_warning_ignores_invalid_names(fdp, capsys):
    h, c, hfd, cfd = fdp
    (h / ".cve-agent-rollback-\x1b[31mevil").write_bytes(b"x")
    (h / ".cve-agent-rollback-ZZZZ").write_bytes(b"x")
    _sfs.commit_pair(hfd, ".env", b"N=1\n", cfd, "cfg", b"c")
    err = capsys.readouterr().err
    assert "\x1b" not in err and "evil" not in err and "ZZZZ" not in err


def test_rollback_backup_names_limit_and_validation(fdp):
    h, _c, hfd, _cfd = fdp
    for i in range(8):
        (h / f".cve-agent-rollback-{i:016x}").write_bytes(b"x")
    (h / ".cve-agent-rollback-bad").write_bytes(b"x")
    names = _sfs.rollback_backup_names(hfd)
    assert len(names) == 5 and all(_BAK_RE.match(n) for n in names)
