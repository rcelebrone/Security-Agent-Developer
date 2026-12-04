import json
import subprocess
from datetime import UTC, datetime

from cve_agent.models import NormalizedCVE, PackageRef, RepoConfig, Severity
from cve_agent.scanner import dependency as dep
from cve_agent.scanner.code_search import _py, find_usages
from cve_agent.scanner.scan import scan_repo
from cve_agent.scanner.versions import is_affected


def test_version_ranges():
    assert is_affected("1.6.0", ["<1.7.4"])
    assert not is_affected("1.7.4", ["<1.7.4"])
    assert is_affected("1.2.0", [">=1.0.0,<1.7.4"])
    assert not is_affected("0.9", [">=1.0.0,<1.7.4"])
    assert is_affected("v1.2.3", ["<=1.2.3"])
    assert is_affected("1.0.0", [])  # sem ranges: todas as versões
    assert is_affected("weird-version", ["<1.0"])  # conservador
    assert is_affected("1.0", ["<1.0", "==1.0"])  # qualquer range casando


def test_parse_package_lock_v3_and_v1():
    v3 = json.dumps(
        {
            "packages": {
                "": {},
                "node_modules/axios": {"version": "1.6.0"},
                "node_modules/a/node_modules/@s/b": {"version": "2.0.0"},
            }
        }
    )
    assert {(p.name, p.version) for p in dep.parse_package_lock(v3)} == {
        ("axios", "1.6.0"),
        ("@s/b", "2.0.0"),
    }
    v1 = json.dumps(
        {"dependencies": {"x": {"version": "1.0.0", "dependencies": {"y": {"version": "2.0.0"}}}}}
    )
    assert {p.name for p in dep.parse_package_lock(v1)} == {"x", "y"}


def test_parse_other_formats():
    yarn = '"@s/b@^1.0.0", "@s/b@^1.1.0":\n  version "1.2.0"\n\naxios@^1.0.0:\n  version "1.6.0"\n'
    assert {(p.name, p.version) for p in dep.parse_yarn_lock(yarn)} == {
        ("@s/b", "1.2.0"),
        ("axios", "1.6.0"),
    }
    pnpm = "packages:\n  /axios@1.6.0:\n    x: 1\n  '@s/b@2.0.0(peer@1)':\n    x: 1\n"
    assert {(p.name, p.version) for p in dep.parse_pnpm_lock(pnpm)} == {
        ("axios", "1.6.0"),
        ("@s/b", "2.0.0"),
    }
    assert (
        dep.parse_requirements("Django[x]==4.2.0 ; python_version>'3'\n# c\nflask>=2\n")[0].name
        == "Django"
    )
    toml = '[[package]]\nname = "requests"\nversion = "2.0.0"\n'
    assert dep.parse_toml_packages(toml, "PyPI")[0].version == "2.0.0"
    cargo = '[[package]]\nname="me"\nversion="0.1.0"\n[[package]]\nname="serde"\nversion="1.0.0"\nsource="registry"\n'
    assert [p.name for p in dep.parse_toml_packages(cargo, "crates.io", require_source=True)] == [
        "serde"
    ]
    gomod = "module m\nrequire github.com/a/b v1.2.3\nrequire (\n\tgithub.com/c/d v0.1.0 // indirect\n)\n"
    assert {(p.name, p.version) for p in dep.parse_go_mod(gomod)} == {
        ("github.com/a/b", "v1.2.3"),
        ("github.com/c/d", "v0.1.0"),
    }


def cve(**kw):
    base = dict(
        cve_id="CVE-2026-1",
        source="osv",
        title="t",
        description="d",
        severity=Severity.HIGH,
        published_at=datetime(2026, 1, 1, tzinfo=UTC),
        affected_packages=[{"ecosystem": "npm", "name": "axios", "ranges": ["<1.7.4"]}],
    )
    return NormalizedCVE(**{**base, **kw})


def test_match_cve():
    pk = [
        PackageRef(ecosystem="npm", name="axios", version="1.6.0"),
        PackageRef(ecosystem="PyPI", name="axios", version="1.0.0"),
    ]
    assert len(dep.match_cve(cve(), pk)) == 1  # ecossistema precisa casar
    assert dep.match_cve(cve(), [PackageRef(ecosystem="npm", name="axios", version="1.7.4")]) == []
    cpe = cve(affected_packages=[{"ecosystem": "cpe", "name": "axios", "ranges": []}])
    assert "CPE" in dep.match_cve(cpe, pk)[0]
    py = cve(affected_packages=[{"ecosystem": "PyPI", "name": "my_pkg", "ranges": []}])
    assert dep.match_cve(py, [PackageRef(ecosystem="PyPI", name="My.Pkg", version="1")])


def make_repo(tmp_path):
    repo = tmp_path / "r"
    (repo / "node_modules" / "z").mkdir(parents=True)
    (repo / "node_modules" / "z" / "package-lock.json").write_text(
        '{"packages":{"node_modules/axios":{"version":"0.0.1"}}}'
    )
    (repo / "package-lock.json").write_text(
        '{"packages":{"node_modules/axios":{"version":"1.6.0"}}}'
    )
    (repo / "app.js").write_text("const axios = require('axios')\n")
    (repo / "bad").mkdir()
    (repo / "bad" / "poetry.lock").write_text("not toml [[[")
    return repo


def test_discover_ignores_vendor_dirs_and_bad_files(tmp_path):
    pk = dep.discover_packages(make_repo(tmp_path))
    assert [(p.name, p.version) for p in pk] == [("axios", "1.6.0")]


def test_scan_repo_affected_and_not(tmp_path):
    repo = RepoConfig(name="r", path=str(make_repo(tmp_path)))
    res = scan_repo(repo, cve())
    assert res.affected and any("app.js" in u for u in res.usages)
    assert not scan_repo(
        repo, cve(affected_packages=[{"ecosystem": "npm", "name": "other", "ranges": []}])
    ).affected


def test_code_search_python_fallback_matches_default(tmp_path):
    repo = make_repo(tmp_path)
    assert any("app.js:1" in u for u in _py(repo, "axios", 10))
    assert not any("package-lock" in u for u in find_usages(repo, "axios"))


def git(repo, *a):
    subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)


def init_git(tmp_path):
    repo = tmp_path / "g"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "t@t")
    git(repo, "config", "user.name", "t")
    (repo / "a.txt").write_text("1")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "init")
    return repo
