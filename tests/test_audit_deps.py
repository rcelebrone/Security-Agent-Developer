"""Testes offline (sem rede) da trava de dependencias D13 / CA-13."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tomllib
from datetime import date, timedelta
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
    soon = (date.today() + timedelta(days=30)).isoformat()
    ok = tmp_path / "ok"
    ok.write_text(f"CVE-2099-0001  expira {soon}  motivo\n", encoding="utf-8")
    r = subprocess.run([sys.executable, "-I", str(PARSER), str(ok)], capture_output=True, text=True)
    assert r.returncode == 0
    assert r.stdout.split() == ["--ignore-vuln", "CVE-2099-0001"]
    bad = tmp_path / "bad"
    bad.write_text(f"CVE-2099-0001  expira {soon}\n", encoding="utf-8")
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


# --- T010: endurecimento do parser (SEC-034) -------------------------------


def test_ignore_rejects_unicode_digits_in_id(ai):
    # digitos arabico-indicos (٠-٩) casam \d sem re.ASCII
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore("CVE-٢٠٢٦-0001  expira 2027-01-01  motivo", TODAY)


def test_ignore_rejects_unicode_digits_in_date(ai):
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore("CVE-2026-0001  expira ٢٠٢٧-01-01  motivo", TODAY)


def test_ignore_rejects_unicode_whitespace_separator(ai):
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore("CVE-2026-0001 expira 2027-01-01  motivo", TODAY)


def test_ignore_expiry_cap_180_days(ai):
    ok = (TODAY + timedelta(days=180)).isoformat()
    far = (TODAY + timedelta(days=181)).isoformat()
    assert ai.parse_ignore(f"CVE-2026-0001  expira {ok}  motivo", TODAY) == ["CVE-2026-0001"]
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore(f"CVE-2026-0001  expira {far}  motivo", TODAY)
    with pytest.raises(ai.IgnoreError):
        ai.parse_ignore("CVE-2026-0001  expira 9999-12-31  motivo", TODAY)


def test_ignore_cli_exit_2_on_unicode_and_far_expiry(tmp_path):
    soon = (date.today() + timedelta(days=30)).isoformat()
    for name, text in {
        "uni": f"CVE-٢٠٢٦-0001  expira {soon}  motivo\n",
        "far": "CVE-2099-0001  expira 9999-01-01  motivo\n",
    }.items():
        f = tmp_path / name
        f.write_text(text, encoding="utf-8")
        r = subprocess.run(
            [sys.executable, "-I", str(PARSER), str(f)], capture_output=True, text=True
        )
        assert r.returncode == 2, name
        assert r.stdout == ""


# --- T011: classificacao estrita do JSON do pip-audit (SEC-033) -------------

REPORT = ROOT / "scripts" / "audit_report.py"
PINS = ["Foo_Bar==1.0", "baz==2.1.post1"]


def _load_report():
    spec = importlib.util.spec_from_file_location("audit_report", REPORT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def rep():
    return _load_report()


def _dep(name, version, vulns=None, **extra):
    d = {"name": name, "version": version}
    d["vulns"] = [] if vulns is None else vulns
    d.update(extra)
    return d


def _good():
    return {"dependencies": [_dep("foo-bar", "1.0"), _dep("BAZ", "2.1.post1")], "fixes": []}


def _classify(rep, tmp_path, report, rc, pins=PINS, raw=None):
    rp = tmp_path / "report.json"
    if raw is not None:
        rp.write_bytes(raw)
    elif report is not None:
        rp.write_text(json.dumps(report), encoding="utf-8")
    req = tmp_path / "req.txt"
    req.write_text("\n".join(pins) + "\n", encoding="utf-8")
    return rep.classify(rp, req, rc)[0]


def test_report_ok(rep, tmp_path):
    assert _classify(rep, tmp_path, _good(), 0) == 0


def test_report_vulns_rc0_is_1(rep, tmp_path):
    r = _good()
    r["dependencies"][0]["vulns"] = [{"id": "PYSEC-1", "fix_versions": []}]
    assert _classify(rep, tmp_path, r, 0) == 1


def test_report_vulns_rc1_is_1(rep, tmp_path):
    r = _good()
    r["dependencies"][1]["vulns"] = [{"id": "GHSA-aaaa-bbbb-cccc"}]
    assert _classify(rep, tmp_path, r, 1) == 1


def test_report_rc1_without_vulns_is_4(rep, tmp_path):
    assert _classify(rep, tmp_path, _good(), 1) == 4


@pytest.mark.parametrize("rc", [2, 3, 124, 127, -9])
def test_report_other_rc_without_vulns_is_4(rep, tmp_path, rc):
    assert _classify(rep, tmp_path, _good(), rc) == 4


def test_report_empty_dependencies_is_4(rep, tmp_path):
    assert _classify(rep, tmp_path, {"dependencies": [], "fixes": []}, 0) == 4


def test_report_missing_pin_is_4(rep, tmp_path):
    r = {"dependencies": [_dep("foo-bar", "1.0")], "fixes": []}
    assert _classify(rep, tmp_path, r, 0) == 4


def test_report_skip_reason_is_4(rep, tmp_path):
    r = _good()
    r["dependencies"][0] = {"name": "foo-bar", "version": "1.0", "skip_reason": "not on PyPI"}
    assert _classify(rep, tmp_path, r, 0) == 4


def test_report_skip_reason_alongside_vulns_list_is_4(rep, tmp_path):
    r = _good()
    r["dependencies"][0]["skip_reason"] = "x"
    assert _classify(rep, tmp_path, r, 0) == 4


@pytest.mark.parametrize("bad", [None, "x", {"a": 1}, 0])
def test_report_vulns_not_a_list_is_4(rep, tmp_path, bad):
    r = _good()
    r["dependencies"][0]["vulns"] = bad
    assert _classify(rep, tmp_path, r, 0) == 4


def test_report_missing_vulns_key_is_4(rep, tmp_path):
    r = _good()
    del r["dependencies"][0]["vulns"]
    assert _classify(rep, tmp_path, r, 0) == 4


@pytest.mark.parametrize(
    "raw",
    [
        b'{"dependencies": [',
        b"",
        b"not json",
        b"[]",
        b'"x"',
        b'{"dependencies": "x"}',
        b'{"dependencies": [1]}',
        b'{"dependencies": [{"name": "foo-bar", "version": NaN, "vulns": []}]}',
        b'{"dependencies": [{"name": 1, "version": "1", "vulns": []}]}',
        b"\xff\xfe\x00",
    ],
)
def test_report_malformed_is_4(rep, tmp_path, raw):
    assert _classify(rep, tmp_path, None, 0, raw=raw) == 4


def test_report_absent_file_is_4(rep, tmp_path):
    assert _classify(rep, tmp_path, None, 0) == 4


def test_report_over_5mib_is_4(rep, tmp_path):
    pad = " " * (5 * 1024 * 1024 + 1)
    raw = (json.dumps(_good()) + pad).encode()
    assert _classify(rep, tmp_path, None, 0, raw=raw) == 4


def test_report_invalid_pin_line_is_4(rep, tmp_path):
    assert _classify(rep, tmp_path, _good(), 0, pins=PINS + ["evil;rm -rf /==1"]) == 4


def test_report_empty_requirements_is_4(rep, tmp_path):
    assert _classify(rep, tmp_path, _good(), 0, pins=[]) == 4


def test_report_cli_exit_codes(tmp_path):
    rp = tmp_path / "r.json"
    rp.write_text(json.dumps(_good()), encoding="utf-8")
    req = tmp_path / "req.txt"
    req.write_text("\n".join(PINS) + "\n", encoding="utf-8")

    def run(rc):
        return subprocess.run(
            [sys.executable, "-I", str(REPORT), "check", str(rp), str(req), str(rc)],
            capture_output=True,
            text=True,
        ).returncode

    assert run(0) == 0
    assert run(1) == 4
    bad = subprocess.run(
        [sys.executable, "-I", str(REPORT), "check", str(rp), str(req), "abc"],
        capture_output=True,
        text=True,
    )
    assert bad.returncode == 4
    assert subprocess.run([sys.executable, "-I", str(REPORT)], capture_output=True).returncode == 4


def test_report_pins_subcommand_excludes_project_and_matches_regex():
    r = subprocess.run([sys.executable, "-I", str(REPORT), "pins"], capture_output=True, text=True)
    assert r.returncode == 0
    lines = r.stdout.splitlines()
    assert lines
    import re

    pat = re.compile(r"[A-Za-z0-9._-]+==[A-Za-z0-9._!+-]+")
    assert all(pat.fullmatch(x) for x in lines)
    assert not any(x.lower().replace("_", "-").startswith("cve-agent==") for x in lines)


# --- T012: wrapper com `pip_audit` falso (offline) --------------------------

FAKE_PIP_AUDIT = r"""
import json, os, sys
argv = sys.argv[1:]
with open(os.environ["FAKE_ARGV_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(argv) + "\n")
mode = os.environ.get("FAKE_MODE", "ok")
if "--version" in argv:
    sys.exit(1 if mode == "noversion" else 0)

def opt(name):
    return argv[argv.index(name) + 1]

pins = [l.split("==")[0] for l in open(opt("-r"), encoding="utf-8").read().split()]
deps = [{"name": p, "version": "1.0", "vulns": []} for p in pins]
rc = 0
out = opt("-o")
if mode == "vulns":
    deps[0]["vulns"] = [{"id": "PYSEC-2099-1", "fix_versions": ["2"]}]
    rc = 1
elif mode == "vulns_rc0":
    deps[0]["vulns"] = [{"id": "PYSEC-2099-1"}]
elif mode == "empty":
    deps = []
elif mode == "missing_pin":
    deps = deps[1:]
elif mode == "skip":
    deps[0] = {"name": pins[0], "skip_reason": "not on PyPI"}
elif mode == "rc1_novulns":
    rc = 1
elif mode == "nojson":
    sys.exit(1)
if mode == "truncated":
    open(out, "w").write('{"dependencies": [')
elif mode == "garbage":
    open(out, "w").write("<html>")
else:
    open(out, "w").write(json.dumps({"dependencies": deps, "fixes": []}))
sys.exit(rc)
"""


@pytest.fixture()
def sandbox(tmp_path):
    """Copia scripts/ para tmp (root proprio => `.pip-audit-ignore` controlavel)."""
    root = tmp_path / "proj"
    (root / "scripts").mkdir(parents=True)
    for f in ("audit-deps.sh", "audit_ignore.py", "audit_report.py"):
        dest = root / "scripts" / f
        dest.write_bytes((ROOT / "scripts" / f).read_bytes())
        dest.chmod(0o755)
    (root / ".pip-audit-ignore").write_text("# nada\n", encoding="utf-8")
    fake = tmp_path / "fake_pip_audit.py"
    fake.write_text(FAKE_PIP_AUDIT, encoding="utf-8")
    shim = tmp_path / "shim-python"
    shim.write_text(
        "#!/usr/bin/env bash\n"
        'if [ "${1:-}" = "-I" ] && [ "${2:-}" = "-m" ] && [ "${3:-}" = "pip_audit" ]; then\n'
        f'  shift 3; exec "{sys.executable}" "{fake}" "$@"\n'
        "fi\n"
        f'exec "{sys.executable}" "$@"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)
    return root, shim, tmp_path / "argv.log"


def _run_wrapper(sandbox, mode="ok", python=None, cwd=None):
    root, shim, log = sandbox
    env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ.get("HOME", "/"),
        "PYTHON": str(python if python is not None else shim),
        "FAKE_MODE": mode,
        "FAKE_ARGV_LOG": str(log),
    }
    return subprocess.run(
        ["bash", str(root / "scripts" / "audit-deps.sh")],
        capture_output=True,
        text=True,
        env=env,
        cwd=cwd or root,
        timeout=60,
    )


def test_wrapper_ok_exit_0_and_hardened_flags(sandbox):
    r = _run_wrapper(sandbox, "ok")
    assert r.returncode == 0, r.stdout + r.stderr
    calls = [json.loads(x) for x in sandbox[2].read_text().splitlines()]
    run = next(c for c in calls if "-r" in c)
    for flag in ("--strict", "--no-deps", "--disable-pip", "--format", "--timeout", "--cache-dir"):
        assert flag in run, flag
    assert run[run.index("--format") + 1] == "json"
    assert run[run.index("--timeout") + 1].isdigit()
    tmpdir = Path(run[run.index("--cache-dir") + 1]).parent
    assert not tmpdir.exists()  # trap rm -rf limpou o mktemp -d


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        ("vulns", 1),
        ("vulns_rc0", 1),
        ("empty", 4),
        ("missing_pin", 4),
        ("skip", 4),
        ("truncated", 4),
        ("garbage", 4),
        ("rc1_novulns", 4),
        ("nojson", 4),
    ],
)
def test_wrapper_exit_matrix_fail_closed(sandbox, mode, code):
    r = _run_wrapper(sandbox, mode)
    assert r.returncode == code, (r.stdout, r.stderr)
    assert "OK" not in r.stdout


def test_wrapper_exit_2_on_invalid_ignore(sandbox):
    (sandbox[0] / ".pip-audit-ignore").write_text(
        "CVE-2099-0001  expira 2099-01-01  motivo\n", encoding="utf-8"
    )
    assert _run_wrapper(sandbox, "ok").returncode == 2
    (sandbox[0] / ".pip-audit-ignore").write_text("lixo\n", encoding="utf-8")
    assert _run_wrapper(sandbox, "ok").returncode == 2


def test_wrapper_ignore_flags_forwarded(sandbox):
    soon = (date.today() + timedelta(days=30)).isoformat()
    (sandbox[0] / ".pip-audit-ignore").write_text(
        f"CVE-2099-0001  expira {soon}  motivo\n", encoding="utf-8"
    )
    assert _run_wrapper(sandbox, "ok").returncode == 0
    run = next(c for c in (json.loads(x) for x in sandbox[2].read_text().splitlines()) if "-r" in c)
    assert run[run.index("--ignore-vuln") + 1] == "CVE-2099-0001"


def test_wrapper_exit_3_when_pip_audit_missing(sandbox):
    assert _run_wrapper(sandbox, "noversion").returncode == 3


def test_wrapper_exit_3_when_python_does_not_exist(sandbox):
    assert _run_wrapper(sandbox, python="/nao/existe/python").returncode == 3


def test_wrapper_does_not_run_planted_pip_audit_from_cwd(sandbox, tmp_path):
    if importlib.util.find_spec("pip_audit") is not None:
        pytest.skip("pip_audit real instalado: teste exige ambiente sem ele")
    planted = tmp_path / "evil"
    planted.mkdir()
    marker = planted / "pwned"
    (planted / "pip_audit.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\n", encoding="utf-8"
    )
    (planted / "__main__.py").write_text("", encoding="utf-8")
    root, _, log = sandbox
    env = {
        "PATH": os.environ["PATH"],
        "PYTHON": sys.executable,
        "PYTHONPATH": str(planted),
        "FAKE_ARGV_LOG": str(log),
    }
    r = subprocess.run(
        ["bash", str(root / "scripts" / "audit-deps.sh")],
        capture_output=True,
        text=True,
        env=env,
        cwd=planted,
        timeout=60,
    )
    assert r.returncode == 3
    assert not marker.exists()


def test_wrapper_source_has_no_eval_or_text_grep():
    body = SCRIPT.read_text(encoding="utf-8")
    code = [ln for ln in body.splitlines() if not ln.lstrip().startswith("#")]
    text = "\n".join(code)
    assert "eval " not in text
    assert "grep" not in text
    assert "-I -m pip_audit" in text
    assert "mktemp -d" in text and "rm -rf" in text
    assert 'PY="${PYTHON:-python3}"' in text
    assert "command -v" in text
