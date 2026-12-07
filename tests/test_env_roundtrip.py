"""T025 (I2/E3, SEC-024/025): validação de valores do .env derivada de `splitlines`."""

import os
import stat
import sys

import pytest

from cve_agent import securefs
from cve_agent import setup_wizard as sw

SENT = "SENTINELA-ENV-13579"


def _splits(c: str) -> bool:
    return len(("a" + c + "b").splitlines()) != 1


def _must_reject(c: str) -> bool:
    cp = ord(c)
    return (
        _splits(c)
        or cp < 0x20
        or 0x7F <= cp <= 0x9F
        or cp in (0x2028, 0x2029)
        or 0xD800 <= cp <= 0xDFFF
        or c == "'"
    )


def test_every_codepoint_that_splits_or_is_control_is_rejected():
    rejected_expected = 0
    for cp in range(sys.maxunicode + 1):
        c = chr(cp)
        if _must_reject(c):
            rejected_expected += 1
            with pytest.raises(sw.SetupError):
                sw._check_env_values({"GITHUB_TOKEN": "x" + c + "y"})
    assert rejected_expected > 60  # sanidade: C0/C1 + separadores + substitutos + aspa


def test_ordinary_unicode_values_pass_the_check():
    for v in ["ghp_abc123", "çãé-ü", "日本語", "😀", "a b", "x\xa0y"]:
        sw._check_env_values({"GITHUB_TOKEN": v})


@pytest.mark.parametrize("bad", ["a\x0bb", "a\x85b", "a b", "a b", "a\ud800b", "a\x1cb"])
def test_lone_separators_and_surrogates_are_setuperror_not_unicodeerror(tmp_path, bad):
    with pytest.raises(sw.SetupError) as ei:
        sw.write_env_file({"GITHUB_TOKEN": bad}, tmp_path / "h" / ".env")
    assert bad not in str(ei.value)
    assert not (tmp_path / "h" / ".env").exists()


@pytest.mark.parametrize(
    "value",
    ["ghp_aaaa", "çãé-ü", "日本語token", "😀emoji", "com espaco", "x\xa0y", " lead", "trail "],
)
def test_roundtrip_write_secure_read_load(tmp_path, value):
    p = tmp_path / "h" / ".env"
    sw.write_env_file({"GITHUB_TOKEN": value}, p)
    dfd = securefs.open_home(p.parent, create=False, fix_mode=False)
    try:
        text = securefs.secure_read(dfd, ".env")
    finally:
        os.close(dfd)
    assert text is not None and sw._parse_env(text) == {"GITHUB_TOKEN": value}
    env: dict[str, str] = {}
    sw.load_env_file(p, env)
    assert env == {"GITHUB_TOKEN": value}
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_legacy_env_with_vertical_tab_fails_citing_only_the_key(tmp_path):
    h = tmp_path / "h"
    h.mkdir(mode=0o700)
    p = h / ".env"
    p.write_text(f"GITHUB_TOKEN='a\x0b{SENT}'\n")
    p.chmod(0o600)
    before = p.read_bytes()
    with pytest.raises(sw.SetupError) as ei:
        sw.write_env_file({"NVD_API_KEY": "novo"}, p)
    msg = str(ei.value)
    assert "GITHUB_TOKEN" in msg and SENT not in msg
    assert p.read_bytes() == before  # arquivo intacto


def test_legacy_value_with_quote_inside_fails_and_leaves_file(tmp_path):
    h = tmp_path / "h"
    h.mkdir(mode=0o700)
    p = h / ".env"
    p.write_text("GITHUB_TOKEN='a'b'\n")
    p.chmod(0o600)
    before = p.read_bytes()
    with pytest.raises(sw.SetupError, match="GITHUB_TOKEN"):
        sw.write_env_file({"NVD_API_KEY": "novo"}, p)
    assert p.read_bytes() == before


def test_roundtrip_guard_blocks_divergent_render(monkeypatch):
    monkeypatch.setattr(sw, "_render_env", lambda merged: b"GITHUB_TOKEN='outro'\n")
    with pytest.raises(sw.SetupError, match="inconsistente"):
        sw._render_checked({"GITHUB_TOKEN": "x"})
