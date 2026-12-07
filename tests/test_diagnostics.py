"""safe_trace / debug_enabled (I12, SEC-032): diagnóstico sem mensagem, args, locals ou encadeamento."""

from __future__ import annotations

import pytest

from cve_agent import diagnostics

SENT = "SENTINELA-SEGREDO-xyz123"


def _boom() -> None:
    local_secret = SENT  # noqa: F841 - local com sentinela
    try:
        raise ValueError("causa " + SENT)
    except ValueError as cause:
        exc = OSError(13, SENT, SENT + "/arquivo")
        exc.add_note(SENT)
        raise exc from cause


def _capture() -> BaseException:
    try:
        _boom()
    except OSError as e:
        return e
    raise AssertionError("não levantou")


def test_safe_trace_sem_sentinela_e_com_classe_e_frames() -> None:
    exc = _capture()
    out = diagnostics.safe_trace(exc)
    assert SENT not in out
    assert out.splitlines()[0] == "PermissionError"
    assert "test_diagnostics.py" in out
    assert " em _boom" in out and " em _capture" in out


def test_safe_trace_caminho_relativo_ao_pacote(tmp_path) -> None:
    home = tmp_path / "home" / "usuario-x" / "proj" / "src" / "cve_agent" / "mod.py"
    home.parent.mkdir(parents=True)
    home.write_text("def f():\n    raise RuntimeError('x')\n")
    ns: dict[str, object] = {}
    exec(compile(home.read_text(), str(home), "exec"), ns)
    try:
        ns["f"]()  # type: ignore[operator]
    except RuntimeError as e:
        out = diagnostics.safe_trace(e)
    assert "usuario-x" not in out and str(tmp_path) not in out
    assert "cve_agent/mod.py:2 em f" in out


def test_safe_trace_fora_do_pacote_usa_basename() -> None:
    out = diagnostics.safe_trace(_capture())
    assert "/home/" not in out and "/" not in out.split("em _capture")[0].splitlines()[-1]


def test_safe_trace_nao_inclui_source_line() -> None:
    out = diagnostics.safe_trace(_capture())
    assert "local_secret" not in out and "raise exc from cause" not in out


def test_safe_trace_passa_por_redact() -> None:
    token = "ghp_" + "A" * 30
    try:
        ns: dict[str, object] = {}
        exec(compile("def " + token + "():\n    raise KeyError(1)\n", "x.py", "exec"), ns)
        ns[token]()  # type: ignore[operator]
    except KeyError as e:
        out = diagnostics.safe_trace(e)
    assert token not in out and "***" in out


def test_safe_trace_sem_traceback() -> None:
    assert diagnostics.safe_trace(ValueError(SENT)) == "ValueError"


@pytest.mark.parametrize("val", ["true", "0", "11", " 1", "1 ", "", "yes"])
def test_debug_desligado(monkeypatch: pytest.MonkeyPatch, val: str) -> None:
    monkeypatch.setenv("CVE_AGENT_DEBUG", val)
    assert diagnostics.debug_enabled() is False


def test_debug_ausente_desligado(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CVE_AGENT_DEBUG", raising=False)
    assert diagnostics.debug_enabled() is False


def test_debug_ligado_somente_com_1(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CVE_AGENT_DEBUG", "1")
    assert diagnostics.debug_enabled() is True
