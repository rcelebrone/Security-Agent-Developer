"""Diagnóstico seguro (I12, SEC-032): só classe + ``arquivo:linha em função``.

Nunca inclui mensagem, ``args``, ``__notes__``, ``OSError.filename``, linha de código,
locals ou encadeamento (``__cause__``/``__context__``). Caminhos são relativos ao pacote
(ou basename) para não expor o nome de usuário.
"""

from __future__ import annotations

import os
import traceback

from cve_agent.redact import redact

_PKG = "cve_agent"


def debug_enabled() -> bool:
    """Ativo somente com ``CVE_AGENT_DEBUG`` exatamente igual a ``"1"``."""
    return os.environ.get("CVE_AGENT_DEBUG") == "1"


def _rel(filename: str) -> str:
    parts = filename.replace("\\", "/").split("/")
    if _PKG in parts[:-1]:
        idx = len(parts) - 1 - parts[::-1].index(_PKG, 1)
        return "/".join(parts[idx:])
    return parts[-1]


def safe_trace(exc: BaseException) -> str:
    """Classe da exceção + um ``arquivo:linha em função`` por frame (sem dados da exceção)."""
    lines = [type(exc).__qualname__]
    for frame, lineno in traceback.walk_tb(exc.__traceback__):
        code = frame.f_code
        lines.append(f"{_rel(code.co_filename)}:{lineno} em {code.co_name}")
    return redact("\n".join(lines))
