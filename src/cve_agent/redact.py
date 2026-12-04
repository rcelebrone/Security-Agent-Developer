"""Redação central de segredos para logs, PR, commit, webhooks e banco (SEC-006)."""

from __future__ import annotations

import re
from urllib.parse import quote, quote_plus

_PATTERNS = [
    re.compile(p)
    for p in (
        r"gh[pousr]_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"sk-ant-[A-Za-z0-9_\-]{10,}",
        r"sk-[A-Za-z0-9]{20,}",
        r"xox[baprs]-[A-Za-z0-9\-]{10,}",
        r"AIza[0-9A-Za-z_\-]{30,}",
        r"AKIA[0-9A-Z]{16}",
        r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
        r"(?i)(?:https?://)[^\s/:@]+:[^\s/@]+@",  # credenciais em URL
    )
]


class Redactor:
    def __init__(self, secrets: list[str] | None = None) -> None:
        variants: set[str] = set()
        for s in secrets or []:
            if len(s) >= 8:
                variants |= {s, quote(s, safe=""), quote_plus(s), quote(s)}
        self._secrets = sorted(variants, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for s in self._secrets:
            text = text.replace(s, "***")
        for p in _PATTERNS:
            text = p.sub("***", text)
        return text


_current = Redactor()


def set_secrets(secrets: list[str]) -> None:
    global _current
    _current = Redactor(secrets)


def redact(text: str) -> str:
    return _current(text)


def md_safe(text: str, limit: int = 6000) -> str:
    """Texto não confiável em Markdown de PR: sem menções, imagens/beacons nem HTML."""
    t = redact(text)[:limit]
    return t.replace("&", "&amp;").replace("<", "&lt;").replace("@", "@​").replace("![", "!​[")
