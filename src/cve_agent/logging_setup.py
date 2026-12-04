"""Logging estruturado com redação de segredos (S4)."""

from __future__ import annotations

import logging
import os
import re

from rich.logging import RichHandler

from cve_agent.config import (
    Config,
    GenericWebhook,
    GoogleChatWebhook,
    SlackDiscordWebhook,
    TelegramWebhook,
)
from cve_agent.redact import Redactor

_SENSITIVE_ENV = re.compile(r"KEY|TOKEN|SECRET|WEBHOOK|PASSWORD", re.IGNORECASE)


def collect_secrets(cfg: Config | None = None) -> list[str]:
    secrets = {v for k, v in os.environ.items() if _SENSITIVE_ENV.search(k) and len(v) >= 8}
    if cfg:
        for w in cfg.notifications.webhooks:
            if isinstance(w, GoogleChatWebhook | SlackDiscordWebhook | GenericWebhook):
                secrets.add(w.url)
            elif isinstance(w, TelegramWebhook):
                secrets.add(w.bot_token)
    return sorted((s for s in secrets if len(s) >= 8), key=len, reverse=True)


class RedactingFormatter(logging.Formatter):
    def __init__(self, secrets: list[str], fmt: str = "%(name)s: %(message)s") -> None:
        super().__init__(fmt)
        self.redactor = Redactor(secrets)

    def format(self, record: logging.LogRecord) -> str:
        return self.redactor(super().format(record))  # inclui tracebacks e variantes URL-encoded


def setup_logging(cfg: Config | None = None, level: int = logging.INFO) -> None:
    handler = RichHandler(show_path=False, rich_tracebacks=False, markup=False)
    handler.setFormatter(RedactingFormatter(collect_secrets(cfg)))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # URLs com tokens
