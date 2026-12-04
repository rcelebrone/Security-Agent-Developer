from __future__ import annotations

import httpx

from cve_agent.config import (
    GenericWebhook,
    GoogleChatWebhook,
    SlackDiscordWebhook,
    TelegramWebhook,
)
from cve_agent.notifications.base import Notifier
from cve_agent.notifications.generic_webhook import GenericWebhookNotifier
from cve_agent.notifications.google_chat import GoogleChatNotifier
from cve_agent.notifications.slack_discord import DiscordNotifier, SlackNotifier
from cve_agent.notifications.telegram import TelegramNotifier


def build_notifiers(
    webhooks: list[GoogleChatWebhook | TelegramWebhook | SlackDiscordWebhook | GenericWebhook],
    client: httpx.AsyncClient,
) -> list[Notifier]:
    out: list[Notifier] = []
    for w in webhooks:
        if not w.enabled:
            continue
        if isinstance(w, GoogleChatWebhook):
            out.append(GoogleChatNotifier(client, w.url))
        elif isinstance(w, TelegramWebhook):
            out.append(TelegramNotifier(client, w.bot_token, w.chat_id))
        elif isinstance(w, SlackDiscordWebhook):
            cls = SlackNotifier if w.type == "slack" else DiscordNotifier
            out.append(cls(client, w.url))
        else:
            out.append(GenericWebhookNotifier(client, w.url))
    return out
