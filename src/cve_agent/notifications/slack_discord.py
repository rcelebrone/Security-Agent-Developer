from __future__ import annotations

import httpx

from cve_agent.notifications.base import (
    NotificationEvent,
    Notifier,
    render_text,
    validate_webhook_url,
)


class SlackNotifier(Notifier):
    name = "slack"

    def __init__(self, client: httpx.AsyncClient, url: str) -> None:
        super().__init__(client)
        self.url = validate_webhook_url(url)

    async def send(self, event: NotificationEvent) -> None:
        text = render_text(event).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        await self._post(self.url, {"text": text[:3000]})


class DiscordNotifier(Notifier):
    name = "discord"

    def __init__(self, client: httpx.AsyncClient, url: str) -> None:
        super().__init__(client)
        self.url = validate_webhook_url(url)

    async def send(self, event: NotificationEvent) -> None:
        # allowed_mentions vazio: impede @everyone/@here vindos de conteúdo não confiável
        await self._post(
            self.url, {"content": render_text(event)[:2000], "allowed_mentions": {"parse": []}}
        )
