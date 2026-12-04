from __future__ import annotations

import httpx

from cve_agent.notifications.base import (
    NotificationEvent,
    Notifier,
    validate_webhook_url,
)


class GenericWebhookNotifier(Notifier):
    name = "generic"

    def __init__(self, client: httpx.AsyncClient, url: str) -> None:
        super().__init__(client)
        self.url = validate_webhook_url(url)

    async def send(self, event: NotificationEvent) -> None:
        await self._post(self.url, event.model_dump(mode="json", exclude_none=True))
