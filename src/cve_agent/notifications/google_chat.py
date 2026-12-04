from __future__ import annotations

import html

import httpx

from cve_agent.notifications.base import (
    NotificationEvent,
    Notifier,
    render_text,
    render_title,
    validate_webhook_url,
)


class GoogleChatNotifier(Notifier):
    name = "google_chat"

    def __init__(self, client: httpx.AsyncClient, url: str) -> None:
        super().__init__(client)
        self.url = validate_webhook_url(url)

    async def send(self, event: NotificationEvent) -> None:
        # texto vindo de CVE/IA é não confiável: escapar o HTML do card
        body = html.escape(render_text(event)).replace("\n", "<br>")
        widgets: list[dict[str, object]] = [{"textParagraph": {"text": body}}]
        links = []
        if event.pull_request and event.pull_request.url:
            links.append(("Abrir PR", event.pull_request.url))
        if event.approval and event.approval.approve_url and event.approval.deny_url:
            links += [("Aprovar", event.approval.approve_url), ("Negar", event.approval.deny_url)]
        if links:
            buttons = [{"text": t, "onClick": {"openLink": {"url": u}}} for t, u in links]
            widgets.append({"buttonList": {"buttons": buttons}})
        card = {
            "cardsV2": [
                {
                    "cardId": f"cve-{event.vulnerability.id}",
                    "card": {
                        "header": {"title": render_title(event)[:150]},
                        "sections": [{"widgets": widgets}],
                    },
                }
            ]
        }
        await self._post(self.url, card)
