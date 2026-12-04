from __future__ import annotations

import httpx

from cve_agent.notifications.base import NotificationEvent, Notifier, render_text


class TelegramNotifier(Notifier):
    name = "telegram"

    def __init__(self, client: httpx.AsyncClient, bot_token: str, chat_id: str) -> None:
        super().__init__(client)
        self.bot_token = bot_token
        self.chat_id = chat_id

    async def send(self, event: NotificationEvent) -> None:
        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        # sem parse_mode: texto puro evita injeção de formatação via conteúdo da CVE
        await self._post(
            url,
            {
                "chat_id": self.chat_id,
                "text": render_text(event)[:4096],
                "disable_web_page_preview": True,
            },
        )
