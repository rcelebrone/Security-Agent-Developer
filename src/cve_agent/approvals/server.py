"""Servidor HTTP mínimo para os links de aprovação.

GET mostra uma página de confirmação (inofensiva: previews de links do Slack/Chat não decidem);
a decisão só ocorre no POST do formulário.
"""

from __future__ import annotations

import html
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socket import socket
from typing import Any

from cve_agent.approvals.tokens import verify_token
from cve_agent.database import Database
from cve_agent.securefs import SecureFsError

_HEADERS = {
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; form-action 'self'; style-src 'unsafe-inline'",
}
PREFIX = "/approvals/"
_Request = socket | tuple[bytes, socket]


def _page(body: str) -> bytes:
    return (
        "<!doctype html><meta charset=utf-8><title>cve-agent</title>"
        "<style>body{font-family:sans-serif;max-width:40rem;margin:3rem auto}"
        "button{font-size:1.1rem;padding:.5rem 1.2rem}</style>" + body
    ).encode()


def _fail_closed(handler: Any, method: Any) -> None:
    """Falha de banco/E-S segura => 500 genérico e fixo (fail-closed, SEC-023): sem traceback,
    sem detalhe da exceção, sem log com o caminho (que carrega o token) e sem decisão aplicada."""
    failed = False
    try:
        method()
    except (SecureFsError, sqlite3.Error):
        failed = True
    if failed:
        handler._send(500, _page("<p>Erro interno. Tente novamente mais tarde.</p>"))


def make_handler(db_path: Path, secret: bytes) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "cve-agent"
        timeout = 10  # segundos por conexão ociosa

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return  # o token está no caminho: nunca logar

        def _send(self, code: int, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in _HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _token(self) -> tuple[str, tuple[int, str] | None]:
            if not self.path.startswith(PREFIX) or len(self.path) > 300:
                return "", None
            token = self.path[len(PREFIX) :]
            return token, verify_token(secret, token, time.time())

        def do_GET(self) -> None:  # noqa: N802
            _fail_closed(self, self._get)

        def _get(self) -> None:
            token, parsed = self._token()
            if not parsed:
                return self._send(404, _page("<p>Link inválido ou expirado.</p>"))
            aid, action = parsed
            db = Database(db_path)
            try:
                row = db.get_approval(aid)
            finally:
                db.close()
            if not row or row["status"] != "pending":
                return self._send(410, _page("<p>Este pedido já foi decidido ou expirou.</p>"))
            verb = "APROVAR" if action == "approve" else "NEGAR"
            self._send(
                200,
                _page(
                    f"<h2>{verb} permissão?</h2><p><b>CVE:</b> {html.escape(row['cve_id'])}<br>"
                    f"<b>Repositório:</b> {html.escape(row['repo'])}<br>"
                    f"<b>Ação solicitada:</b> <code>{html.escape(row['action'])}</code></p>"
                    f'<form method="post" action="{PREFIX}{html.escape(token)}">'
                    f"<button type=submit>Confirmar: {verb}</button></form>"
                ),
            )

        def do_POST(self) -> None:  # noqa: N802
            _fail_closed(self, self._post)

        def _post(self) -> None:
            _, parsed = self._token()
            if not parsed:
                return self._send(404, _page("<p>Link inválido ou expirado.</p>"))
            aid, action = parsed
            db = Database(db_path)
            try:
                ok = db.decide_approval(aid, action == "approve", via="http")
            finally:
                db.close()
            if ok:
                done = "aprovada" if action == "approve" else "negada"
                self._send(200, _page(f"<p>Permissão {done}. Pode fechar esta página.</p>"))
            else:
                self._send(410, _page("<p>Pedido já decidido, expirado ou inexistente.</p>"))

    return Handler


class _BoundedServer(ThreadingHTTPServer):
    """Limita conexões simultâneas (slowloris): excedentes são fechadas na hora."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        max_conns: int = 32,
    ) -> None:
        self._slots = threading.BoundedSemaphore(max_conns)
        super().__init__(address, handler)

    def process_request(self, request: _Request, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request: _Request, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class ApprovalServer:
    def __init__(self, db_path: Path, secret: bytes, host: str, port: int) -> None:
        self._httpd = _BoundedServer((host, port), make_handler(db_path, secret))
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
