"""Tokens HMAC assinados para os links de aprovar/negar (uso único garantido pelo banco)."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

ACTIONS = ("approve", "deny")


def load_or_create_secret(home: Path) -> bytes:
    path = home / "approval.key"
    if path.exists():
        if path.stat().st_mode & 0o077:
            raise PermissionError(f"{path} deve ser acessível só pelo dono (chmod 600)")
        return bytes.fromhex(path.read_text().strip())
    home.mkdir(parents=True, exist_ok=True)
    home.chmod(0o700)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.hex())
    return key


def _mac(secret: bytes, approval_id: int, action: str, exp: int) -> str:
    return hmac.new(secret, f"{approval_id}:{action}:{exp}".encode(), hashlib.sha256).hexdigest()


def make_token(secret: bytes, approval_id: int, action: str, expires_ts: int) -> str:
    if action not in ACTIONS:
        raise ValueError(action)
    return f"{approval_id}.{action}.{expires_ts}.{_mac(secret, approval_id, action, expires_ts)}"


def verify_token(secret: bytes, token: str, now_ts: float) -> tuple[int, str] | None:
    """Retorna (approval_id, action) se a assinatura e a validade estiverem corretas."""
    parts = token.split(".")
    if len(parts) != 4:
        return None
    sid, action, sexp, mac = parts
    if not token.isascii() or action not in ACTIONS or not sid.isdigit() or not sexp.isdigit():
        return None
    if not hmac.compare_digest(mac.encode(), _mac(secret, int(sid), action, int(sexp)).encode()):
        return None
    if now_ts >= int(sexp):
        return None
    return int(sid), action
