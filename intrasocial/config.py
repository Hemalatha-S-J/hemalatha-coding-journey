"""Configuration helpers and LAN network discovery for IntraSocial."""

from __future__ import annotations

import os
import secrets
import socket
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = os.environ.get("INTRASOCIAL_DB_PATH", str(BASE_DIR / "intrasocial.db"))

API_HOST = os.environ.get("INTRASOCIAL_API_HOST", "0.0.0.0")
API_PORT = int(os.environ.get("INTRASOCIAL_API_PORT", "8000"))

UI_HOST = os.environ.get("INTRASOCIAL_UI_HOST", "0.0.0.0")
UI_PORT = int(os.environ.get("INTRASOCIAL_UI_PORT", "8501"))

API_BASE_URL = os.environ.get("INTRASOCIAL_API_URL", f"http://127.0.0.1:{API_PORT}")
TOKEN_TTL_SECONDS = int(os.environ.get("INTRASOCIAL_TOKEN_TTL", "86400"))

_SECRET_FILE = BASE_DIR / ".intrasocial_secret"
_BOT_KEY_FILE = BASE_DIR / ".intrasocial_bot_key"


def _load_or_create_secret(path: Path, env_var: str, nbytes: int = 32) -> str:
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val
    if path.exists():
        content = path.read_text(encoding="utf-8").strip()
        if content:
            return content
    generated = secrets.token_urlsafe(nbytes)
    path.write_text(generated, encoding="utf-8")
    return generated


def get_token_secret() -> str:
    """Return the persistent HMAC signing key for session tokens."""
    return _load_or_create_secret(_SECRET_FILE, "INTRASOCIAL_SECRET", 32)


def get_bot_api_key() -> str:
    """Return the persistent API key used by inbound LAN integration webhooks."""
    return _load_or_create_secret(_BOT_KEY_FILE, "INTRASOCIAL_BOT_KEY", 24)


def get_lan_ip() -> str:
    """Detect the primary LAN IPv4 address of this host, falling back to localhost."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    try:
        hostname = socket.gethostname()
        ip = socket.gethostbyname(hostname)
        if ip:
            return ip
    except OSError:
        pass
    return "127.0.0.1"
