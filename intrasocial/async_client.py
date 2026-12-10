"""Async I/O client and webhook dispatcher using asyncio and httpx."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Coroutine, TypeVar

import httpx

from intrasocial.models import WebhookIntegration
from intrasocial.security import sign_webhook_payload

T = TypeVar("T")


def run_async(coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine cleanly from synchronous callers (e.g. Streamlit)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    # Fallback when called inside an already running event loop (isolated worker thread)
    result_box: dict[str, Any] = {}
    error_box: dict[str, BaseException] = {}

    import threading

    def _runner() -> None:
        try:
            result_box["value"] = asyncio.run(coro)
        except BaseException as exc:  # pragma: no cover
            error_box["error"] = exc

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join()
    if "error" in error_box:
        raise error_box["error"]
    return result_box["value"]


class IntraSocialAsyncClient:
    """Concurrent REST API client powered by httpx.AsyncClient and asyncio.gather."""

    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    @staticmethod
    def _auth_headers(token: str | None) -> dict[str, str]:
        if not token:
            return {}
        return {"Authorization": f"Bearer {token}"}

    async def request(
        self,
        method: str,
        path: str,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Perform an async HTTP request against the REST API and return parsed JSON."""
        headers = self._auth_headers(token)
        if extra_headers:
            headers.update(extra_headers)
        async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout) as client:
            resp = await client.request(
                method, path, json=json_body, params=params, headers=headers
            )
            if resp.status_code >= 400:
                try:
                    detail = resp.json().get("detail", resp.text)
                except Exception:
                    detail = resp.text
                raise RuntimeError(f"API {resp.status_code}: {detail}")
            if not resp.content:
                return {}
            return resp.json()

    async def fetch_dashboard_bundle(
        self,
        token: str,
        category: str = "all",
        search: str = "",
        limit: int = 10,
    ) -> dict[str, Any]:
        """Concurrently fetch profile, feed page, peer list, and directory via asyncio.gather."""
        headers = self._auth_headers(token)
        feed_params: dict[str, Any] = {"limit": limit}
        if category and category != "all":
            feed_params["category"] = category
        if search.strip():
            feed_params["search"] = search.strip()

        async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout) as client:
            me_req = client.get("/api/auth/me", headers=headers)
            feed_req = client.get("/api/posts/feed", params=feed_params, headers=headers)
            peers_req = client.get("/api/messages/peers", headers=headers)
            users_req = client.get("/api/users", headers=headers)
            health_req = client.get("/api/health")

            me_resp, feed_resp, peers_resp, users_resp, health_resp = await asyncio.gather(
                me_req, feed_req, peers_req, users_req, health_req
            )

        for resp in (me_resp, feed_resp, peers_resp, users_resp):
            if resp.status_code >= 400:
                detail = resp.json().get("detail", resp.text)
                raise RuntimeError(f"API {resp.status_code}: {detail}")

        return {
            "me": me_resp.json(),
            "feed": feed_resp.json(),
            "peers": peers_resp.json(),
            "users": users_resp.json(),
            "health": health_resp.json() if health_resp.status_code == 200 else {},
        }

    async def fetch_messages_bundle(self, token: str, peer_id: int) -> dict[str, Any]:
        """Concurrently fetch peer profile (with public key) and encrypted chat history."""
        headers = self._auth_headers(token)
        async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout) as client:
            peer_req = client.get(f"/api/users/{peer_id}", headers=headers)
            thread_req = client.get(f"/api/messages/{peer_id}", headers=headers)
            peer_resp, thread_resp = await asyncio.gather(peer_req, thread_req)

        for resp in (peer_resp, thread_resp):
            if resp.status_code >= 400:
                detail = resp.json().get("detail", resp.text)
                raise RuntimeError(f"API {resp.status_code}: {detail}")

        return {
            "peer": peer_resp.json(),
            "thread": thread_resp.json(),
        }


async def dispatch_webhooks_async(
    webhooks: list[WebhookIntegration],
    event_type: str,
    payload: dict[str, Any],
    timeout: float = 3.0,
) -> list[dict[str, Any]]:
    """Concurrently push signed webhook events to subscribed LAN endpoints."""
    matching = [w for w in webhooks if w.is_active and w.event_type == event_type]
    if not matching:
        return []

    body_bytes = json.dumps({"event": event_type, "data": payload}).encode("utf-8")

    async def _send_one(client: httpx.AsyncClient, hook: WebhookIntegration) -> dict[str, Any]:
        sig = sign_webhook_payload(hook.secret, body_bytes)
        try:
            resp = await client.post(
                hook.target_url,
                content=body_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-IntraSocial-Event": event_type,
                    "X-IntraSocial-Signature": sig,
                },
            )
            return {"webhook_id": hook.id, "status": resp.status_code, "ok": resp.is_success}
        except Exception as exc:
            return {"webhook_id": hook.id, "status": 0, "ok": False, "error": str(exc)}

    async with httpx.AsyncClient(timeout=timeout) as client:
        results = await asyncio.gather(*[_send_one(client, hook) for hook in matching])
    return list(results)
