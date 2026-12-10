"""End-to-end tests for IntraSocial OOP models, security, generators, decorators, async I/O, and REST API."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from intrasocial.api.main import create_app
from intrasocial.async_client import IntraSocialAsyncClient, dispatch_webhooks_async
from intrasocial.config import get_bot_api_key
from intrasocial.database import get_connection, init_db
from intrasocial.decorators import reset_rate_limits
from intrasocial.generators import iter_feed_posts, stream_feed_posts
from intrasocial.models import Comment, Message, Post, User, WebhookIntegration
from intrasocial.security import (
    decrypt_direct_message,
    decrypt_private_key_vault,
    encrypt_direct_message,
    encrypt_private_key_vault,
    generate_identity_keypair,
    hash_password,
    sign_webhook_payload,
    verify_password,
)


@pytest.fixture()
def app_client(tmp_path: Path):
    reset_rate_limits()
    db_file = str(tmp_path / "test_intrasocial.db")
    init_db(db_file)
    app = create_app(db_path=db_file)
    with TestClient(app) as client:
        yield client, db_file, app


def test_oop_models_validation_and_roles() -> None:
    admin = User(id=1, username="alice.admin", full_name="Alice Admin", role="admin")
    admin.validate()
    assert admin.is_admin() is True
    assert admin.can_moderate() is True

    member = User(id=2, username="bob_dev", full_name="Bob Dev", role="member")
    member.validate()
    assert member.is_admin() is False
    assert member.can_moderate() is False

    with pytest.raises(ValueError):
        User(username="x", full_name="Too Short").validate()

    post = Post(author_id=1, title="Valid Title", content="Body", category="engineering")
    post.validate()
    assert post.to_dict()["category"] == "engineering"

    with pytest.raises(ValueError):
        Post(author_id=1, title="No", content="Body").validate()

    cmt = Comment(post_id=1, author_id=1, content="Looks good")
    cmt.validate()

    with pytest.raises(ValueError):
        Message(sender_id=1, recipient_id=1, ciphertext="abc", nonce="def", sender_public_key="ghi").validate()


def test_security_password_vault_and_e2ee_roundtrip() -> None:
    pw_hash = hash_password("StrongPass!123")
    assert verify_password("StrongPass!123", pw_hash) is True
    assert verify_password("WrongPass!123", pw_hash) is False

    alice_pub, alice_priv = generate_identity_keypair()
    bob_pub, bob_priv = generate_identity_keypair()

    vault = encrypt_private_key_vault(alice_priv, "AliceSecret!9")
    assert decrypt_private_key_vault(vault, "AliceSecret!9") == alice_priv
    with pytest.raises(ValueError):
        decrypt_private_key_vault(vault, "WrongSecret")

    secret_note = "Confidential LAN deployment key: 9941-ABCD"
    encrypted = encrypt_direct_message(
        plaintext=secret_note,
        my_private_key_bytes=alice_priv,
        peer_public_key_b64=bob_pub,
        sender_id=1,
        recipient_id=2,
    )
    assert secret_note not in encrypted["ciphertext"]

    decrypted = decrypt_direct_message(
        ciphertext_b64=encrypted["ciphertext"],
        nonce_b64=encrypted["nonce"],
        my_private_key_bytes=bob_priv,
        peer_public_key_b64=alice_pub,
        sender_id=1,
        recipient_id=2,
    )
    assert decrypted == secret_note

    # Wrong sender/recipient AAD must fail authenticated decryption
    with pytest.raises(Exception):
        decrypt_direct_message(
            ciphertext_b64=encrypted["ciphertext"],
            nonce_b64=encrypted["nonce"],
            my_private_key_bytes=bob_priv,
            peer_public_key_b64=alice_pub,
            sender_id=99,
            recipient_id=2,
        )


def test_feed_generator_lazy_pagination(tmp_path: Path) -> None:
    db_file = str(tmp_path / "gen.db")
    init_db(db_file)
    pub, _ = generate_identity_keypair()

    with get_connection(db_file) as conn:
        conn.execute(
            """
            INSERT INTO users (
                username, full_name, department, role, bio, password_hash,
                public_key, encrypted_private_key, key_salt, key_nonce, is_active, created_at
            ) VALUES ('u1', 'User One', 'Eng', 'admin', '', 'h', ?, 'e', 's', 'n', 1, '2026-01-01T00:00:00Z')
            """,
            (pub,),
        )
        for i in range(1, 16):
            cat = "engineering" if i % 2 == 0 else "general"
            conn.execute(
                "INSERT INTO posts (author_id, title, content, category, created_at) VALUES (1, ?, ?, ?, '2026-01-01T00:00:00Z')",
                (f"Post {i}", f"Content body {i}", cat),
            )

        batches = list(stream_feed_posts(conn, viewer_id=1, batch_size=4))
        assert [len(b) for b in batches] == [4, 4, 4, 3]
        all_ids = [p.id for b in batches for p in b]
        assert all_ids == list(range(15, 0, -1))

        eng_posts = list(iter_feed_posts(conn, viewer_id=1, batch_size=3, category="engineering"))
        assert len(eng_posts) == 7
        assert all(p.category == "engineering" for p in eng_posts)


def test_rest_api_decorators_e2ee_and_integrations(app_client) -> None:
    client, db_file, _ = app_client

    # Unauthenticated request rejected by @require_auth
    assert client.get("/api/posts/feed").status_code == 401

    # Register Alice (first user -> admin) and Bob (second -> member)
    alice_pub, alice_priv = generate_identity_keypair()
    alice_vault = encrypt_private_key_vault(alice_priv, "AlicePass123")
    r1 = client.post(
        "/api/auth/register",
        json={
            "username": "alice",
            "full_name": "Alice Admin",
            "department": "Platform",
            "password": "AlicePass123",
            "public_key": alice_pub,
            **alice_vault,
        },
    )
    assert r1.status_code == 201
    alice_token = r1.json()["access_token"]
    alice_id = r1.json()["user"]["id"]
    assert r1.json()["user"]["role"] == "admin"

    bob_pub, bob_priv = generate_identity_keypair()
    bob_vault = encrypt_private_key_vault(bob_priv, "BobPass123")
    r2 = client.post(
        "/api/auth/register",
        json={
            "username": "bob",
            "full_name": "Bob Member",
            "department": "Backend",
            "password": "BobPass123",
            "public_key": bob_pub,
            **bob_vault,
        },
    )
    assert r2.status_code == 201
    bob_token = r2.json()["access_token"]
    bob_id = r2.json()["user"]["id"]
    assert r2.json()["user"]["role"] == "member"

    # RBAC decorator blocks member from admin endpoints
    assert (
        client.get(
            "/api/admin/audit-logs",
            headers={"Authorization": f"Bearer {bob_token}"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/admin/audit-logs",
            headers={"Authorization": f"Bearer {alice_token}"},
        ).status_code
        == 200
    )

    # Create posts, like, comment, and paginate feed
    for idx in range(5):
        p_resp = client.post(
            "/api/posts",
            headers={"Authorization": f"Bearer {alice_token}"},
            json={"title": f"Update {idx}", "content": f"Details {idx}", "category": "engineering"},
        )
        assert p_resp.status_code == 201

    page1 = client.get(
        "/api/posts/feed?limit=3",
        headers={"Authorization": f"Bearer {bob_token}"},
    ).json()
    assert len(page1["items"]) == 3
    assert page1["has_more"] is True

    page2 = client.get(
        f"/api/posts/feed?limit=3&cursor_id={page1['next_cursor']}",
        headers={"Authorization": f"Bearer {bob_token}"},
    ).json()
    assert len(page2["items"]) == 2
    assert page2["has_more"] is False

    first_post_id = page1["items"][0]["id"]
    like_res = client.post(
        f"/api/posts/{first_post_id}/like",
        headers={"Authorization": f"Bearer {bob_token}"},
    )
    assert like_res.status_code == 200 and like_res.json()["likes_count"] == 1

    cmt_res = client.post(
        f"/api/posts/{first_post_id}/comments",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={"content": "Reviewed and confirmed."},
    )
    assert cmt_res.status_code == 201

    # E2EE direct message: Alice -> Bob
    secret_dm = "Meet in server room B at 15:00"
    enc = encrypt_direct_message(secret_dm, alice_priv, bob_pub, alice_id, bob_id)
    send_res = client.post(
        "/api/messages/send",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={
            "recipient_id": bob_id,
            "ciphertext": enc["ciphertext"],
            "nonce": enc["nonce"],
            "sender_public_key": enc["sender_public_key"],
        },
    )
    assert send_res.status_code == 201

    # Confirm database holds only ciphertext (zero plaintext)
    raw_conn = sqlite3.connect(db_file)
    raw_row = raw_conn.execute("SELECT ciphertext FROM messages").fetchone()
    raw_conn.close()
    assert raw_row is not None
    assert secret_dm not in raw_row[0]

    # Bob fetches thread and decrypts client-side
    thread = client.get(
        f"/api/messages/{alice_id}",
        headers={"Authorization": f"Bearer {bob_token}"},
    ).json()
    assert len(thread["items"]) == 1
    msg_row = thread["items"][0]
    decrypted = decrypt_direct_message(
        msg_row["ciphertext"],
        msg_row["nonce"],
        bob_priv,
        thread["peer"]["public_key"],
        msg_row["sender_id"],
        msg_row["recipient_id"],
    )
    assert decrypted == secret_dm

    # Inbound integration security
    bad_bot = client.post(
        "/api/integrations/inbound",
        headers={"X-Integration-Key": "wrong-key"},
        json={"source_name": "CI", "title": "Fail", "content": "Nope"},
    )
    assert bad_bot.status_code == 401

    good_bot = client.post(
        "/api/integrations/inbound",
        headers={"X-Integration-Key": get_bot_api_key()},
        json={"source_name": "CI-Bot", "title": "Build Green", "content": "All checks pass."},
    )
    assert good_bot.status_code == 201
    assert "[CI-Bot]" in good_bot.json()["title"]


def test_async_client_and_webhook_dispatch(app_client) -> None:
    client, _, app = app_client
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "carol",
            "full_name": "Carol Ops",
            "department": "Ops",
            "password": "CarolPassword!1",
        },
    )
    token = reg.json()["access_token"]

    async def _run_concurrent_fetch() -> dict:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            me, feed, peers, users, health = await asyncio.gather(
                ac.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}),
                ac.get("/api/posts/feed", headers={"Authorization": f"Bearer {token}"}),
                ac.get("/api/messages/peers", headers={"Authorization": f"Bearer {token}"}),
                ac.get("/api/users", headers={"Authorization": f"Bearer {token}"}),
                ac.get("/api/health"),
            )
            return {
                "me": me.status_code,
                "feed": feed.status_code,
                "peers": peers.status_code,
                "users": users.status_code,
                "health": health.json()["status"],
            }

    res = asyncio.run(_run_concurrent_fetch())
    assert res == {"me": 200, "feed": 200, "peers": 200, "users": 200, "health": "ok"}

    # Verify webhook signing helper & async dispatch handling unreachable local port gracefully
    sig = sign_webhook_payload("secret123", b'{"event":"post.created"}')
    assert sig.startswith("sha256=")
    hook = WebhookIntegration(
        id=1,
        name="TestHook",
        target_url="http://127.0.0.1:59999/unused",
        event_type="post.created",
        secret="secret123",
        is_active=True,
        created_by=1,
    )
    hook_results = asyncio.run(
        dispatch_webhooks_async([hook], "post.created", {"id": 1}, timeout=0.5)
    )
    assert len(hook_results) == 1
    assert hook_results[0]["ok"] is False
