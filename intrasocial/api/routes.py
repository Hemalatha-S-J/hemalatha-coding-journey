"""REST API route handlers protected by auth/RBAC/rate-limit/audit decorators."""

from __future__ import annotations

import hmac
import secrets
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from intrasocial.async_client import dispatch_webhooks_async
from intrasocial.config import (
    API_PORT,
    TOKEN_TTL_SECONDS,
    UI_PORT,
    get_bot_api_key,
    get_lan_ip,
    get_token_secret,
)
from intrasocial.database import get_connection
from intrasocial.decorators import audit_log, rate_limit, require_auth, require_role
from intrasocial.generators import stream_conversation_messages, stream_feed_posts
from intrasocial.models import (
    Comment,
    Message,
    Post,
    User,
    WebhookIntegration,
    utc_now_iso,
)
from intrasocial.security import (
    create_access_token,
    encrypt_private_key_vault,
    generate_identity_keypair,
    hash_password,
    key_fingerprint,
    verify_password,
)

router = APIRouter(prefix="/api")


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    full_name: str = Field(..., min_length=1, max_length=80)
    department: str = Field(default="General", max_length=60)
    bio: str = Field(default="", max_length=300)
    password: str = Field(..., min_length=8, max_length=128)
    public_key: str | None = None
    encrypted_private_key: str | None = None
    key_salt: str | None = None
    key_nonce: str | None = None


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=32)
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(..., min_length=1, max_length=80)
    department: str = Field(..., min_length=1, max_length=60)
    bio: str = Field(default="", max_length=300)


class CreatePostRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=140)
    content: str = Field(..., min_length=1, max_length=5000)
    category: str = Field(default="general")


class CreateCommentRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1500)


class SendEncryptedMessageRequest(BaseModel):
    recipient_id: int = Field(..., gt=0)
    ciphertext: str = Field(..., min_length=4)
    nonce: str = Field(..., min_length=4)
    sender_public_key: str = Field(..., min_length=4)


class CreateWebhookRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    target_url: str = Field(..., min_length=8, max_length=300)
    event_type: str = Field(default="post.created")
    secret: str | None = Field(default=None, max_length=128)


class InboundIntegrationPostRequest(BaseModel):
    source_name: str = Field(default="LAN Integration", min_length=2, max_length=60)
    title: str = Field(..., min_length=3, max_length=140)
    content: str = Field(..., min_length=1, max_length=5000)
    category: str = Field(default="integration")


class RoleUpdateRequest(BaseModel):
    role: str = Field(..., pattern="^(member|moderator|admin)$")


def _db_path(request: Request) -> str | None:
    return getattr(request.app.state, "db_path", None)


def _serialize_user_with_fp(user: User) -> dict[str, Any]:
    data = user.to_dict()
    data["fingerprint"] = key_fingerprint(user.public_key) if user.public_key else ""
    return data


# ---------------------------------------------------------------------------
# Health & Discovery
# ---------------------------------------------------------------------------


@router.get("/health")
async def health_check(request: Request) -> dict[str, Any]:
    """Return platform health and LAN connectivity metadata."""
    with get_connection(_db_path(request)) as conn:
        users_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        posts_count = conn.execute("SELECT COUNT(*) FROM posts").fetchone()[0]
    return {
        "status": "ok",
        "lan_ip": get_lan_ip(),
        "api_port": API_PORT,
        "ui_port": UI_PORT,
        "users_count": int(users_count),
        "posts_count": int(posts_count),
        "e2ee": "X25519+HKDF-SHA256+AES-256-GCM",
    }


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
@rate_limit(max_calls=15, period_seconds=60)
@audit_log("auth.register")
async def register(request: Request, payload: RegisterRequest) -> dict[str, Any]:
    """Register a new user account with an E2EE identity keypair vault."""
    username = payload.username.strip().lower()
    if (
        payload.public_key
        and payload.encrypted_private_key
        and payload.key_salt
        and payload.key_nonce
    ):
        public_key = payload.public_key
        vault = {
            "encrypted_private_key": payload.encrypted_private_key,
            "key_salt": payload.key_salt,
            "key_nonce": payload.key_nonce,
        }
    else:
        public_key, raw_priv = generate_identity_keypair()
        vault = encrypt_private_key_vault(raw_priv, payload.password)

    try:
        pw_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now_iso()
    with get_connection(_db_path(request)) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Username is already taken.")

        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        assigned_role = "admin" if int(user_count) == 0 else "member"

        user = User(
            username=username,
            full_name=payload.full_name.strip(),
            department=payload.department.strip() or "General",
            role=assigned_role,
            bio=payload.bio.strip(),
            public_key=public_key,
            is_active=True,
            created_at=now,
        )
        try:
            user.validate()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        cur = conn.execute(
            """
            INSERT INTO users (
                username, full_name, department, role, bio, password_hash,
                public_key, encrypted_private_key, key_salt, key_nonce,
                is_active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                user.username,
                user.full_name,
                user.department,
                user.role,
                user.bio,
                pw_hash,
                user.public_key,
                vault["encrypted_private_key"],
                vault["key_salt"],
                vault["key_nonce"],
                now,
            ),
        )
        user.id = int(cur.lastrowid)

    token = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret=get_token_secret(),
        ttl_seconds=TOKEN_TTL_SECONDS,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": _serialize_user_with_fp(user),
        "key_vault": vault,
    }


@router.post("/auth/login")
@rate_limit(max_calls=20, period_seconds=60)
@audit_log("auth.login")
async def login(request: Request, payload: LoginRequest) -> dict[str, Any]:
    """Authenticate credentials and return a signed bearer token + encrypted E2EE vault."""
    username = payload.username.strip().lower()
    with get_connection(_db_path(request)) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not row or not verify_password(payload.password, row["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )
        if not row["is_active"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This account has been deactivated.",
            )
        user = User.from_row(row)
        vault = {
            "encrypted_private_key": row["encrypted_private_key"],
            "key_salt": row["key_salt"],
            "key_nonce": row["key_nonce"],
        }

    request.state.current_user = user
    token = create_access_token(
        user_id=int(user.id),
        username=user.username,
        role=user.role,
        secret=get_token_secret(),
        ttl_seconds=TOKEN_TTL_SECONDS,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": _serialize_user_with_fp(user),
        "key_vault": vault,
    }


@router.post("/auth/logout")
@require_auth
@audit_log("auth.logout")
async def logout(request: Request) -> dict[str, str]:
    """Revoke the active session token."""
    jti = getattr(request.state, "token_jti", "")
    if jti:
        with get_connection(_db_path(request)) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (jti, revoked_at) VALUES (?, ?)",
                (jti, utc_now_iso()),
            )
    return {"status": "signed_out"}


@router.get("/auth/me")
@require_auth
async def get_me(request: Request) -> dict[str, Any]:
    """Return the authenticated user's profile."""
    user: User = request.state.current_user
    return _serialize_user_with_fp(user)


# ---------------------------------------------------------------------------
# User Profiles & Directory
# ---------------------------------------------------------------------------


@router.get("/users")
@require_auth
async def list_users(request: Request) -> dict[str, Any]:
    """Return active organization members and their E2EE public keys."""
    with get_connection(_db_path(request)) as conn:
        rows = conn.execute(
            "SELECT * FROM users WHERE is_active = 1 ORDER BY full_name ASC"
        ).fetchall()
    users = [_serialize_user_with_fp(User.from_row(r)) for r in rows]
    return {"items": users}


@router.get("/users/{user_id}")
@require_auth
async def get_user(request: Request, user_id: int) -> dict[str, Any]:
    """Fetch a single member profile by ID."""
    with get_connection(_db_path(request)) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ? AND is_active = 1", (user_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    return _serialize_user_with_fp(User.from_row(row))


@router.patch("/users/me")
@require_auth
@audit_log("user.profile_updated")
async def update_profile(request: Request, payload: ProfileUpdateRequest) -> dict[str, Any]:
    """Update the authenticated user's profile fields."""
    user: User = request.state.current_user
    with get_connection(_db_path(request)) as conn:
        conn.execute(
            "UPDATE users SET full_name = ?, department = ?, bio = ? WHERE id = ?",
            (
                payload.full_name.strip(),
                payload.department.strip(),
                payload.bio.strip(),
                user.id,
            ),
        )
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user.id,)).fetchone()
    updated = User.from_row(row)
    return _serialize_user_with_fp(updated)


# ---------------------------------------------------------------------------
# Posts, Generator Feed & Comments
# ---------------------------------------------------------------------------


@router.get("/posts/feed")
@require_auth
async def get_feed(
    request: Request,
    cursor_id: int | None = Query(default=None),
    limit: int = Query(default=10, ge=1, le=50),
    category: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return a cursor-paginated feed slice backed by the lazy Post generator."""
    user: User = request.state.current_user
    with get_connection(_db_path(request)) as conn:
        gen = stream_feed_posts(
            conn=conn,
            viewer_id=user.id,
            cursor_id=cursor_id,
            batch_size=limit + 1,
            category=category,
            search=search,
        )
        batch = next(gen, [])

    has_more = len(batch) > limit
    items = batch[:limit]
    next_cursor = items[-1].id if has_more and items else None
    return {
        "items": [post.to_dict() for post in items],
        "next_cursor": next_cursor,
        "has_more": has_more,
    }


@router.post("/posts", status_code=status.HTTP_201_CREATED)
@require_auth
@audit_log("post.created")
async def create_post(
    request: Request,
    payload: CreatePostRequest,
    background_tasks: BackgroundTasks,
) -> dict[str, Any]:
    """Publish a new post and notify subscribed webhooks concurrently."""
    user: User = request.state.current_user
    post = Post(
        author_id=int(user.id),
        author_username=user.username,
        author_name=user.full_name,
        department=user.department,
        title=payload.title.strip(),
        content=payload.content.strip(),
        category=payload.category.strip().lower(),
        created_at=utc_now_iso(),
    )
    try:
        post.validate()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    with get_connection(_db_path(request)) as conn:
        cur = conn.execute(
            """
            INSERT INTO posts (author_id, title, content, category, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (post.author_id, post.title, post.content, post.category, post.created_at),
        )
        post.id = int(cur.lastrowid)
        hook_rows = conn.execute(
            "SELECT * FROM webhooks WHERE is_active = 1 AND event_type = 'post.created'"
        ).fetchall()
        hooks = [WebhookIntegration.from_row(r) for r in hook_rows]

    post_dict = post.to_dict()
    if hooks:
        background_tasks.add_task(dispatch_webhooks_async, hooks, "post.created", post_dict)
    return post_dict


@router.post("/posts/{post_id}/like")
@require_auth
async def toggle_like(request: Request, post_id: int) -> dict[str, Any]:
    """Toggle a like on a post for the authenticated user."""
    user: User = request.state.current_user
    with get_connection(_db_path(request)) as conn:
        exists = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Post not found.")

        liked_row = conn.execute(
            "SELECT 1 FROM post_likes WHERE post_id = ? AND user_id = ?",
            (post_id, user.id),
        ).fetchone()
        if liked_row:
            conn.execute(
                "DELETE FROM post_likes WHERE post_id = ? AND user_id = ?",
                (post_id, user.id),
            )
            liked = False
        else:
            conn.execute(
                "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                (post_id, user.id, utc_now_iso()),
            )
            liked = True

        count = conn.execute(
            "SELECT COUNT(*) FROM post_likes WHERE post_id = ?", (post_id,)
        ).fetchone()[0]

    return {"post_id": post_id, "liked": liked, "likes_count": int(count)}


@router.delete("/posts/{post_id}")
@require_auth
@audit_log("post.deleted")
async def delete_post(request: Request, post_id: int) -> dict[str, str]:
    """Delete a post if requested by its author, a moderator, or an admin."""
    user: User = request.state.current_user
    with get_connection(_db_path(request)) as conn:
        row = conn.execute(
            "SELECT author_id FROM posts WHERE id = ?", (post_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Post not found.")
        if int(row["author_id"]) != int(user.id) and not user.can_moderate():
            raise HTTPException(
                status_code=403,
                detail="Only the author or a moderator/admin can delete this post.",
            )
        conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    return {"status": "deleted"}


@router.get("/posts/{post_id}/comments")
@require_auth
async def list_comments(request: Request, post_id: int) -> dict[str, Any]:
    """Return chronological comments for a given post."""
    with get_connection(_db_path(request)) as conn:
        exists = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Post not found.")
        rows = conn.execute(
            """
            SELECT c.id, c.post_id, c.author_id, u.username AS author_username,
                   u.full_name AS author_name, c.content, c.created_at
            FROM comments c
            JOIN users u ON u.id = c.author_id
            WHERE c.post_id = ?
            ORDER BY c.id ASC
            """,
            (post_id,),
        ).fetchall()
    return {"items": [Comment.from_row(r).to_dict() for r in rows]}


@router.post("/posts/{post_id}/comments", status_code=status.HTTP_201_CREATED)
@require_auth
async def create_comment(
    request: Request, post_id: int, payload: CreateCommentRequest
) -> dict[str, Any]:
    """Attach a comment to a post."""
    user: User = request.state.current_user
    comment = Comment(
        post_id=post_id,
        author_id=int(user.id),
        author_username=user.username,
        author_name=user.full_name,
        content=payload.content.strip(),
        created_at=utc_now_iso(),
    )
    try:
        comment.validate()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    with get_connection(_db_path(request)) as conn:
        exists = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Post not found.")
        cur = conn.execute(
            """
            INSERT INTO comments (post_id, author_id, content, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (post_id, comment.author_id, comment.content, comment.created_at),
        )
        comment.id = int(cur.lastrowid)
    return comment.to_dict()


# ---------------------------------------------------------------------------
# End-to-End Encrypted Direct Messages
# ---------------------------------------------------------------------------


@router.get("/messages/peers")
@require_auth
async def list_message_peers(request: Request) -> dict[str, Any]:
    """List peers available for E2EE direct messaging along with unread counts."""
    user: User = request.state.current_user
    with get_connection(_db_path(request)) as conn:
        rows = conn.execute(
            """
            SELECT u.*,
                   (
                       SELECT COUNT(*) FROM messages m
                       WHERE m.sender_id = u.id AND m.recipient_id = ? AND m.is_read = 0
                   ) AS unread_count
            FROM users u
            WHERE u.is_active = 1 AND u.id != ?
            ORDER BY unread_count DESC, u.full_name ASC
            """,
            (user.id, user.id),
        ).fetchall()

    items = []
    for row in rows:
        peer = _serialize_user_with_fp(User.from_row(row))
        peer["unread_count"] = int(row["unread_count"])
        items.append(peer)
    return {"items": items}


@router.get("/messages/{peer_id}")
@require_auth
async def get_conversation(
    request: Request,
    peer_id: int,
    after_id: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Retrieve encrypted direct messages with a peer using the message generator."""
    user: User = request.state.current_user
    with get_connection(_db_path(request)) as conn:
        peer_row = conn.execute(
            "SELECT * FROM users WHERE id = ? AND is_active = 1", (peer_id,)
        ).fetchone()
        if not peer_row:
            raise HTTPException(status_code=404, detail="Peer user not found.")

        messages: list[Message] = []
        for batch in stream_conversation_messages(
            conn, int(user.id), peer_id, after_id=after_id, batch_size=100
        ):
            messages.extend(batch)

        conn.execute(
            """
            UPDATE messages SET is_read = 1
            WHERE sender_id = ? AND recipient_id = ? AND is_read = 0
            """,
            (peer_id, user.id),
        )

    peer = User.from_row(peer_row)
    return {
        "peer": _serialize_user_with_fp(peer),
        "items": [m.to_dict() for m in messages],
    }


@router.post("/messages/send", status_code=status.HTTP_201_CREATED)
@require_auth
@rate_limit(max_calls=60, period_seconds=60)
async def send_encrypted_message(
    request: Request, payload: SendEncryptedMessageRequest
) -> dict[str, Any]:
    """Relay and persist an end-to-end encrypted message (server never sees plaintext)."""
    user: User = request.state.current_user
    msg = Message(
        sender_id=int(user.id),
        recipient_id=payload.recipient_id,
        ciphertext=payload.ciphertext,
        nonce=payload.nonce,
        sender_public_key=payload.sender_public_key,
        is_read=False,
        created_at=utc_now_iso(),
    )
    try:
        msg.validate()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    with get_connection(_db_path(request)) as conn:
        recipient = conn.execute(
            "SELECT id FROM users WHERE id = ? AND is_active = 1",
            (payload.recipient_id,),
        ).fetchone()
        if not recipient:
            raise HTTPException(status_code=404, detail="Recipient user not found.")

        cur = conn.execute(
            """
            INSERT INTO messages (
                sender_id, recipient_id, ciphertext, nonce, sender_public_key, is_read, created_at
            ) VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (
                msg.sender_id,
                msg.recipient_id,
                msg.ciphertext,
                msg.nonce,
                msg.sender_public_key,
                msg.created_at,
            ),
        )
        msg.id = int(cur.lastrowid)
    return msg.to_dict()


# ---------------------------------------------------------------------------
# External Integrations & Webhooks
# ---------------------------------------------------------------------------


@router.get("/integrations/webhooks")
@require_role("admin", "moderator")
async def list_webhooks(request: Request) -> dict[str, Any]:
    """List registered outbound webhook integrations."""
    with get_connection(_db_path(request)) as conn:
        rows = conn.execute("SELECT * FROM webhooks ORDER BY id DESC").fetchall()
    items = []
    for row in rows:
        hook = WebhookIntegration.from_row(row).to_dict()
        hook["secret"] = "***" + hook["secret"][-4:] if hook["secret"] else ""
        items.append(hook)
    return {"items": items}


@router.post("/integrations/webhooks", status_code=status.HTTP_201_CREATED)
@require_role("admin")
@audit_log("webhook.created")
async def create_webhook(
    request: Request, payload: CreateWebhookRequest
) -> dict[str, Any]:
    """Register an outbound webhook endpoint for LAN integrations."""
    user: User = request.state.current_user
    if not payload.target_url.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400, detail="Webhook target_url must start with http:// or https://."
        )
    hook = WebhookIntegration(
        name=payload.name.strip(),
        target_url=payload.target_url.strip(),
        event_type=payload.event_type.strip(),
        secret=(payload.secret or secrets.token_hex(16)).strip(),
        is_active=True,
        created_by=int(user.id),
        created_at=utc_now_iso(),
    )
    with get_connection(_db_path(request)) as conn:
        cur = conn.execute(
            """
            INSERT INTO webhooks (name, target_url, event_type, secret, is_active, created_by, created_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (
                hook.name,
                hook.target_url,
                hook.event_type,
                hook.secret,
                hook.created_by,
                hook.created_at,
            ),
        )
        hook.id = int(cur.lastrowid)
    return hook.to_dict()


@router.delete("/integrations/webhooks/{webhook_id}")
@require_role("admin")
@audit_log("webhook.deleted")
async def delete_webhook(request: Request, webhook_id: int) -> dict[str, str]:
    """Delete an outbound webhook subscription."""
    with get_connection(_db_path(request)) as conn:
        cur = conn.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Webhook not found.")
    return {"status": "deleted"}


@router.get("/integrations/bot-key")
@require_role("admin")
async def get_integration_key(request: Request) -> dict[str, str]:
    """Return the LAN inbound webhook API key for administrators."""
    return {"bot_api_key": get_bot_api_key()}


@router.post("/integrations/inbound", status_code=status.HTTP_201_CREATED)
@rate_limit(max_calls=60, period_seconds=60)
async def inbound_integration_post(
    request: Request, payload: InboundIntegrationPostRequest
) -> dict[str, Any]:
    """Allow authenticated LAN services (CI/CD, monitoring, Git) to publish feed updates."""
    provided_key = request.headers.get("X-Integration-Key", "")
    expected_key = get_bot_api_key()
    if not provided_key or not hmac.compare_digest(provided_key, expected_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Integration-Key header.",
        )

    now = utc_now_iso()
    with get_connection(_db_path(request)) as conn:
        bot_row = conn.execute(
            "SELECT id, username, full_name, department FROM users ORDER BY id ASC LIMIT 1"
        ).fetchone()
        if not bot_row:
            raise HTTPException(
                status_code=400,
                detail="Register at least one organization user before posting via integration.",
            )

        title = f"[{payload.source_name.strip()}] {payload.title.strip()}"[:140]
        post = Post(
            author_id=int(bot_row["id"]),
            author_username=bot_row["username"],
            author_name=payload.source_name.strip(),
            department="Automation",
            title=title,
            content=payload.content.strip(),
            category=payload.category if payload.category in Post.VALID_CATEGORIES else "integration",
            created_at=now,
        )
        post.validate()

        cur = conn.execute(
            """
            INSERT INTO posts (author_id, title, content, category, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (post.author_id, post.title, post.content, post.category, now),
        )
        post.id = int(cur.lastrowid)
        conn.execute(
            """
            INSERT INTO audit_logs (actor_id, actor_username, action, detail, created_at)
            VALUES (?, ?, 'integration.inbound', ?, ?)
            """,
            (post.author_id, payload.source_name.strip(), post.title, now),
        )
    return post.to_dict()


# ---------------------------------------------------------------------------
# Administration & Audit
# ---------------------------------------------------------------------------


@router.get("/admin/audit-logs")
@require_role("admin")
async def get_audit_logs(
    request: Request, limit: int = Query(default=50, ge=1, le=200)
) -> dict[str, Any]:
    """Return recent security audit log entries (admin only)."""
    with get_connection(_db_path(request)) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.patch("/admin/users/{user_id}/role")
@require_role("admin")
@audit_log("admin.role_updated")
async def update_user_role(
    request: Request, user_id: int, payload: RoleUpdateRequest
) -> dict[str, Any]:
    """Promote or demote a member's access control role (admin only)."""
    current_user: User = request.state.current_user
    if user_id == current_user.id and payload.role != "admin":
        raise HTTPException(
            status_code=400, detail="Administrators cannot remove their own admin role."
        )

    with get_connection(_db_path(request)) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (payload.role, user_id))
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _serialize_user_with_fp(User.from_row(updated))
