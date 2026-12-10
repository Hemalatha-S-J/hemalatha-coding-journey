"""Object-oriented domain models for IntraSocial."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, ClassVar


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class BaseEntity:
    """Base domain entity providing dictionary serialization."""

    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entity into a plain dictionary."""
        return asdict(self)


@dataclass
class User(BaseEntity):
    """Represents an internal organization member."""

    VALID_ROLES: ClassVar[tuple[str, ...]] = ("member", "moderator", "admin")
    USERNAME_RE: ClassVar[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")

    id: int | None = None
    username: str = ""
    full_name: str = ""
    department: str = "General"
    role: str = "member"
    bio: str = ""
    public_key: str = ""
    is_active: bool = True

    def validate(self) -> None:
        """Validate user fields and raise ValueError on invalid state."""
        if not self.USERNAME_RE.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters using letters, numbers, '.', '_', or '-'."
            )
        if not self.full_name.strip():
            raise ValueError("Full name is required.")
        if self.role not in self.VALID_ROLES:
            raise ValueError(f"Role must be one of: {', '.join(self.VALID_ROLES)}.")

    def can_moderate(self) -> bool:
        """Return True if the user holds moderator or admin privileges."""
        return self.role in ("moderator", "admin")

    def is_admin(self) -> bool:
        """Return True if the user is an administrator."""
        return self.role == "admin"

    @classmethod
    def from_row(cls, row: Any) -> "User":
        """Construct a User instance from a database row."""
        return cls(
            id=row["id"],
            username=row["username"],
            full_name=row["full_name"],
            department=row["department"],
            role=row["role"],
            bio=row["bio"] or "",
            public_key=row["public_key"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )


@dataclass
class Post(BaseEntity):
    """Represents a feed post created by a user or an authorized integration."""

    VALID_CATEGORIES: ClassVar[tuple[str, ...]] = (
        "general",
        "announcement",
        "engineering",
        "discussion",
        "integration",
    )

    id: int | None = None
    author_id: int = 0
    author_username: str = ""
    author_name: str = ""
    department: str = "General"
    title: str = ""
    content: str = ""
    category: str = "general"
    likes_count: int = 0
    comments_count: int = 0
    liked_by_me: bool = False

    def validate(self) -> None:
        """Validate post title, body, and category."""
        title = self.title.strip()
        content = self.content.strip()
        if len(title) < 3 or len(title) > 140:
            raise ValueError("Post title must be between 3 and 140 characters.")
        if len(content) < 1 or len(content) > 5000:
            raise ValueError("Post content must be between 1 and 5000 characters.")
        if self.category not in self.VALID_CATEGORIES:
            raise ValueError(
                f"Category must be one of: {', '.join(self.VALID_CATEGORIES)}."
            )

    @classmethod
    def from_row(cls, row: Any, liked_by_me: bool = False) -> "Post":
        """Construct a Post instance from a joined SQLite row."""
        return cls(
            id=row["id"],
            author_id=row["author_id"],
            author_username=row["author_username"],
            author_name=row["author_name"],
            department=row["department"],
            title=row["title"],
            content=row["content"],
            category=row["category"],
            likes_count=int(row["likes_count"]),
            comments_count=int(row["comments_count"]),
            liked_by_me=liked_by_me,
            created_at=row["created_at"],
        )


@dataclass
class Comment(BaseEntity):
    """Represents a comment attached to a post."""

    id: int | None = None
    post_id: int = 0
    author_id: int = 0
    author_username: str = ""
    author_name: str = ""
    content: str = ""

    def validate(self) -> None:
        """Validate comment body length."""
        text = self.content.strip()
        if len(text) < 1 or len(text) > 1500:
            raise ValueError("Comment must be between 1 and 1500 characters.")

    @classmethod
    def from_row(cls, row: Any) -> "Comment":
        """Construct a Comment instance from a joined SQLite row."""
        return cls(
            id=row["id"],
            post_id=row["post_id"],
            author_id=row["author_id"],
            author_username=row["author_username"],
            author_name=row["author_name"],
            content=row["content"],
            created_at=row["created_at"],
        )


@dataclass
class Message(BaseEntity):
    """Represents an end-to-end encrypted direct message stored as ciphertext only."""

    id: int | None = None
    sender_id: int = 0
    recipient_id: int = 0
    ciphertext: str = ""
    nonce: str = ""
    sender_public_key: str = ""
    is_read: bool = False

    def validate(self) -> None:
        """Ensure ciphertext, nonce, and sender public key are present."""
        if self.sender_id <= 0 or self.recipient_id <= 0:
            raise ValueError("Valid sender_id and recipient_id are required.")
        if self.sender_id == self.recipient_id:
            raise ValueError("Cannot send an encrypted direct message to yourself.")
        if not self.ciphertext or not self.nonce or not self.sender_public_key:
            raise ValueError("Encrypted payload fields cannot be empty.")

    @classmethod
    def from_row(cls, row: Any) -> "Message":
        """Construct a Message instance from a SQLite row."""
        return cls(
            id=row["id"],
            sender_id=row["sender_id"],
            recipient_id=row["recipient_id"],
            ciphertext=row["ciphertext"],
            nonce=row["nonce"],
            sender_public_key=row["sender_public_key"],
            is_read=bool(row["is_read"]),
            created_at=row["created_at"],
        )


@dataclass
class WebhookIntegration(BaseEntity):
    """Represents an outbound webhook subscription for external LAN tools."""

    id: int | None = None
    name: str = ""
    target_url: str = ""
    event_type: str = "post.created"
    secret: str = ""
    is_active: bool = True
    created_by: int = 0

    @classmethod
    def from_row(cls, row: Any) -> "WebhookIntegration":
        """Construct a WebhookIntegration instance from a SQLite row."""
        return cls(
            id=row["id"],
            name=row["name"],
            target_url=row["target_url"],
            event_type=row["event_type"],
            secret=row["secret"],
            is_active=bool(row["is_active"]),
            created_by=row["created_by"],
            created_at=row["created_at"],
        )
