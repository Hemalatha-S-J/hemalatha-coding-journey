"""Lazy Python generators for memory-efficient feed and message pagination."""

from __future__ import annotations

import sqlite3
from typing import Iterator

from intrasocial.models import Message, Post


def stream_feed_posts(
    conn: sqlite3.Connection,
    viewer_id: int | None = None,
    cursor_id: int | None = None,
    batch_size: int = 10,
    category: str | None = None,
    search: str | None = None,
) -> Iterator[list[Post]]:
    """
    Lazily yield batches of Post objects using keyset/cursor pagination.

    Instead of loading the entire posts table into memory, each iteration queries
    only `batch_size` rows strictly older than the previous cursor.
    """
    if batch_size <= 0:
        raise ValueError("batch_size must be positive.")

    current_cursor = cursor_id
    while True:
        clauses: list[str] = []
        params: list[object] = []

        if current_cursor is not None:
            clauses.append("p.id < ?")
            params.append(current_cursor)

        if category and category != "all":
            clauses.append("p.category = ?")
            params.append(category)

        if search and search.strip():
            term = f"%{search.strip()}%"
            clauses.append("(p.title LIKE ? OR p.content LIKE ? OR u.full_name LIKE ?)")
            params.extend([term, term, term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                p.id,
                p.author_id,
                u.username AS author_username,
                u.full_name AS author_name,
                u.department AS department,
                p.title,
                p.content,
                p.category,
                p.created_at,
                (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
                (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count
            FROM posts p
            JOIN users u ON u.id = p.author_id
            {where_sql}
            ORDER BY p.id DESC
            LIMIT ?
        """
        rows = conn.execute(sql, (*params, batch_size)).fetchall()
        if not rows:
            break

        liked_ids: set[int] = set()
        if viewer_id is not None:
            post_ids = [int(r["id"]) for r in rows]
            placeholders = ",".join("?" for _ in post_ids)
            like_rows = conn.execute(
                f"SELECT post_id FROM post_likes WHERE user_id = ? AND post_id IN ({placeholders})",
                (viewer_id, *post_ids),
            ).fetchall()
            liked_ids = {int(lr["post_id"]) for lr in like_rows}

        batch = [
            Post.from_row(row, liked_by_me=(int(row["id"]) in liked_ids))
            for row in rows
        ]
        yield batch

        current_cursor = int(rows[-1]["id"])
        if len(rows) < batch_size:
            break


def iter_feed_posts(
    conn: sqlite3.Connection,
    viewer_id: int | None = None,
    cursor_id: int | None = None,
    batch_size: int = 10,
    category: str | None = None,
    search: str | None = None,
) -> Iterator[Post]:
    """Yield individual Post objects lazily across cursor batches."""
    for batch in stream_feed_posts(
        conn=conn,
        viewer_id=viewer_id,
        cursor_id=cursor_id,
        batch_size=batch_size,
        category=category,
        search=search,
    ):
        yield from batch


def stream_conversation_messages(
    conn: sqlite3.Connection,
    user_a: int,
    user_b: int,
    after_id: int = 0,
    batch_size: int = 50,
) -> Iterator[list[Message]]:
    """Lazily yield batches of encrypted Message objects between two users."""
    if batch_size <= 0:
        raise ValueError("batch_size must be positive.")

    current_after = after_id
    while True:
        rows = conn.execute(
            """
            SELECT *
            FROM messages
            WHERE (
                (sender_id = ? AND recipient_id = ?)
                OR (sender_id = ? AND recipient_id = ?)
            )
            AND id > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (user_a, user_b, user_b, user_a, current_after, batch_size),
        ).fetchall()
        if not rows:
            break

        batch = [Message.from_row(r) for r in rows]
        yield batch

        current_after = int(rows[-1]["id"])
        if len(rows) < batch_size:
            break
