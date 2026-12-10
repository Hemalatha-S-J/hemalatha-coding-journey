"""Decorators for authentication, role-based access control, rate limiting, and audit logging."""

from __future__ import annotations

import functools
import inspect
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable

from fastapi import HTTPException, Request, status

from intrasocial.config import get_token_secret
from intrasocial.database import get_connection
from intrasocial.models import User, utc_now_iso
from intrasocial.security import verify_access_token

_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def reset_rate_limits() -> None:
    """Clear in-memory rate limit buckets (primarily used in automated tests)."""
    with _RATE_LOCK:
        _RATE_BUCKETS.clear()


def _extract_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Request | None:
    req = kwargs.get("request")
    if isinstance(req, Request):
        return req
    for arg in args:
        if isinstance(arg, Request):
            return arg
    return None


def _authenticate_from_request(request: Request) -> User:
    existing = getattr(request.state, "current_user", None)
    if isinstance(existing, User):
        return existing

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
        )

    token = auth_header[7:].strip()
    try:
        claims = verify_access_token(token, get_token_secret())
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        revoked = conn.execute(
            "SELECT 1 FROM revoked_tokens WHERE jti = ?", (claims.get("jti", ""),)
        ).fetchone()
        if revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session token has been revoked.",
            )

        row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (int(claims["sub"]),)
        ).fetchone()
        if not row or not row["is_active"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account is inactive or missing.",
            )
        user = User.from_row(row)

    request.state.current_user = user
    request.state.token_jti = claims.get("jti", "")
    return user


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing valid Bearer token authentication before executing handler."""
    is_coro = inspect.iscoroutinefunction(func)

    @functools.wraps(func)
    async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
        request = _extract_request(args, kwargs)
        if request is not None:
            _authenticate_from_request(request)
        else:
            user = kwargs.get("current_user")
            if not isinstance(user, User) or not user.is_active:
                raise PermissionError("Active authenticated user required.")
        return await func(*args, **kwargs)

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        request = _extract_request(args, kwargs)
        if request is not None:
            _authenticate_from_request(request)
        else:
            user = kwargs.get("current_user")
            if not isinstance(user, User) or not user.is_active:
                raise PermissionError("Active authenticated user required.")
        return func(*args, **kwargs)

    return async_wrapper if is_coro else sync_wrapper


def require_role(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing authenticated user membership in one of allowed_roles."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        is_coro = inspect.iscoroutinefunction(func)

        def _check_role(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            request = _extract_request(args, kwargs)
            if request is not None:
                user = _authenticate_from_request(request)
                if user.role not in allowed_roles:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Requires role: {', '.join(allowed_roles)}.",
                    )
            else:
                user = kwargs.get("current_user")
                if not isinstance(user, User) or user.role not in allowed_roles:
                    raise PermissionError(
                        f"Requires role: {', '.join(allowed_roles)}."
                    )

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            _check_role(args, kwargs)
            return await func(*args, **kwargs)

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _check_role(args, kwargs)
            return func(*args, **kwargs)

        return async_wrapper if is_coro else sync_wrapper

    return decorator


def rate_limit(max_calls: int = 30, period_seconds: int = 60) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Sliding-window rate-limiting decorator keyed by endpoint and client IP or user."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        is_coro = inspect.iscoroutinefunction(func)

        def _enforce(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            request = _extract_request(args, kwargs)
            client_key = "local"
            if request is not None:
                user = getattr(request.state, "current_user", None)
                if isinstance(user, User) and user.id is not None:
                    client_key = f"user:{user.id}"
                elif request.client:
                    client_key = f"ip:{request.client.host}"
            bucket_key = f"{func.__name__}:{client_key}"
            now = time.monotonic()

            with _RATE_LOCK:
                bucket = _RATE_BUCKETS[bucket_key]
                cutoff = now - period_seconds
                while bucket and bucket[0] < cutoff:
                    bucket.popleft()
                if len(bucket) >= max_calls:
                    if request is not None:
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Rate limit exceeded. Please retry shortly.",
                        )
                    raise RuntimeError("Rate limit exceeded.")
                bucket.append(now)

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            _enforce(args, kwargs)
            return await func(*args, **kwargs)

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _enforce(args, kwargs)
            return func(*args, **kwargs)

        return async_wrapper if is_coro else sync_wrapper

    return decorator


def audit_log(action: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator recording security-relevant operations into the audit_logs table."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        is_coro = inspect.iscoroutinefunction(func)

        def _record(args: tuple[Any, ...], kwargs: dict[str, Any], detail: str) -> None:
            request = _extract_request(args, kwargs)
            actor_id = None
            actor_username = "system"
            db_path = None
            if request is not None:
                db_path = getattr(request.app.state, "db_path", None)
                user = getattr(request.state, "current_user", None)
                if isinstance(user, User):
                    actor_id = user.id
                    actor_username = user.username
            try:
                with get_connection(db_path) as conn:
                    conn.execute(
                        """
                        INSERT INTO audit_logs (actor_id, actor_username, action, detail, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (actor_id, actor_username, action, detail[:500], utc_now_iso()),
                    )
            except Exception:
                pass

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            result = await func(*args, **kwargs)
            _record(args, kwargs, f"{func.__name__} completed")
            return result

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            result = func(*args, **kwargs)
            _record(args, kwargs, f"{func.__name__} completed")
            return result

        return async_wrapper if is_coro else sync_wrapper

    return decorator
