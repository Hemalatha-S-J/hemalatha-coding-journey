"""Security primitives: PBKDF2 password hashing, HMAC tokens, and X25519 + AES-256-GCM E2EE."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PBKDF2_ITERATIONS = 600_000
VAULT_KDF_ITERATIONS = 300_000


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def hash_password(password: str) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256 with a unique random salt."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        algo, iters_str, salt_b64, digest_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        salt = _b64d(salt_b64)
        expected = _b64d(digest_b64)
    except (ValueError, TypeError):
        return False

    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(candidate, expected)


def create_access_token(
    user_id: int,
    username: str,
    role: str,
    secret: str,
    ttl_seconds: int = 86400,
) -> str:
    """Create an HMAC-SHA256 signed bearer token."""
    now = int(time.time())
    header = _b64e(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload_dict = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(12),
    }
    payload = _b64e(json.dumps(payload_dict, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64e(sig)}"


def verify_access_token(token: str, secret: str) -> dict[str, Any]:
    """Validate token signature and expiration, returning the decoded claims."""
    try:
        header_b64, payload_b64, sig_b64 = token.split(".", 2)
    except ValueError as exc:
        raise ValueError("Malformed token format.") from exc

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    actual_sig = _b64d(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid token signature.")

    claims = json.loads(_b64d(payload_b64).decode("utf-8"))
    if int(claims.get("exp", 0)) < int(time.time()):
        raise ValueError("Session token has expired.")
    return claims


def generate_identity_keypair() -> tuple[str, bytes]:
    """Generate a new X25519 identity keypair: (base64_public_key, raw_private_bytes)."""
    priv = X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return _b64e(pub_bytes), priv_bytes


def encrypt_private_key_vault(private_key_bytes: bytes, passphrase: str) -> dict[str, str]:
    """Encrypt a user's X25519 private key client-side using a passphrase-derived AES-256-GCM key."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    wrapping_key = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, VAULT_KDF_ITERATIONS
    )
    encrypted = AESGCM(wrapping_key).encrypt(nonce, private_key_bytes, b"intrasocial-vault-v1")
    return {
        "encrypted_private_key": _b64e(encrypted),
        "key_salt": _b64e(salt),
        "key_nonce": _b64e(nonce),
    }


def decrypt_private_key_vault(vault: dict[str, str], passphrase: str) -> bytes:
    """Decrypt a user's X25519 private key in memory using their passphrase."""
    salt = _b64d(vault["key_salt"])
    nonce = _b64d(vault["key_nonce"])
    ciphertext = _b64d(vault["encrypted_private_key"])
    wrapping_key = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, VAULT_KDF_ITERATIONS
    )
    try:
        return AESGCM(wrapping_key).decrypt(nonce, ciphertext, b"intrasocial-vault-v1")
    except Exception as exc:
        raise ValueError("Unable to unlock E2EE private key vault.") from exc


def derive_shared_key(my_private_key_bytes: bytes, peer_public_key_b64: str) -> bytes:
    """Perform X25519 ECDH + HKDF-SHA256 to derive a 256-bit shared AES key."""
    priv = X25519PrivateKey.from_private_bytes(my_private_key_bytes)
    peer_pub = X25519PublicKey.from_public_bytes(_b64d(peer_public_key_b64))
    shared_secret = priv.exchange(peer_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"intrasocial-e2ee-v1",
    ).derive(shared_secret)


def _message_aad(sender_id: int, recipient_id: int) -> bytes:
    low, high = min(sender_id, recipient_id), max(sender_id, recipient_id)
    return f"intrasocial:{low}:{high}:{sender_id}->{recipient_id}".encode("utf-8")


def encrypt_direct_message(
    plaintext: str,
    my_private_key_bytes: bytes,
    peer_public_key_b64: str,
    sender_id: int,
    recipient_id: int,
) -> dict[str, str]:
    """Encrypt a direct message with AES-256-GCM using an X25519 shared key."""
    if not plaintext.strip():
        raise ValueError("Message cannot be empty.")
    aes_key = derive_shared_key(my_private_key_bytes, peer_public_key_b64)
    nonce = os.urandom(12)
    aad = _message_aad(sender_id, recipient_id)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), aad)

    my_pub_bytes = (
        X25519PrivateKey.from_private_bytes(my_private_key_bytes)
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    return {
        "ciphertext": _b64e(ciphertext),
        "nonce": _b64e(nonce),
        "sender_public_key": _b64e(my_pub_bytes),
    }


def decrypt_direct_message(
    ciphertext_b64: str,
    nonce_b64: str,
    my_private_key_bytes: bytes,
    peer_public_key_b64: str,
    sender_id: int,
    recipient_id: int,
) -> str:
    """Decrypt an AES-256-GCM direct message using the X25519 shared key."""
    aes_key = derive_shared_key(my_private_key_bytes, peer_public_key_b64)
    aad = _message_aad(sender_id, recipient_id)
    plaintext_bytes = AESGCM(aes_key).decrypt(
        _b64d(nonce_b64), _b64d(ciphertext_b64), aad
    )
    return plaintext_bytes.decode("utf-8")


def key_fingerprint(public_key_b64: str) -> str:
    """Return a short human-readable SHA-256 fingerprint for out-of-band key verification."""
    digest = hashlib.sha256(_b64d(public_key_b64)).hexdigest().upper()[:16]
    return "-".join(digest[i : i + 4] for i in range(0, 16, 4))


def sign_webhook_payload(secret: str, payload_bytes: bytes) -> str:
    """Compute HMAC-SHA256 signature header value for outbound webhook events."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"
