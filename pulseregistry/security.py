"""Security primitives: PBKDF2-HMAC-SHA256 token hashing, sliding-window rate limiter, and input sanitization."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SAFE_IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9._/@:-]{1,128}$")
PBKDF2_ITERATIONS = 200_000


def hash_registry_token(raw_token: str, salt: str | None = None) -> str:
    """Hash a registry token with PBKDF2-HMAC-SHA256.

    Returns 'pbkdf2_sha256$<iterations>$<salt>$<hex_digest>'.
    """
    token_bytes = (raw_token or "").encode("utf-8")
    salt_str = salt or secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        token_bytes,
        salt_str.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_str}${derived}"


def verify_registry_token(candidate_token: str, stored_hash: str) -> bool:
    """Constant-time verification of a candidate token against a PBKDF2-HMAC-SHA256 hash."""
    if not candidate_token or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
    except ValueError:
        return False
    salt_str = parts[2]
    expected_hex = parts[3]
    derived_hex = hashlib.pbkdf2_hmac(
        "sha256",
        candidate_token.encode("utf-8"),
        salt_str.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(derived_hex, expected_hex)


def sanitize_text(value: str, max_length: int = 512) -> str:
    """Strip control characters and enforce maximum length."""
    cleaned = CONTROL_CHARS_RE.sub("", (value or "").strip())
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def validate_identifier(value: str, field_name: str = "identifier") -> str:
    """Validate repository, package, or version identifiers against path traversal or injection."""
    cleaned = sanitize_text(value, max_length=128)
    if not cleaned or ".." in cleaned or not SAFE_IDENTIFIER_RE.match(cleaned):
        raise ValueError(
            f"Invalid {field_name} '{value}'. Allowed characters: alphanumeric, '.', '_', '-', '/', '@', ':'."
        )
    return cleaned


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter per client key."""

    def __init__(self, max_requests: int = 180, window_seconds: int = 60) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, client_key: str) -> tuple[bool, int, int]:
        """Record a request for client_key and return (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[client_key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(round(self.window_seconds - (now - bucket[0]))))
                return False, 0, retry_after

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining, 0

    def reset(self) -> None:
        """Clear all rate-limit counters."""
        with self._lock:
            self._hits.clear()
