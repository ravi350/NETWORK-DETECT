# Copyright (c) 2026 NewtWOHRK DIHTEKSHN. Licensed under the MIT License.
"""Security controls: ephemeral session auth, DNS-rebinding guards, input/upload sanitization, and rate limiting."""

from __future__ import annotations

import hmac
import html
import ipaddress
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Set

ALLOWED_CAPTURE_EXTENSIONS: Set[str] = {".pcap", ".pcapng", ".cap", ".csv"}
MAX_UPLOAD_BYTES: int = 25 * 1024 * 1024  # 25 MB upload limit
ALLOWED_HOSTNAMES: Set[str] = {"127.0.0.1", "localhost", "[::1]", "::1", "testserver"}


class SessionSecurityManager:
    """Manages per-process ephemeral API/CSRF tokens and localhost host-header validation."""

    def __init__(self) -> None:
        self.api_token: str = secrets.token_urlsafe(32)
        self.cookie_secret: str = secrets.token_urlsafe(32)

    def rotate(self) -> None:
        self.api_token = secrets.token_urlsafe(32)
        self.cookie_secret = secrets.token_urlsafe(32)

    def verify_token(self, candidate: str | None) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate, self.api_token)

    @staticmethod
    def is_allowed_host(host_header: str | None) -> bool:
        if not host_header:
            return False
        # Strip optional :port (handling IPv6 bracket notation)
        host = host_header.strip().lower()
        if host.startswith("["):
            end = host.find("]")
            hostname = host[: end + 1] if end != -1 else host
        else:
            hostname = host.split(":", 1)[0]
        return hostname in ALLOWED_HOSTNAMES


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter for CPU-heavy endpoints."""

    def __init__(self, max_requests: int = 30, window_seconds: float = 60.0) -> None:
        self._max_requests = max_requests
        self._window = window_seconds
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            while bucket and (now - bucket[0]) > self._window:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(now)
            return True


def validate_ip_address(raw_ip: str) -> str:
    """Validate and normalize an IPv4/IPv6 address, raising ValueError if invalid."""
    cleaned = raw_ip.strip()
    if not cleaned:
        raise ValueError("IP address cannot be empty.")
    parsed = ipaddress.ip_address(cleaned)
    return str(parsed)


def sanitize_reason(raw_reason: str, max_len: int = 160) -> str:
    """Strip control characters and bound length for free-text reason strings."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw_reason or "")).strip()
    return (cleaned[:max_len] or "Flagged by NewtWOHRK DIHTEKSHN")


def sanitize_filename(raw_name: str | None) -> str:
    """Strip directory traversal and unsafe characters from uploaded filenames."""
    base = Path(raw_name or "capture.pcap").name
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    if not safe:
        safe = "capture.pcap"
    return safe[:120]


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) on string cells."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def html_escape(value: Any) -> str:
    """Escape dynamic text safely for HTML output."""
    return html.escape("" if value is None else str(value), quote=True)
