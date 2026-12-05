"""Shared sanitizers for bounded, secret-free browser inspection payloads."""

from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import urljoin

from .network import sanitize_url
from .protocol import MAX_URL_BYTES


def printable_text(value: Any, limit: int) -> str:
    """Return a printable-ASCII string capped at ``limit`` bytes, or ``""``.

    Control bytes, non-ASCII characters, and empty/whitespace-only values are
    dropped rather than transformed. Page-controlled strings never reach the
    wire with hidden control characters.
    """

    if not isinstance(value, str):
        return ""
    value = value.strip(" ")
    if not value:
        return ""
    for character in value:
        if not 0x20 <= ord(character) <= 0x7E:
            return ""
    return value[:limit]


def bounded_int(value: Any, limit: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    if value < 0:
        return 0
    return min(value, limit)


def sanitize_page_url(page_url: str) -> str:
    sanitized = sanitize_url(page_url)
    if sanitized is None or not valid_inspected_url(sanitized):
        raise ValueError("the inspected page URL is not an authorized http(s) URL")
    return sanitized


def sanitize_inspected_url(value: Any, page_url: str) -> str:
    """Resolve one page-provided URL and return it only if the wire shape holds."""

    if not isinstance(value, str):
        return ""
    value = value.strip(" ")
    if not value:
        return ""
    try:
        resolved = urljoin(page_url, value)
    except ValueError:
        return ""
    sanitized = sanitize_url(resolved)
    if sanitized is None or not valid_inspected_url(sanitized):
        return ""
    return sanitized


def valid_inspected_url(url: str) -> bool:
    """Mirror the Go URL transport shape: printable ASCII, no backslashes."""

    if not 1 <= len(url) <= MAX_URL_BYTES:
        return False
    for character in url:
        code = ord(character)
        if code < 0x21 or code > 0x7E or character == "\\":
            return False
    return True


def sha256_hex(value: Any, limit: int) -> str:
    """Hash page-controlled text without ever retaining or returning it."""

    if not isinstance(value, str):
        value = ""
    return hashlib.sha256(
        value[:limit].encode("utf-8", errors="replace")
    ).hexdigest()
