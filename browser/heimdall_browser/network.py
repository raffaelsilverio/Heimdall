"""Bounded, secret-free observation of browser network metadata.

The observer records only method, URL, status, and whether a response is a
redirect. It never stores headers, cookies, request bodies, or response bodies,
so nothing it returns can leak credentials or page content. The record count is
bounded and later observations are dropped once the cap is reached; the caller
learns about that through ``truncated``.
"""

from __future__ import annotations

import re
import threading
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from .protocol import (
    MAX_OBSERVATIONS,
    MAX_OBSERVATION_METHOD_BYTES,
    MAX_URL_BYTES,
    ObservedRequest,
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_HTTP_SCHEMES = frozenset({"http", "https"})
_METHOD_PATTERN = re.compile(
    r"^[A-Z][A-Z0-9-]{0,%d}$" % (MAX_OBSERVATION_METHOD_BYTES - 1)
)


def _blocked_by_client(failure: Any) -> bool:
    if isinstance(failure, dict):
        text = failure.get("errorText", "")
    else:
        text = failure
    return isinstance(text, str) and "err_blocked_by_client" in text.lower()


def _sanitize_url(url: Any) -> Optional[str]:
    """Return an http(s) URL with credentials, query, and fragment removed.

    Query strings routinely carry tokens or identifiers, so observations keep
    only scheme, host, port, and path. Anything else is dropped rather than
    risk persisting a secret.
    """

    if not isinstance(url, str) or not url:
        return None
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        parts.port  # noqa: B018 - validates the port
    except ValueError:
        return None
    if parts.scheme not in _HTTP_SCHEMES or not hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    sanitized = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    if not 1 <= len(sanitized) <= MAX_URL_BYTES:
        return None
    return sanitized


class NetworkObserver:
    """Thread-safe collector for one browser session."""

    def __init__(self, limit: int = MAX_OBSERVATIONS) -> None:
        if limit < 1:
            raise ValueError("observation limit must be positive")
        self._limit = limit
        self._lock = threading.Lock()
        self._records: List[ObservedRequest] = []
        self._truncated = False
        self._top_level_blocked = False

    def reset(self) -> None:
        with self._lock:
            self._records.clear()
            self._truncated = False
            self._top_level_blocked = False

    def blocked_top_level(self) -> bool:
        with self._lock:
            return self._top_level_blocked

    def on_response(self, response: Any) -> None:
        try:
            url = response.url
            status = int(response.status)
            method = response.request.method
        except Exception:  # noqa: BLE001 - a closed page can raise anything
            return
        sanitized = _sanitize_url(url)
        if sanitized is None or not 0 <= status <= 599:
            return
        if not isinstance(method, str) or not _METHOD_PATTERN.fullmatch(method):
            return
        self._append(
            ObservedRequest(
                method=method,
                url=sanitized,
                status=status,
                redirect=status in _REDIRECT_STATUSES,
            )
        )

    def on_request_failed(self, request: Any) -> None:
        try:
            url = request.url
            method = request.method
        except Exception:  # noqa: BLE001 - a closed page can raise anything
            return
        if _blocked_by_client(getattr(request, "failure", None)):
            # The route handler already recorded this request as blocked.
            return
        sanitized = _sanitize_url(url)
        if sanitized is None:
            return
        if not isinstance(method, str) or not _METHOD_PATTERN.fullmatch(method):
            return
        self._append(
            ObservedRequest(method=method, url=sanitized, status=0, redirect=False)
        )

    def on_blocked(self, request: Any, top_level: bool = False) -> None:
        try:
            url = request.url
            method = request.method
        except Exception:  # noqa: BLE001 - a closed page can raise anything
            return
        sanitized = _sanitize_url(url)
        if sanitized is None:
            return
        if not isinstance(method, str) or not _METHOD_PATTERN.fullmatch(method):
            return
        if top_level:
            with self._lock:
                self._top_level_blocked = True
        self._append(
            ObservedRequest(
                method=method, url=sanitized, status=0, redirect=False, blocked=True
            )
        )

    def snapshot(self) -> Tuple[Tuple[ObservedRequest, ...], bool]:
        with self._lock:
            return tuple(self._records), self._truncated

    def _append(self, record: ObservedRequest) -> None:
        with self._lock:
            if len(self._records) >= self._limit:
                self._truncated = True
                return
            self._records.append(record)
