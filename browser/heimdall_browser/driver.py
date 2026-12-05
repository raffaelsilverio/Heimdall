"""Browser driver boundary.

The real Playwright/Chromium driver lands in the next increment. Until then the
worker runs with an unavailable driver so it fails closed: it can report health
and enforce its protocol, but it cannot create a browser context.
"""

from __future__ import annotations

from typing import Protocol

from .protocol import (
    Action,
    ActionOutcome,
    DOMSnapshot,
    JavaScriptSnapshot,
    Navigation,
    Session,
)


class DriverUnavailable(Exception):
    """Raised when no reviewed browser driver can serve the request."""


class NavigationBlocked(Exception):
    """Raised when the worker's egress policy blocks a top-level navigation."""


class ActionFailed(Exception):
    """Raised when the browser cannot complete an interaction on the page."""


class InspectionFailed(Exception):
    """Raised when the browser cannot produce a DOM snapshot."""


class Driver(Protocol):
    name: str
    browser: str

    def available(self) -> bool:
        ...

    def open(self, session: Session) -> None:
        ...

    def navigate(self, session_id: str, url: str) -> Navigation:
        ...

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        ...

    def inspect(self, session_id: str) -> DOMSnapshot:
        ...

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        ...

    def close(self, session_id: str) -> None:
        ...

    def shutdown(self) -> None:
        ...


class UnavailableDriver:
    """Default fail-closed driver used until Playwright is explicitly enabled."""

    name = "playwright"
    browser = "chromium"

    def available(self) -> bool:
        return False

    def open(self, session: Session) -> None:
        raise DriverUnavailable("the Playwright driver is not enabled")

    def navigate(self, session_id: str, url: str) -> Navigation:
        raise DriverUnavailable("the Playwright driver is not enabled")

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        raise DriverUnavailable("the Playwright driver is not enabled")

    def inspect(self, session_id: str) -> DOMSnapshot:
        raise DriverUnavailable("the Playwright driver is not enabled")

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        raise DriverUnavailable("the Playwright driver is not enabled")

    def close(self, session_id: str) -> None:
        return None

    def shutdown(self) -> None:
        return None
