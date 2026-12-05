"""Isolated browser session lifecycle.

One live session exists per (program, test account) pair. Session metadata never
contains cookies, tokens, storage state, or credentials: those stay inside the
driver's browser context. The manager is the only component allowed to assign
session ids or reuse a pair.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone
from typing import Callable, Dict

from .driver import (
    ActionFailed,
    Driver,
    DriverUnavailable,
    InspectionFailed,
    NavigationBlocked,
)
from .protocol import (
    PROTOCOL_VERSION,
    Action,
    ActionOutcome,
    DOMSnapshot,
    JavaScriptSnapshot,
    Navigation,
    Session,
    SessionRequest,
)

MIN_SESSIONS = 1
MAX_SESSIONS = 32
DEFAULT_MAX_SESSIONS = 8


class SessionError(Exception):
    code = "internal_error"
    status = 500


class SessionExists(SessionError):
    code = "session_exists"
    status = 409


class SessionLimitReached(SessionError):
    code = "session_limit"
    status = 429


class SessionNotFound(SessionError):
    code = "session_not_found"
    status = 404


class DriverFailure(SessionError):
    code = "driver_failure"
    status = 502


class DriverUnavailableError(SessionError):
    code = "driver_unavailable"
    status = 503


class NavigationBlockedError(SessionError):
    code = "egress_blocked"
    status = 412


class ActionFailedError(SessionError):
    code = "action_failed"
    status = 422


class InspectionFailedError(SessionError):
    code = "inspection_failed"
    status = 422


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SessionManager:
    def __init__(
        self,
        driver: Driver,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not MIN_SESSIONS <= max_sessions <= MAX_SESSIONS:
            raise ValueError(
                f"max_sessions must be between {MIN_SESSIONS} and {MAX_SESSIONS}"
            )
        self._driver = driver
        self._max_sessions = max_sessions
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: Dict[str, Session] = {}
        # Pairs are reserved while the driver creates a context so two
        # concurrent requests cannot claim the same (program, account).
        self._reserved: set[tuple[str, str]] = set()
        self._closed = False

    def health(self) -> dict[str, object]:
        return {
            "version": PROTOCOL_VERSION,
            "driver": {
                "name": self._driver.name,
                "browser": self._driver.browser,
                "available": bool(self._driver.available()),
            },
        }

    def open(self, request: SessionRequest) -> Session:
        if not self._driver.available():
            raise DriverUnavailableError("browser driver is unavailable")
        pair = (request.program_id, request.test_account_id)
        with self._lock:
            if self._closed:
                raise DriverUnavailableError("the browser worker is shutting down")
            for existing in self._sessions.values():
                if (
                    existing.request.program_id == request.program_id
                    and existing.request.test_account_id == request.test_account_id
                ):
                    raise SessionExists(
                        "a session already exists for this program and test account"
                    )
            if pair in self._reserved:
                raise SessionExists(
                    "a session already exists for this program and test account"
                )
            if len(self._sessions) + len(self._reserved) >= self._max_sessions:
                raise SessionLimitReached("the browser worker session limit was reached")
            session = Session(
                session_id=str(uuid.uuid4()),
                request=request,
                created_at=self._clock(),
            )
            self._reserved.add(pair)
        try:
            self._driver.open(session)
        except DriverUnavailable as exc:
            with self._lock:
                self._reserved.discard(pair)
            raise DriverUnavailableError(str(exc)) from exc
        except Exception as exc:  # pragma: no cover - re-raised with a safe code
            with self._lock:
                self._reserved.discard(pair)
            raise DriverFailure("the browser driver could not open the session") from exc
        with self._lock:
            self._reserved.discard(pair)
            closed = self._closed
            if not closed:
                self._sessions[session.session_id] = session
        if closed:
            try:
                self._driver.close(session.session_id)
            except Exception:
                pass
            raise DriverUnavailableError("the browser worker is shutting down")
        return session

    def get(self, session_id: str) -> Session:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise SessionNotFound("session not found")
            return session

    def navigate(self, session_id: str, url: str) -> Navigation:
        with self._lock:
            if self._closed:
                raise DriverUnavailableError("the browser worker is shutting down")
            if session_id not in self._sessions:
                raise SessionNotFound("session not found")
        try:
            return self._driver.navigate(session_id, url)
        except NavigationBlocked as exc:
            raise NavigationBlockedError(str(exc)) from exc
        except DriverUnavailable as exc:
            raise DriverUnavailableError(str(exc)) from exc
        except SessionError:
            raise
        except Exception as exc:  # pragma: no cover - re-raised with a safe code
            raise DriverFailure("the browser driver could not navigate") from exc

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        with self._lock:
            if self._closed:
                raise DriverUnavailableError("the browser worker is shutting down")
            if session_id not in self._sessions:
                raise SessionNotFound("session not found")
        try:
            return self._driver.act(session_id, action)
        except NavigationBlocked as exc:
            raise NavigationBlockedError(str(exc)) from exc
        except ActionFailed as exc:
            raise ActionFailedError(str(exc)) from exc
        except DriverUnavailable as exc:
            raise DriverUnavailableError(str(exc)) from exc
        except SessionError:
            raise
        except Exception as exc:  # pragma: no cover - re-raised with a safe code
            raise DriverFailure("the browser driver could not complete the action") from exc

    def inspect(self, session_id: str) -> DOMSnapshot:
        with self._lock:
            if self._closed:
                raise DriverUnavailableError("the browser worker is shutting down")
            if session_id not in self._sessions:
                raise SessionNotFound("session not found")
        try:
            return self._driver.inspect(session_id)
        except NavigationBlocked as exc:
            raise NavigationBlockedError(str(exc)) from exc
        except InspectionFailed as exc:
            raise InspectionFailedError(str(exc)) from exc
        except DriverUnavailable as exc:
            raise DriverUnavailableError(str(exc)) from exc
        except SessionError:
            raise
        except Exception as exc:  # pragma: no cover - re-raised with a safe code
            raise DriverFailure("the browser driver could not inspect the page") from exc

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        with self._lock:
            if self._closed:
                raise DriverUnavailableError("the browser worker is shutting down")
            if session_id not in self._sessions:
                raise SessionNotFound("session not found")
        try:
            return self._driver.inspect_javascript(session_id)
        except NavigationBlocked as exc:
            raise NavigationBlockedError(str(exc)) from exc
        except InspectionFailed as exc:
            raise InspectionFailedError(str(exc)) from exc
        except DriverUnavailable as exc:
            raise DriverUnavailableError(str(exc)) from exc
        except SessionError:
            raise
        except Exception as exc:  # pragma: no cover - re-raised with a safe code
            raise DriverFailure(
                "the browser driver could not inspect JavaScript state"
            ) from exc

    def close(self, session_id: str) -> None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise SessionNotFound("session not found")
            try:
                self._driver.close(session_id)
            except Exception as exc:
                raise DriverFailure("the browser driver could not close the session") from exc
            del self._sessions[session_id]

    def close_all(self) -> None:
        with self._lock:
            self._closed = True
            session_ids = list(self._sessions)
            self._sessions.clear()
        for session_id in session_ids:
            try:
                self._driver.close(session_id)
            except Exception:
                pass
        shutdown = getattr(self._driver, "shutdown", None)
        if callable(shutdown):
            try:
                shutdown()
            except Exception:
                pass
