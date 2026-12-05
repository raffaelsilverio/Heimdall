from __future__ import annotations

import unittest
import uuid
from datetime import datetime, timezone

from heimdall_browser.driver import (
    ActionFailed,
    DriverUnavailable,
    InspectionFailed,
    NavigationBlocked,
)
from heimdall_browser.protocol import (
    Action,
    ActionOutcome,
    DOMCounts,
    DOMSnapshot,
    EgressEntry,
    JavaScriptSnapshot,
    JSStorage,
    Navigation,
    RequestProfile,
    Session,
    SessionRequest,
)
from heimdall_browser.sessions import (
    ActionFailedError,
    DriverFailure,
    DriverUnavailableError,
    InspectionFailedError,
    NavigationBlockedError,
    SessionExists,
    SessionLimitReached,
    SessionManager,
    SessionNotFound,
)

SCOPE_HASH = "b" * 64
NOW = datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)
PROFILE = RequestProfile(user_agent="HeimdallTest/1.0", headers=())


class FakeDriver:
    name = "fake"
    browser = "chromium"

    def __init__(self) -> None:
        self.is_available = True
        self.opened: list[str] = []
        self.closed: list[str] = []
        self.shutdown_calls = 0
        self.fail_open = False
        self.fail_close = False
        self.fail_navigate = False
        self.blocked_navigate = False
        self.navigations: list[tuple[str, str]] = []
        self.fail_act = False
        self.blocked_act = False
        self.actions: list[tuple[str, Action]] = []
        self.fail_inspect = False
        self.blocked_inspect = False
        self.inspections: list[str] = []
        self.fail_inspect_javascript = False
        self.blocked_inspect_javascript = False
        self.javascript_inspections: list[str] = []

    def available(self) -> bool:
        return self.is_available

    def open(self, session: Session) -> None:
        if self.fail_open:
            raise RuntimeError("open failed")
        self.opened.append(session.session_id)

    def navigate(self, session_id: str, url: str) -> Navigation:
        if self.blocked_navigate:
            raise NavigationBlocked("blocked")
        if self.fail_navigate:
            raise RuntimeError("navigate failed")
        self.navigations.append((session_id, url))
        return Navigation(url=url, status=200)

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        if self.blocked_act:
            raise NavigationBlocked("blocked")
        if self.fail_act:
            raise ActionFailed("action failed")
        self.actions.append((session_id, action))
        return ActionOutcome(url="https://app.example.test/", navigated=False)

    def inspect(self, session_id: str) -> DOMSnapshot:
        if self.blocked_inspect:
            raise NavigationBlocked("blocked")
        if self.fail_inspect:
            raise InspectionFailed("inspection failed")
        self.inspections.append(session_id)
        return DOMSnapshot(
            url="https://app.example.test/",
            elements=1,
            counts=DOMCounts(0, 0, 0, 0, 0, 0, 0, 0),
            forms=(),
            controls=(),
            truncated=False,
        )

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        if self.blocked_inspect_javascript:
            raise NavigationBlocked("blocked")
        if self.fail_inspect_javascript:
            raise InspectionFailed("inspection failed")
        self.javascript_inspections.append(session_id)
        return JavaScriptSnapshot(
            url="https://app.example.test/",
            issues=(),
            issue_count=0,
            storage=JSStorage((), (), False),
            scripts=(),
            inline_handler_elements=0,
            truncated=False,
        )

    def close(self, session_id: str) -> None:
        if self.fail_close:
            raise RuntimeError("close failed")
        self.closed.append(session_id)

    def shutdown(self) -> None:
        self.shutdown_calls += 1


def request(program: str = "program-1", account: str = "account-1") -> SessionRequest:
    return SessionRequest(
        program_id=program,
        test_account_id=account,
        scope_hash=SCOPE_HASH,
        policy_revision=3,
        profile=PROFILE,
        egress=(
            EgressEntry(
                effect="include",
                kind="domain",
                value="app.example.test",
                ports=(443,),
            ),
        ),
    )


class SessionManagerTests(unittest.TestCase):
    def manager(self, max_sessions: int = 8) -> tuple[SessionManager, FakeDriver]:
        driver = FakeDriver()
        return SessionManager(driver, max_sessions=max_sessions, clock=lambda: NOW), driver

    def test_opens_and_closes_isolated_sessions(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        uuid.UUID(session.session_id)
        self.assertEqual(session.created_at, NOW)
        self.assertEqual(driver.opened, [session.session_id])
        self.assertEqual(manager.get(session.session_id), session)
        manager.close(session.session_id)
        self.assertEqual(driver.closed, [session.session_id])
        with self.assertRaises(SessionNotFound):
            manager.get(session.session_id)

    def test_enforces_one_session_per_program_account_pair(self) -> None:
        manager, _ = self.manager()
        manager.open(request("program-1", "account-1"))
        with self.assertRaises(SessionExists):
            manager.open(request("program-1", "account-1"))
        manager.open(request("program-1", "account-2"))
        manager.open(request("program-2", "account-1"))

    def test_enforces_session_limit(self) -> None:
        manager, _ = self.manager(max_sessions=2)
        manager.open(request("program-1", "account-1"))
        manager.open(request("program-2", "account-2"))
        with self.assertRaises(SessionLimitReached):
            manager.open(request("program-3", "account-3"))

    def test_fails_closed_when_driver_is_unavailable(self) -> None:
        manager, driver = self.manager()
        driver.is_available = False
        with self.assertRaises(DriverUnavailableError):
            manager.open(request())
        self.assertFalse(manager.health()["driver"]["available"])  # type: ignore[index]

    def test_driver_open_failure_creates_no_session(self) -> None:
        manager, driver = self.manager()
        driver.fail_open = True
        with self.assertRaises(DriverFailure):
            manager.open(request())
        with self.assertRaises(SessionNotFound):
            manager.get("00000000-0000-4000-8000-000000000000")

    def test_driver_close_failure_keeps_the_session_for_retry(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        driver.fail_close = True
        with self.assertRaises(DriverFailure):
            manager.close(session.session_id)
        self.assertEqual(manager.get(session.session_id), session)
        driver.fail_close = False
        manager.close(session.session_id)
        with self.assertRaises(SessionNotFound):
            manager.close(session.session_id)

    def test_navigation_requires_a_live_session(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        navigation = manager.navigate(session.session_id, "https://app.example.test/")
        self.assertEqual(navigation.url, "https://app.example.test/")
        self.assertEqual(navigation.status, 200)
        self.assertEqual(
            driver.navigations, [(session.session_id, "https://app.example.test/")]
        )
        manager.close(session.session_id)
        with self.assertRaises(SessionNotFound):
            manager.navigate(session.session_id, "https://app.example.test/")

    def test_navigation_driver_failures_are_reported_safely(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        driver.fail_navigate = True
        with self.assertRaises(DriverFailure):
            manager.navigate(session.session_id, "https://app.example.test/")

        manager.close_all()
        with self.assertRaises(DriverUnavailableError):
            manager.navigate(session.session_id, "https://app.example.test/")

    def test_egress_block_is_reported_as_precondition_failure(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        driver.blocked_navigate = True
        with self.assertRaises(NavigationBlockedError) as captured:
            manager.navigate(session.session_id, "https://app.example.test/")
        self.assertEqual(captured.exception.code, "egress_blocked")
        self.assertEqual(captured.exception.status, 412)

    def test_navigation_rejects_unknown_session(self) -> None:
        manager, _ = self.manager()
        with self.assertRaises(SessionNotFound):
            manager.navigate(
                "00000000-0000-4000-8000-000000000000", "https://app.example.test/"
            )

    def test_actions_require_a_live_session_and_map_driver_errors(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        action = Action(kind="click", selector="#login")
        outcome = manager.act(session.session_id, action)
        self.assertEqual(outcome.url, "https://app.example.test/")
        self.assertEqual(driver.actions, [(session.session_id, action)])

        driver.fail_act = True
        with self.assertRaises(ActionFailedError) as failed:
            manager.act(session.session_id, action)
        self.assertEqual(failed.exception.code, "action_failed")
        self.assertEqual(failed.exception.status, 422)

        driver.blocked_act = True
        with self.assertRaises(NavigationBlockedError):
            manager.act(session.session_id, action)

        manager.close(session.session_id)
        with self.assertRaises(SessionNotFound):
            manager.act(session.session_id, action)

        manager.close_all()
        with self.assertRaises(DriverUnavailableError):
            manager.act(session.session_id, action)

    def test_inspection_requires_a_live_session_and_maps_driver_errors(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        snapshot = manager.inspect(session.session_id)
        self.assertEqual(snapshot.url, "https://app.example.test/")
        self.assertEqual(driver.inspections, [session.session_id])

        driver.fail_inspect = True
        with self.assertRaises(InspectionFailedError) as failed:
            manager.inspect(session.session_id)
        self.assertEqual(failed.exception.code, "inspection_failed")
        self.assertEqual(failed.exception.status, 422)

        driver.blocked_inspect = True
        with self.assertRaises(NavigationBlockedError):
            manager.inspect(session.session_id)

        manager.close(session.session_id)
        with self.assertRaises(SessionNotFound):
            manager.inspect(session.session_id)

        manager.close_all()
        with self.assertRaises(DriverUnavailableError):
            manager.inspect(session.session_id)

    def test_javascript_inspection_maps_driver_errors(self) -> None:
        manager, driver = self.manager()
        session = manager.open(request())
        snapshot = manager.inspect_javascript(session.session_id)
        self.assertEqual(snapshot.url, "https://app.example.test/")
        self.assertEqual(driver.javascript_inspections, [session.session_id])

        driver.fail_inspect_javascript = True
        with self.assertRaises(InspectionFailedError) as failed:
            manager.inspect_javascript(session.session_id)
        self.assertEqual(failed.exception.code, "inspection_failed")
        self.assertEqual(failed.exception.status, 422)

        driver.blocked_inspect_javascript = True
        with self.assertRaises(NavigationBlockedError):
            manager.inspect_javascript(session.session_id)

        manager.close(session.session_id)
        with self.assertRaises(SessionNotFound):
            manager.inspect_javascript(session.session_id)

        manager.close_all()
        with self.assertRaises(DriverUnavailableError):
            manager.inspect_javascript(session.session_id)

    def test_close_all_releases_sessions(self) -> None:
        manager, driver = self.manager()
        first = manager.open(request("program-1", "account-1"))
        second = manager.open(request("program-2", "account-2"))
        manager.close_all()
        self.assertCountEqual(driver.closed, [first.session_id, second.session_id])
        self.assertEqual(driver.shutdown_calls, 1)
        with self.assertRaises(SessionNotFound):
            manager.get(first.session_id)
        with self.assertRaises(DriverUnavailableError):
            manager.open(request("program-3", "account-3"))

    def test_rejects_invalid_session_limits(self) -> None:
        for value in (0, 33):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    SessionManager(FakeDriver(), max_sessions=value)


class UnavailableDriverTests(unittest.TestCase):
    def test_default_driver_is_unavailable_and_fails_closed(self) -> None:
        from heimdall_browser.driver import UnavailableDriver

        driver = UnavailableDriver()
        self.assertFalse(driver.available())
        with self.assertRaises(DriverUnavailable):
            driver.open(
                Session(
                    session_id=str(uuid.uuid4()),
                    request=request(),
                    created_at=NOW,
                )
            )
        with self.assertRaises(DriverUnavailable):
            driver.navigate(str(uuid.uuid4()), "https://app.example.test/")


if __name__ == "__main__":
    unittest.main()
