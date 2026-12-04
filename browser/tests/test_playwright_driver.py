from __future__ import annotations

import sys
import threading
import unittest
import uuid
from datetime import datetime, timezone

from heimdall_browser.driver import DriverUnavailable, UnavailableDriver
from heimdall_browser.playwright_driver import (
    CONTEXT_OPTIONS,
    LAUNCH_ARGS,
    NAVIGATION_TIMEOUT_MS,
    ChromiumRuntime,
    PlaywrightDriver,
    build_driver,
)
from heimdall_browser.protocol import (
    Navigation,
    RequestHeader,
    RequestProfile,
    Session,
    SessionRequest,
)
from heimdall_browser.sessions import SessionManager

SCOPE_HASH = "d" * 64
NOW = datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)
PROFILE = RequestProfile(
    user_agent="HeimdallTest/1.0",
    headers=(RequestHeader(name="X-Heimdall-Program", value="program-1"),),
)


class FakeRuntime:
    def __init__(self) -> None:
        self.started = 0
        self.stopped = 0
        self.opened: list[str] = []
        self.closed: list[str] = []
        self.thread_ids: set[int] = set()
        self.start_error: BaseException | None = None
        self.open_error: BaseException | None = None
        self.close_error: BaseException | None = None
        self.close_gate: threading.Event | None = None
        self.open_gate: threading.Event | None = None
        self.navigations: list[tuple[str, str]] = []
        self.navigation_result: Navigation | None = None
        self.navigate_error: BaseException | None = None

    def _record(self) -> None:
        self.thread_ids.add(threading.get_ident())

    def start(self) -> None:
        self._record()
        if self.start_error is not None:
            raise self.start_error
        self.started += 1

    def new_context(self, session: Session) -> None:
        self._record()
        if self.open_gate is not None:
            self.open_gate.wait(timeout=2)
        if self.open_error is not None:
            raise self.open_error
        self.opened.append(session.session_id)

    def close_context(self, session_id: str) -> None:
        self._record()
        if self.close_gate is not None:
            self.close_gate.wait(timeout=2)
        if self.close_error is not None:
            raise self.close_error
        self.closed.append(session_id)

    def navigate(self, session_id: str, url: str) -> Navigation:
        self._record()
        if self.navigate_error is not None:
            raise self.navigate_error
        self.navigations.append((session_id, url))
        if self.navigation_result is not None:
            return self.navigation_result
        return Navigation(url=url, status=200)

    def stop(self) -> None:
        self._record()
        self.stopped += 1


class FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status


class FakePage:
    def __init__(self) -> None:
        self.url = "about:blank"
        self.goto_calls: list[tuple[str, str, int]] = []
        self.status = 200
        self.error: BaseException | None = None

    def goto(self, url: str, wait_until: str, timeout: int) -> FakeResponse:
        self.goto_calls.append((url, wait_until, timeout))
        if self.error is not None:
            raise self.error
        self.url = url
        return FakeResponse(self.status)


class FakeContext:
    def __init__(self) -> None:
        self.closed = False
        self.pages: list[FakePage] = []

    def new_page(self) -> FakePage:
        page = FakePage()
        self.pages.append(page)
        return page

    def close(self) -> None:
        self.closed = True


class FakeBrowser:
    def __init__(self) -> None:
        self.contexts: list[FakeContext] = []
        self.options: list[dict[str, object]] = []
        self.closed = False

    def new_context(self, **options: object) -> FakeContext:
        context = FakeContext()
        self.contexts.append(context)
        self.options.append(options)
        return context

    def close(self) -> None:
        self.closed = True


def request(program: str = "program-1", account: str = "account-1") -> SessionRequest:
    return SessionRequest(
        program_id=program,
        test_account_id=account,
        scope_hash=SCOPE_HASH,
        policy_revision=5,
        profile=PROFILE,
    )


def session(session_id: str | None = None) -> Session:
    return Session(
        session_id=session_id or str(uuid.uuid4()),
        request=request(),
        created_at=NOW,
    )


class BuildDriverTests(unittest.TestCase):
    def test_default_unavailable_driver_fails_closed(self) -> None:
        driver = build_driver("unavailable")
        self.assertIsInstance(driver, UnavailableDriver)
        self.assertFalse(driver.available())
        with self.assertRaises(DriverUnavailable):
            driver.open(session())

    def test_unknown_driver_is_rejected(self) -> None:
        for name in ("", "chromium", "firefox"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    build_driver(name)

    def test_playwright_driver_is_constructed_without_importing_playwright(self) -> None:
        driver = build_driver("playwright")
        self.addCleanup(driver.shutdown)
        self.assertIsInstance(driver, PlaywrightDriver)
        self.assertNotIn("playwright", sys.modules)


class PlaywrightDriverTests(unittest.TestCase):
    def driver(
        self, runtime: FakeRuntime, max_contexts: int = 8
    ) -> PlaywrightDriver:
        driver = PlaywrightDriver(
            max_contexts=max_contexts,
            runtime_factory=lambda: runtime,
            operation_timeout=2,
            start_timeout=2,
        )
        self.addCleanup(driver.shutdown)
        return driver

    def test_creates_and_closes_one_isolated_context_per_session(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime)
        first, second = session(), session()
        driver.open(first)
        driver.open(second)
        self.assertEqual(runtime.started, 1)
        self.assertEqual(runtime.opened, [first.session_id, second.session_id])

        driver.close(first.session_id)
        self.assertEqual(runtime.closed, [first.session_id])
        driver.close(first.session_id)
        self.assertEqual(runtime.closed, [first.session_id])

    def test_every_call_runs_on_the_same_owner_thread(self) -> None:
        runtime = FakeRuntime()
        runtime.open_gate = threading.Event()
        runtime.open_gate.set()
        driver = self.driver(runtime)
        sessions = [session() for _ in range(4)]
        threads = [
            threading.Thread(target=driver.open, args=(item,)) for item in sessions
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2)
        for item in sessions:
            driver.close(item.session_id)
        driver.shutdown()

        self.assertEqual(len(runtime.thread_ids), 1)
        self.assertNotIn(threading.get_ident(), runtime.thread_ids)
        self.assertCountEqual(runtime.opened, [item.session_id for item in sessions])

    def test_navigates_only_inside_a_tracked_context(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime)
        current = session()
        driver.open(current)
        navigation = driver.navigate(current.session_id, "https://app.example.test/")
        self.assertEqual(navigation, Navigation(url="https://app.example.test/", status=200))
        self.assertEqual(
            runtime.navigations,
            [(current.session_id, "https://app.example.test/")],
        )

        runtime.navigation_result = Navigation(url="about:blank", status=200)
        with self.assertRaises(DriverUnavailable):
            driver.navigate(current.session_id, "https://app.example.test/")

        runtime.navigation_result = Navigation(url="https://app.example.test/", status=700)
        with self.assertRaises(DriverUnavailable):
            driver.navigate(current.session_id, "https://app.example.test/")

        with self.assertRaises(DriverUnavailable):
            driver.navigate("unknown", "https://app.example.test/")
        driver.close(current.session_id)
        with self.assertRaises(DriverUnavailable):
            driver.navigate(current.session_id, "https://app.example.test/")
        driver.shutdown()
        with self.assertRaises(DriverUnavailable):
            driver.navigate(current.session_id, "https://app.example.test/")

    def test_duplicate_and_oversubscribed_contexts_are_refused(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime, max_contexts=1)
        first = session()
        driver.open(first)
        with self.assertRaises(DriverUnavailable):
            driver.open(first)
        with self.assertRaises(DriverUnavailable):
            driver.open(session())
        self.assertEqual(runtime.opened, [first.session_id])

    def test_failed_context_creation_is_not_tracked(self) -> None:
        runtime = FakeRuntime()
        runtime.open_error = RuntimeError("context failed")
        driver = self.driver(runtime)
        with self.assertRaises(RuntimeError):
            driver.open(session())
        runtime.open_error = None
        recovered = session()
        driver.open(recovered)
        self.assertEqual(runtime.opened, [recovered.session_id])

    def test_failed_close_keeps_the_context_for_retry(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime)
        current = session()
        driver.open(current)
        runtime.close_error = RuntimeError("close failed")
        with self.assertRaises(RuntimeError):
            driver.close(current.session_id)
        runtime.close_error = None
        driver.close(current.session_id)
        self.assertEqual(runtime.closed, [current.session_id])

    def test_start_failure_is_reported_once_and_stays_closed(self) -> None:
        runtime = FakeRuntime()
        runtime.start_error = DriverUnavailable("chromium is missing")
        driver = self.driver(runtime)
        self.assertFalse(driver.available())
        self.assertFalse(driver.available())
        self.assertEqual(runtime.started, 0)
        with self.assertRaisesRegex(DriverUnavailable, "chromium is missing"):
            driver.open(session())

    def test_shutdown_stops_the_runtime_and_refuses_new_work(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime)
        driver.open(session())
        driver.shutdown()
        self.assertEqual(runtime.stopped, 1)
        self.assertFalse(driver.available())
        with self.assertRaises(DriverUnavailable):
            driver.open(session())

    def test_rejects_invalid_limits_and_timeouts(self) -> None:
        for value in (0, 33):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    PlaywrightDriver(max_contexts=value, runtime_factory=FakeRuntime)
        with self.assertRaises(ValueError):
            PlaywrightDriver(operation_timeout=0, runtime_factory=FakeRuntime)


class ChromiumRuntimeTests(unittest.TestCase):
    def test_context_options_are_fixed_and_contained(self) -> None:
        self.assertFalse(CONTEXT_OPTIONS["accept_downloads"])
        self.assertFalse(CONTEXT_OPTIONS["bypass_csp"])
        self.assertFalse(CONTEXT_OPTIONS["ignore_https_errors"])
        self.assertEqual(CONTEXT_OPTIONS["permissions"], [])
        self.assertEqual(CONTEXT_OPTIONS["viewport"], {"width": 1280, "height": 800})
        self.assertNotIn("storage_state", CONTEXT_OPTIONS)
        self.assertNotIn("http_credentials", CONTEXT_OPTIONS)
        self.assertNotIn("--no-sandbox", LAUNCH_ARGS)
        self.assertIn("--disable-extensions", LAUNCH_ARGS)

    def test_new_context_uses_the_fixed_options_and_closes_once(self) -> None:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        current = session()
        runtime.new_context(current)
        expected = dict(CONTEXT_OPTIONS)
        expected["user_agent"] = PROFILE.user_agent
        expected["extra_http_headers"] = PROFILE.header_dict()
        self.assertEqual(browser.options, [expected])
        context = browser.contexts[0]
        self.assertEqual(len(context.pages), 1)
        target = "https://app.example.test/dashboard"
        navigation = runtime.navigate(current.session_id, target)
        self.assertEqual(navigation, Navigation(url=target, status=200))
        self.assertEqual(
            context.pages[0].goto_calls,
            [(target, "domcontentloaded", NAVIGATION_TIMEOUT_MS)],
        )
        runtime.close_context(current.session_id)
        self.assertTrue(context.closed)
        runtime.close_context(current.session_id)
        runtime.close_context("unknown")
        with self.assertRaises(DriverUnavailable):
            runtime.navigate(current.session_id, target)
        runtime.stop()
        self.assertTrue(browser.closed)

    def test_context_without_extra_headers_omits_the_header_option(self) -> None:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        current = Session(
            session_id=str(uuid.uuid4()),
            request=SessionRequest(
                program_id="program-1",
                test_account_id="account-1",
                scope_hash=SCOPE_HASH,
                policy_revision=5,
                profile=RequestProfile(user_agent="HeimdallTest/1.0", headers=()),
            ),
            created_at=NOW,
        )
        runtime.new_context(current)
        options = browser.options[0]
        self.assertEqual(options["user_agent"], "HeimdallTest/1.0")
        self.assertNotIn("extra_http_headers", options)
        runtime.stop()

    def test_navigation_requires_a_started_context(self) -> None:
        with self.assertRaises(DriverUnavailable):
            ChromiumRuntime().navigate(str(uuid.uuid4()), "https://app.example.test/")

    def test_new_context_requires_a_started_browser(self) -> None:
        with self.assertRaises(DriverUnavailable):
            ChromiumRuntime().new_context(session())


class SessionReservationTests(unittest.TestCase):
    def test_concurrent_open_of_the_same_pair_claims_one_session(self) -> None:
        runtime = FakeRuntime()
        runtime.open_gate = threading.Event()
        driver = PlaywrightDriver(
            runtime_factory=lambda: runtime, operation_timeout=2, start_timeout=2
        )
        self.addCleanup(driver.shutdown)
        manager = SessionManager(driver, max_sessions=4)

        results: list[object] = []
        lock = threading.Lock()

        def attempt() -> None:
            try:
                outcome: object = manager.open(request())
            except Exception as exc:  # noqa: BLE001 - asserted below
                outcome = exc
            with lock:
                results.append(outcome)

        threads = [threading.Thread(target=attempt) for _ in range(2)]
        for thread in threads:
            thread.start()
        runtime.open_gate.set()
        for thread in threads:
            thread.join(timeout=2)

        successes = [item for item in results if isinstance(item, Session)]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(runtime.opened), 1)
        self.assertEqual(len(results), 2)
        self.assertTrue(any(type(item).__name__ == "SessionExists" for item in results))


if __name__ == "__main__":
    unittest.main()
