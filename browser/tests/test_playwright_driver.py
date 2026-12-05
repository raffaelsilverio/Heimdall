from __future__ import annotations

import json
import sys
import threading
import unittest
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from heimdall_browser.dom import DOM_SUMMARY_SCRIPT
from heimdall_browser.javascript import JS_SUMMARY_SCRIPT
from heimdall_browser.driver import (
    ActionFailed,
    DriverUnavailable,
    InspectionFailed,
    NavigationBlocked,
    UnavailableDriver,
)
from heimdall_browser.playwright_driver import (
    ACTION_NAVIGATION_TIMEOUT_MS,
    ACTION_TIMEOUT_MS,
    CONTEXT_OPTIONS,
    LAUNCH_ARGS,
    NAVIGATION_TIMEOUT_MS,
    ChromiumRuntime,
    PlaywrightDriver,
    build_driver,
)
from heimdall_browser.protocol import (
    MAX_OBSERVATIONS,
    Action,
    ActionOutcome,
    DOMCounts,
    DOMSnapshot,
    EgressEntry,
    JavaScriptSnapshot,
    JSIssue,
    JSScript,
    JSStorage,
    Navigation,
    ObservedRequest,
    RequestHeader,
    RequestProfile,
    Session,
    SessionRequest,
)
from heimdall_browser.sessions import SessionManager

FakeTimeoutError = type("TimeoutError", (Exception,), {})

SCOPE_HASH = "d" * 64
NOW = datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)
PROFILE = RequestProfile(
    user_agent="HeimdallTest/1.0",
    headers=(RequestHeader(name="X-Heimdall-Program", value="program-1"),),
)
DEFAULT_EGRESS = (
    EgressEntry(effect="include", kind="domain", value="app.example.test", ports=(443,)),
    EgressEntry(effect="include", kind="domain", value="cdn.example.test", ports=(443,)),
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
        self.actions: list[tuple[str, Action]] = []
        self.action_result: ActionOutcome | None = None
        self.act_error: BaseException | None = None
        self.inspections: list[str] = []
        self.inspect_result: DOMSnapshot | None = None
        self.inspect_error: BaseException | None = None
        self.javascript_inspections: list[str] = []
        self.javascript_result: JavaScriptSnapshot | None = None
        self.javascript_error: BaseException | None = None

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

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        self._record()
        if self.act_error is not None:
            raise self.act_error
        self.actions.append((session_id, action))
        if self.action_result is not None:
            return self.action_result
        return ActionOutcome(url="https://app.example.test/", navigated=False)

    def inspect(self, session_id: str) -> DOMSnapshot:
        self._record()
        if self.inspect_error is not None:
            raise self.inspect_error
        self.inspections.append(session_id)
        if self.inspect_result is not None:
            return self.inspect_result
        return inspected_snapshot()

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        self._record()
        if self.javascript_error is not None:
            raise self.javascript_error
        self.javascript_inspections.append(session_id)
        if self.javascript_result is not None:
            return self.javascript_result
        return inspected_javascript()

    def stop(self) -> None:
        self._record()
        self.stopped += 1


class FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status


class FakeRequest:
    def __init__(self, method: str, url: str, navigation: bool = False) -> None:
        self.method = method
        self.url = url
        self._navigation = navigation
        self.failure: object = None

    def is_navigation_request(self) -> bool:
        return self._navigation


class FakeObservedResponse:
    def __init__(self, method: str, url: str, status: int) -> None:
        self.request = FakeRequest(method, url)
        self.url = url
        self.status = status


class FakeRoute:
    def __init__(self, request: FakeRequest) -> None:
        self.request = request
        self.aborted = False
        self.continued = False

    def abort(self, reason: str) -> None:
        self.aborted = True

    def continue_(self) -> None:
        self.continued = True


class FakePage:
    def __init__(self, context: "FakeContext") -> None:
        self.context = context
        self.url = "about:blank"
        self.goto_calls: list[tuple[str, str, int]] = []
        self.status = 200
        self.error: BaseException | None = None
        self.listeners: dict[str, list[object]] = {}
        self.pending_responses: list[tuple[str, str, int]] = []
        self.pending_failures: list[tuple[str, str]] = []
        self.redirect_to: str | None = None
        self.click_calls: list[tuple[str, int]] = []
        self.fill_calls: list[tuple[str, str, int]] = []
        self.locators: list[str] = []
        self.navigation_waits: list[tuple[str, int]] = []
        self.click_error: BaseException | None = None
        self.fill_error: BaseException | None = None
        self.click_navigates_to: str | None = None
        self.submit_navigates_to: str | None = None
        self.submit_times_out = False
        self.tag_name = "FORM"
        self.evaluate_calls: list[str] = []
        self.evaluate_result: object = None
        self.evaluate_error: BaseException | None = None

    def on(self, event: str, handler: object) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def emit(self, event: str, payload: object) -> None:
        for handler in self.listeners.get(event, []):
            handler(payload)  # type: ignore[operator]

    def _guarded(self, request: FakeRequest) -> bool:
        route = FakeRoute(request)
        self.context.dispatch(route)
        return not route.aborted

    def goto(self, url: str, wait_until: str, timeout: int) -> FakeResponse:
        self.goto_calls.append((url, wait_until, timeout))
        if self.error is not None:
            raise self.error
        if not self._guarded(FakeRequest("GET", url, navigation=True)):
            raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT")
        self.url = url
        if self.redirect_to is not None:
            if not self._guarded(FakeRequest("GET", self.redirect_to, navigation=True)):
                raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT")
            self.url = self.redirect_to
        for method, resource_url, status in self.pending_responses:
            if self._guarded(FakeRequest(method, resource_url)):
                self.emit("response", FakeObservedResponse(method, resource_url, status))
        for method, failed_url in self.pending_failures:
            self.emit(
                "requestfailed",
                FakeRequest(method, failed_url),
            )
        return FakeResponse(self.status)

    def click(self, selector: str, timeout: int) -> None:
        self.click_calls.append((selector, timeout))
        if self.click_error is not None:
            raise self.click_error
        if self.click_navigates_to is not None:
            if not self._guarded(
                FakeRequest("GET", self.click_navigates_to, navigation=True)
            ):
                raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT")
            self.url = self.click_navigates_to

    def fill(self, selector: str, value: str, timeout: int) -> None:
        self.fill_calls.append((selector, value, timeout))
        if self.fill_error is not None:
            raise self.fill_error

    def evaluate(self, script: str, arg: object = None) -> object:
        self.evaluate_calls.append(script)
        if self.evaluate_error is not None:
            raise self.evaluate_error
        if self.evaluate_result is not None:
            return self.evaluate_result
        if script == JS_SUMMARY_SCRIPT:
            return js_summary()
        return dom_summary()

    def locator(self, selector: str) -> "FakeLocator":
        self.locators.append(selector)
        return FakeLocator(self)

    def expect_navigation(self, wait_until: str, timeout: int) -> "FakeNavigation":
        self.navigation_waits.append((wait_until, timeout))
        return FakeNavigation(self)


class FakeLocator:
    def __init__(self, page: FakePage) -> None:
        self.page = page

    @property
    def first(self) -> "FakeLocator":
        return self

    def evaluate(self, script: str, *, timeout: int | None = None) -> object:
        if "tagName" in script:
            return self.page.tag_name
        return None


class FakeNavigation:
    def __init__(self, page: FakePage) -> None:
        self.page = page

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> bool:
        if exc is not None:
            return False
        if self.page.submit_navigates_to is not None:
            target = self.page.submit_navigates_to
            if not self.page._guarded(FakeRequest("GET", target, navigation=True)):
                raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT")
            self.page.url = target
            return False
        if self.page.submit_times_out:
            raise FakeTimeoutError("no navigation")
        return False


class FakeContext:
    def __init__(self) -> None:
        self.closed = False
        self.pages: list[FakePage] = []
        self.routes: list[tuple[str, object]] = []

    def route(self, pattern: str, handler: object) -> None:
        self.routes.append((pattern, handler))

    def dispatch(self, route: FakeRoute) -> None:
        for _, handler in self.routes:
            handler(route)  # type: ignore[operator]

    def new_page(self) -> FakePage:
        page = FakePage(self)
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


def request(
    program: str = "program-1",
    account: str = "account-1",
    egress: tuple[EgressEntry, ...] = DEFAULT_EGRESS,
) -> SessionRequest:
    return SessionRequest(
        program_id=program,
        test_account_id=account,
        scope_hash=SCOPE_HASH,
        policy_revision=5,
        profile=PROFILE,
        egress=egress,
    )


def session(session_id: str | None = None) -> Session:
    return Session(
        session_id=session_id or str(uuid.uuid4()),
        request=request(),
        created_at=NOW,
    )


def dom_summary(**overrides: object) -> dict[str, object]:
    summary: dict[str, object] = {
        "elements": 3,
        "forms": [],
        "controls": [],
        "counts": {
            "forms": 0,
            "inputs": 0,
            "buttons": 0,
            "links": 0,
            "selects": 0,
            "textareas": 0,
            "scripts": 0,
            "iframes": 0,
        },
        "truncated": False,
    }
    summary.update(overrides)
    return summary


def inspected_snapshot() -> DOMSnapshot:
    return DOMSnapshot(
        url="https://app.example.test/",
        elements=3,
        counts=DOMCounts(0, 0, 0, 0, 0, 0, 0, 0),
        forms=(),
        controls=(),
        truncated=False,
    )


def js_summary(**overrides: object) -> dict[str, object]:
    summary: dict[str, object] = {
        "local_keys": [],
        "local_total": 0,
        "session_keys": [],
        "session_total": 0,
        "scripts": [],
        "script_total": 0,
        "inline_handler_elements": 0,
        "scanned_elements": 0,
        "element_total": 0,
    }
    summary.update(overrides)
    return summary


def inspected_javascript() -> JavaScriptSnapshot:
    return JavaScriptSnapshot(
        url="https://app.example.test/",
        issues=(),
        issue_count=0,
        storage=JSStorage((), (), False),
        scripts=(),
        inline_handler_elements=0,
        truncated=False,
    )


class BuildDriverTests(unittest.TestCase):
    def test_default_unavailable_driver_fails_closed(self) -> None:
        driver = build_driver("unavailable")
        self.assertIsInstance(driver, UnavailableDriver)
        self.assertFalse(driver.available())
        with self.assertRaises(DriverUnavailable):
            driver.open(session())
        with self.assertRaises(DriverUnavailable):
            driver.inspect(str(uuid.uuid4()))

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

    def test_actions_require_a_tracked_context_and_a_valid_outcome(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime)
        current = session()
        driver.open(current)
        action = Action(kind="click", selector="#login")
        outcome = driver.act(current.session_id, action)
        self.assertEqual(
            outcome, ActionOutcome(url="https://app.example.test/", navigated=False)
        )
        self.assertEqual(runtime.actions, [(current.session_id, action)])

        runtime.action_result = ActionOutcome(url="about:blank", navigated=False)
        with self.assertRaises(DriverUnavailable):
            driver.act(current.session_id, action)

        runtime.action_result = ActionOutcome(
            url="https://app.example.test/",
            navigated=False,
            requests=(ObservedRequest(
                method="GET", url="https://app.example.test/", status=200,
                redirect=False,
            ),) * (MAX_OBSERVATIONS + 1),
        )
        with self.assertRaises(DriverUnavailable):
            driver.act(current.session_id, action)

        with self.assertRaises(DriverUnavailable):
            driver.act("unknown", action)
        driver.close(current.session_id)
        with self.assertRaises(DriverUnavailable):
            driver.act(current.session_id, action)
        driver.shutdown()
        with self.assertRaises(DriverUnavailable):
            driver.act(current.session_id, action)

    def test_inspect_requires_a_tracked_context_and_a_valid_snapshot(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime)
        current = session()
        driver.open(current)
        snapshot = driver.inspect(current.session_id)
        self.assertEqual(snapshot.url, "https://app.example.test/")
        self.assertEqual(runtime.inspections, [current.session_id])

        runtime.inspect_result = DOMSnapshot(
            url="about:blank",
            elements=0,
            counts=DOMCounts(0, 0, 0, 0, 0, 0, 0, 0),
            forms=(),
            controls=(),
            truncated=False,
        )
        with self.assertRaises(DriverUnavailable):
            driver.inspect(current.session_id)

        with self.assertRaises(DriverUnavailable):
            driver.inspect("unknown")
        driver.close(current.session_id)
        with self.assertRaises(DriverUnavailable):
            driver.inspect(current.session_id)
        driver.shutdown()
        with self.assertRaises(DriverUnavailable):
            driver.inspect(current.session_id)

    def test_javascript_inspect_requires_a_tracked_context_and_a_valid_snapshot(self) -> None:
        runtime = FakeRuntime()
        driver = self.driver(runtime)
        current = session()
        driver.open(current)
        snapshot = driver.inspect_javascript(current.session_id)
        self.assertEqual(snapshot.url, "https://app.example.test/")
        self.assertEqual(runtime.javascript_inspections, [current.session_id])

        runtime.javascript_result = JavaScriptSnapshot(
            url="about:blank",
            issues=(),
            issue_count=0,
            storage=JSStorage((), (), False),
            scripts=(),
            inline_handler_elements=0,
            truncated=False,
        )
        with self.assertRaises(DriverUnavailable):
            driver.inspect_javascript(current.session_id)

        with self.assertRaises(DriverUnavailable):
            driver.inspect_javascript("unknown")
        driver.close(current.session_id)
        with self.assertRaises(DriverUnavailable):
            driver.inspect_javascript(current.session_id)
        driver.shutdown()
        with self.assertRaises(DriverUnavailable):
            driver.inspect_javascript(current.session_id)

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
                egress=DEFAULT_EGRESS,
            ),
            created_at=NOW,
        )
        runtime.new_context(current)
        options = browser.options[0]
        self.assertEqual(options["user_agent"], "HeimdallTest/1.0")
        self.assertNotIn("extra_http_headers", options)
        runtime.stop()

    def test_navigation_returns_secret_free_observations(self) -> None:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        current = session()
        runtime.new_context(current)
        page = browser.contexts[0].pages[0]
        page.pending_responses = [
            ("GET", "https://app.example.test/login", 302),
            ("GET", "https://app.example.test/dashboard", 200),
            ("GET", "https://cdn.example.test/app.js", 200),
        ]
        navigation = runtime.navigate(current.session_id, "https://app.example.test/login")
        self.assertEqual(navigation.url, "https://app.example.test/login")
        self.assertFalse(navigation.truncated)
        self.assertEqual(len(navigation.requests), 3)
        self.assertTrue(navigation.requests[0].redirect)
        self.assertFalse(navigation.requests[1].redirect)
        self.assertEqual(navigation.requests[2].url, "https://cdn.example.test/app.js")
        serialized = str(navigation.to_dict()).lower()
        for forbidden in ("cookie", "authorization", "set-cookie", "body"):
            self.assertNotIn(forbidden, serialized)
        runtime.stop()

    def test_new_context_installs_the_egress_guard(self) -> None:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        runtime.new_context(session())
        context = browser.contexts[0]
        self.assertEqual([pattern for pattern, _ in context.routes], ["**/*"])
        self.assertEqual(CONTEXT_OPTIONS["service_workers"], "block")
        runtime.stop()

    def test_out_of_scope_subresources_are_blocked_and_observed(self) -> None:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        egress = (
            EgressEntry(
                effect="include", kind="domain", value="app.example.test", ports=(443,)
            ),
        )
        current = session()
        runtime.new_context(Session(
            session_id=current.session_id,
            request=request(egress=egress),
            created_at=NOW,
        ))
        page = browser.contexts[0].pages[0]
        page.pending_responses = [
            ("GET", "https://app.example.test/app.js", 200),
            ("GET", "https://cdn.example.test/app.js", 200),
            ("POST", "https://collector.example.test/hit", 204),
        ]
        navigation = runtime.navigate(current.session_id, "https://app.example.test/")
        self.assertEqual(navigation.url, "https://app.example.test/")
        observed = [(item.url, item.blocked) for item in navigation.requests]
        self.assertIn(("https://app.example.test/app.js", False), observed)
        self.assertIn(("https://cdn.example.test/app.js", True), observed)
        self.assertIn(("https://collector.example.test/hit", True), observed)
        blocked = [item for item in navigation.requests if item.blocked]
        self.assertEqual(len(blocked), 2)
        self.assertTrue(all(item.status == 0 and not item.redirect for item in blocked))
        runtime.stop()

    def test_navigation_outside_egress_is_refused_before_any_request(self) -> None:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        current = session()
        runtime.new_context(current)
        page = browser.contexts[0].pages[0]
        with self.assertRaises(NavigationBlocked):
            runtime.navigate(current.session_id, "https://evil.example.test/")
        self.assertEqual(page.goto_calls, [])
        runtime.stop()

    def test_redirect_out_of_scope_is_blocked_and_fails_closed(self) -> None:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        egress = (
            EgressEntry(
                effect="include", kind="domain", value="app.example.test", ports=(443,)
            ),
        )
        current = session()
        runtime.new_context(Session(
            session_id=current.session_id,
            request=request(egress=egress),
            created_at=NOW,
        ))
        page = browser.contexts[0].pages[0]
        page.redirect_to = "https://evil.example.test/login"
        with self.assertRaises(NavigationBlocked):
            runtime.navigate(current.session_id, "https://app.example.test/")
        runtime.stop()

    def runtime_with_session(
        self, egress: tuple[EgressEntry, ...] = DEFAULT_EGRESS
    ) -> tuple[ChromiumRuntime, FakePage, Session]:
        runtime = ChromiumRuntime()
        browser = FakeBrowser()
        runtime._browser = browser  # type: ignore[assignment]
        current = Session(
            session_id=str(uuid.uuid4()),
            request=request(egress=egress),
            created_at=NOW,
        )
        runtime.new_context(current)
        page = browser.contexts[0].pages[0]
        page.url = "https://app.example.test/"
        return runtime, page, current

    def test_click_reports_navigation_and_a_secret_free_outcome(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.click_navigates_to = "https://app.example.test/dashboard?token=abc"
        outcome = runtime.act(
            current.session_id, Action(kind="click", selector="#login")
        )
        self.assertEqual(page.click_calls, [("#login", ACTION_TIMEOUT_MS)])
        self.assertEqual(outcome.url, "https://app.example.test/dashboard")
        self.assertTrue(outcome.navigated)
        serialized = json.dumps(outcome.to_dict()).lower()
        for forbidden in ("#login", "cookie", "authorization", "set-cookie", "token=abc"):
            self.assertNotIn(forbidden, serialized)
        runtime.stop()

    def test_fill_never_returns_the_value_or_selector(self) -> None:
        runtime, page, current = self.runtime_with_session()
        outcome = runtime.act(
            current.session_id,
            Action(kind="fill", selector="#password", value="s3cret-marker"),
        )
        self.assertEqual(
            page.fill_calls, [("#password", "s3cret-marker", ACTION_TIMEOUT_MS)]
        )
        self.assertFalse(outcome.navigated)
        serialized = json.dumps(outcome.to_dict())
        self.assertNotIn("s3cret-marker", serialized)
        self.assertNotIn("#password", serialized)
        runtime.stop()

    def test_submit_navigates_through_the_form(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.submit_navigates_to = "https://app.example.test/done"
        outcome = runtime.act(
            current.session_id, Action(kind="submit", selector="form#login")
        )
        self.assertEqual(page.locators, ["form#login"])
        self.assertEqual(
            page.navigation_waits,
            [("domcontentloaded", ACTION_NAVIGATION_TIMEOUT_MS)],
        )
        self.assertTrue(outcome.navigated)
        self.assertEqual(outcome.url, "https://app.example.test/done")
        runtime.stop()

    def test_submit_without_navigation_still_succeeds(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.submit_times_out = True
        outcome = runtime.act(
            current.session_id, Action(kind="submit", selector="form#login")
        )
        self.assertFalse(outcome.navigated)
        runtime.stop()

    def test_submit_requires_a_form_element(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.tag_name = "DIV"
        with self.assertRaises(ActionFailed):
            runtime.act(
                current.session_id, Action(kind="submit", selector="div#not-a-form")
            )
        runtime.stop()

    def test_actions_require_an_in_scope_page(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.url = "https://evil.example.test/"
        with self.assertRaises(NavigationBlocked):
            runtime.act(current.session_id, Action(kind="click", selector="#login"))
        self.assertEqual(page.click_calls, [])
        runtime.stop()

    def test_actions_before_navigation_fail_without_escaping(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.url = "about:blank"
        with self.assertRaises(ActionFailed):
            runtime.act(current.session_id, Action(kind="click", selector="#login"))
        self.assertEqual(page.click_calls, [])
        runtime.stop()

    def test_action_navigation_outside_scope_is_blocked(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.click_navigates_to = "https://evil.example.test/login"
        with self.assertRaises(NavigationBlocked):
            runtime.act(current.session_id, Action(kind="click", selector="#login"))
        runtime.stop()

    def test_action_errors_are_generic(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.click_error = RuntimeError("selector #secret exploded")
        with self.assertRaises(ActionFailed) as captured:
            runtime.act(current.session_id, Action(kind="click", selector="#secret"))
        self.assertNotIn("#secret", str(captured.exception))
        runtime.stop()

    def test_inspect_returns_a_secret_free_snapshot(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.url = "https://app.example.test/dashboard?token=page-secret#fragment"
        page.evaluate_result = dom_summary(
            elements=7,
            forms=[
                {
                    "action": "/login?token=action-secret",
                    "method": "POST",
                    "fields": [
                        {
                            "name": "username",
                            "type": "text",
                            "required": True,
                            "disabled": False,
                            "autocomplete": "username",
                            "value": "value-secret",
                        }
                    ],
                }
            ],
            controls=[
                {"tag": "a", "type": "", "name": "", "url": "/help?token=link-secret"}
            ],
            counts={
                "forms": 1,
                "inputs": 1,
                "buttons": 0,
                "links": 1,
                "selects": 0,
                "textareas": 0,
                "scripts": 2,
                "iframes": 0,
            },
        )
        snapshot = runtime.inspect(current.session_id)
        self.assertEqual(snapshot.url, "https://app.example.test/dashboard")
        self.assertEqual(snapshot.elements, 7)
        self.assertEqual(snapshot.forms[0].action, "https://app.example.test/login")
        self.assertEqual(snapshot.forms[0].method, "post")
        self.assertEqual(snapshot.controls[0].url, "https://app.example.test/help")
        self.assertEqual(page.evaluate_calls, [DOM_SUMMARY_SCRIPT])
        serialized = json.dumps(snapshot.to_dict())
        for forbidden in (
            "value-secret",
            "action-secret",
            "link-secret",
            "page-secret",
            "fragment",
        ):
            self.assertNotIn(forbidden, serialized)
        runtime.stop()

    def test_inspect_requires_an_authorized_page(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.url = "about:blank"
        with self.assertRaises(InspectionFailed):
            runtime.inspect(current.session_id)
        self.assertEqual(page.evaluate_calls, [])

        page.url = "https://evil.example.test/"
        with self.assertRaises(NavigationBlocked):
            runtime.inspect(current.session_id)
        self.assertEqual(page.evaluate_calls, [])
        runtime.stop()

    def test_inspect_errors_are_generic(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.evaluate_error = RuntimeError("selector #secret exploded")
        with self.assertRaises(InspectionFailed) as captured:
            runtime.inspect(current.session_id)
        self.assertNotIn("#secret", str(captured.exception))
        runtime.stop()

    def test_inspect_requires_a_started_context(self) -> None:
        with self.assertRaises(DriverUnavailable):
            ChromiumRuntime().inspect(str(uuid.uuid4()))

    def test_javascript_inspect_returns_a_secret_free_snapshot(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.url = "https://app.example.test/dashboard?token=page-secret#frag"
        page.evaluate_result = js_summary(
            local_keys=["theme", "session_id"],
            local_total=2,
            session_keys=["csrf"],
            session_total=1,
            scripts=[
                {"src": "/app.js?token=script-secret", "type": "module", "inline": False},
            ],
            script_total=1,
            inline_handler_elements=2,
            scanned_elements=10,
            element_total=10,
        )
        observer = runtime._javascript[current.session_id]
        observer.on_page_error(
            SimpleNamespace(
                name="TypeError",
                message="message-secret",
                stack="TypeError: message-secret\n    at https://app.example.test/app.js:9:3",
            )
        )
        observer.on_console(
            SimpleNamespace(
                type="error",
                text="console-secret",
                location={
                    "url": "https://app.example.test/app.js?token=console-query#x",
                    "lineNumber": 5,
                    "columnNumber": 1,
                },
            )
        )
        snapshot = runtime.inspect_javascript(current.session_id)
        self.assertEqual(snapshot.url, "https://app.example.test/dashboard")
        self.assertEqual(snapshot.storage.local_keys, ("theme", "session_id"))
        self.assertEqual(snapshot.storage.session_keys, ("csrf",))
        self.assertEqual(snapshot.scripts[0].src, "https://app.example.test/app.js")
        self.assertEqual(snapshot.scripts[0].type, "module")
        self.assertEqual(snapshot.inline_handler_elements, 2)
        self.assertEqual(snapshot.issue_count, 2)
        self.assertEqual(len(snapshot.issues), 2)
        self.assertEqual(snapshot.issues[0].source, "https://app.example.test/app.js")
        self.assertEqual(snapshot.issues[1].source, "https://app.example.test/app.js")
        serialized = json.dumps(snapshot.to_dict())
        for forbidden in (
            "message-secret",
            "console-secret",
            "script-secret",
            "page-secret",
            "console-query",
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertNotIn("value", serialized.lower())
        runtime.stop()

    def test_javascript_inspect_requires_an_authorized_page(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.url = "about:blank"
        with self.assertRaises(InspectionFailed):
            runtime.inspect_javascript(current.session_id)
        self.assertEqual(page.evaluate_calls, [])

        page.url = "https://evil.example.test/"
        with self.assertRaises(NavigationBlocked):
            runtime.inspect_javascript(current.session_id)
        self.assertEqual(page.evaluate_calls, [])
        runtime.stop()

    def test_javascript_inspect_errors_are_generic(self) -> None:
        runtime, page, current = self.runtime_with_session()
        page.evaluate_error = RuntimeError("token=secret exploded")
        with self.assertRaises(InspectionFailed) as captured:
            runtime.inspect_javascript(current.session_id)
        self.assertNotIn("secret", str(captured.exception))
        runtime.stop()

    def test_javascript_inspect_requires_a_started_context(self) -> None:
        with self.assertRaises(DriverUnavailable):
            ChromiumRuntime().inspect_javascript(str(uuid.uuid4()))

    def test_action_requires_a_started_context(self) -> None:
        with self.assertRaises(DriverUnavailable):
            ChromiumRuntime().act(
                str(uuid.uuid4()), Action(kind="click", selector="#login")
            )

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
