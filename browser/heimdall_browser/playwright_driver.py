"""Opt-in Playwright/Chromium driver with isolated browser contexts.

The worker stays fail-closed by default: this driver is only selected when the
operator passes ``--driver playwright``. Playwright is imported lazily, so the
default worker and the whole test suite keep running with the standard library
only.

The Playwright sync API is thread-affine, while the worker serves requests from
many threads. Every Playwright object is therefore created and used on one
dedicated owner thread; other threads submit calls through a serial executor.

Contexts are isolated per session: each session gets a fresh browser context,
never a shared page, and options are fixed here instead of being accepted from
the network. Cookies and storage state stay in that context and are never part
of session metadata.
"""

from __future__ import annotations

import queue
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, Protocol, Set

from .dom import DOM_SUMMARY_SCRIPT, summarize_dom
from .driver import (
    ActionFailed,
    DriverUnavailable,
    InspectionFailed,
    NavigationBlocked,
)
from .egress import EgressPolicy
from .javascript import (
    JS_SUMMARY_SCRIPT,
    JavaScriptObserver,
    summarize_javascript,
)
from .network import NetworkObserver, sanitize_url
from .protocol import (
    MAX_OBSERVATIONS,
    Action,
    ActionOutcome,
    DOMSnapshot,
    JavaScriptSnapshot,
    Navigation,
    Session,
    ValidationError,
    validate_navigation_url,
)

MIN_CONTEXTS = 1
MAX_CONTEXTS = 32
DEFAULT_MAX_CONTEXTS = 8
START_TIMEOUT_SECONDS = 30.0
OPERATION_TIMEOUT_SECONDS = 15.0
NAVIGATION_TIMEOUT_MS = 15_000
ACTION_TIMEOUT_MS = 5_000
ACTION_NAVIGATION_TIMEOUT_MS = 2_000
STOP_TIMEOUT_SECONDS = 10.0

# Fixed per-context policy. These options are never read from a request.
CONTEXT_OPTIONS: Dict[str, Any] = {
    "accept_downloads": False,
    "bypass_csp": False,
    "color_scheme": "light",
    "ignore_https_errors": False,
    "java_script_enabled": True,
    "locale": "en-US",
    "permissions": [],
    # Service workers can issue requests that route handlers cannot see, so the
    # egress guard would be bypassable if they were allowed.
    "service_workers": "block",
    "timezone_id": "UTC",
    "viewport": {"width": 1280, "height": 800},
}

# Containment flags only. The OS sandbox is kept enabled: --no-sandbox is never
# passed, even when Chromium fails to start in a constrained environment.
LAUNCH_ARGS = [
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-sync",
    "--metrics-recording-only",
    "--mute-audio",
    "--no-default-browser-check",
    "--no-first-run",
]


def _is_network_url(url: Any) -> bool:
    return isinstance(url, str) and url.lower().startswith(("http://", "https://"))


def _egress_handler(policy: EgressPolicy, observer: NetworkObserver) -> Callable[[Any], None]:
    """Abort any in-browser request outside the authorized program scope.

    Non-network schemes (``data:``, ``blob:``, ``about:``) never leave the
    process, so they are left to Chromium. Requests from service workers are
    excluded separately because route handlers cannot see them.
    """

    def handle(route: Any) -> None:
        request = route.request
        url = getattr(request, "url", "")
        if _is_network_url(url) and not policy.allows(url):
            is_navigation = getattr(request, "is_navigation_request", None)
            top_level = bool(is_navigation()) if callable(is_navigation) else False
            observer.on_blocked(request, top_level=top_level)
            route.abort("blockedbyclient")
            return
        route.continue_()

    return handle


def _submit(page: Any, selector: str) -> bool:
    """Submit one form and report whether it navigated.

    ``requestSubmit`` runs the page's own validation and submit handlers, which
    is closer to a user action than ``form.submit()``. A client-side submission
    may not navigate at all, so the navigation wait is bounded and its timeout is
    treated as a successful action with ``navigated=False``. The timeout type is
    matched by name because importing Playwright here would break the
    standard-library-only worker and test suite.
    """

    form = page.locator(selector).first
    tag = form.evaluate("element => element.tagName", timeout=ACTION_TIMEOUT_MS)
    if not isinstance(tag, str) or tag.upper() != "FORM":
        raise ActionFailed("the submit selector did not resolve to a form")
    try:
        with page.expect_navigation(
            wait_until="domcontentloaded", timeout=ACTION_NAVIGATION_TIMEOUT_MS
        ):
            form.evaluate(
                "form => form.requestSubmit()", timeout=ACTION_TIMEOUT_MS
            )
    except Exception as exc:
        if type(exc).__name__ != "TimeoutError":
            raise
        return False
    return True


class BrowserRuntime(Protocol):
    """The small surface the driver needs from a real browser runtime."""

    def start(self) -> None:
        ...

    def new_context(self, session: Session) -> None:
        ...

    def navigate(self, session_id: str, url: str) -> Navigation:
        ...

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        ...

    def inspect(self, session_id: str) -> DOMSnapshot:
        ...

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        ...

    def close_context(self, session_id: str) -> None:
        ...

    def stop(self) -> None:
        ...


class ChromiumRuntime:
    """Real Playwright runtime. Imports Playwright only when started."""

    name = "playwright"

    def __init__(self, headless: bool = True) -> None:
        self._headless = headless
        self._playwright: Any = None
        self._browser: Any = None
        self._contexts: Dict[str, Any] = {}
        self._pages: Dict[str, Any] = {}
        self._observers: Dict[str, NetworkObserver] = {}
        self._policies: Dict[str, EgressPolicy] = {}
        self._javascript: Dict[str, JavaScriptObserver] = {}

    def start(self) -> None:
        if self._browser is not None:
            return
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:  # pragma: no cover - depends on install
            raise DriverUnavailable(
                "Playwright is not installed in the browser worker environment"
            ) from exc
        manager = sync_playwright()
        try:
            playwright = manager.start()
            browser = playwright.chromium.launch(
                headless=self._headless, args=list(LAUNCH_ARGS)
            )
        except Exception as exc:  # pragma: no cover - depends on install
            try:
                manager.stop()
            except Exception:
                pass
            raise DriverUnavailable("Chromium could not be launched") from exc
        self._playwright = playwright
        self._browser = browser

    def new_context(self, session: Session) -> None:
        if self._browser is None:
            raise DriverUnavailable("the browser runtime is not started")
        if session.session_id in self._contexts:
            raise DriverUnavailable("a browser context already exists for this session")
        profile = session.request.profile
        options = dict(CONTEXT_OPTIONS)
        options["user_agent"] = profile.user_agent
        if profile.headers:
            options["extra_http_headers"] = profile.header_dict()
        context = self._browser.new_context(**options)
        try:
            observer = NetworkObserver()
            javascript = JavaScriptObserver()
            policy = EgressPolicy(session.request.egress)
            context.route("**/*", _egress_handler(policy, observer))
            page = context.new_page()
            page.on("response", observer.on_response)
            page.on("requestfailed", observer.on_request_failed)
            page.on("pageerror", javascript.on_page_error)
            page.on("console", javascript.on_console)
        except Exception:
            try:
                context.close()
            except Exception:
                pass
            raise
        self._contexts[session.session_id] = context
        self._pages[session.session_id] = page
        self._observers[session.session_id] = observer
        self._policies[session.session_id] = policy
        self._javascript[session.session_id] = javascript

    def navigate(self, session_id: str, url: str) -> Navigation:
        page = self._pages.get(session_id)
        if page is None:
            raise DriverUnavailable("no browser page exists for this session")
        observer = self._observers.get(session_id)
        policy = self._policies.get(session_id)
        if policy is not None and not policy.allows(url):
            raise NavigationBlocked(
                "the navigation target is outside the authorized egress scope"
            )
        if observer is not None:
            observer.reset()
        try:
            response = page.goto(
                url, wait_until="domcontentloaded", timeout=NAVIGATION_TIMEOUT_MS
            )
        except Exception as exc:
            if observer is not None and observer.blocked_top_level():
                raise NavigationBlocked(
                    "the navigation was blocked by the egress policy"
                ) from exc
            raise
        final_url = str(page.url)
        if policy is not None and not policy.allows(final_url):
            raise NavigationBlocked(
                "the navigation finished outside the authorized egress scope"
            )
        status = int(response.status) if response is not None else 0
        requests, truncated = observer.snapshot() if observer is not None else ((), False)
        return Navigation(
            url=final_url,
            status=status,
            requests=requests,
            truncated=truncated,
        )

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        page = self._pages.get(session_id)
        if page is None:
            raise DriverUnavailable("no browser page exists for this session")
        observer = self._observers.get(session_id)
        policy = self._policies.get(session_id)
        if str(page.url) == "about:blank":
            raise ActionFailed(
                "the session has not navigated to an authorized page yet"
            )
        if policy is not None and not policy.allows(str(page.url)):
            raise NavigationBlocked(
                "the current page is outside the authorized egress scope"
            )
        if observer is not None:
            observer.reset()
        navigated = False
        try:
            before = str(page.url)
            if action.kind == "click":
                page.click(action.selector, timeout=ACTION_TIMEOUT_MS)
                navigated = str(page.url) != before
            elif action.kind == "fill":
                page.fill(action.selector, action.value, timeout=ACTION_TIMEOUT_MS)
                navigated = str(page.url) != before
            else:
                navigated = _submit(page, action.selector)
        except NavigationBlocked:
            raise
        except Exception as exc:
            if observer is not None and observer.blocked_top_level():
                raise NavigationBlocked(
                    "the action was blocked by the egress policy"
                ) from exc
            raise ActionFailed("the browser could not complete the action") from exc
        if observer is not None and observer.blocked_top_level():
            raise NavigationBlocked("the action was blocked by the egress policy")
        final_url = str(page.url)
        if policy is not None and not policy.allows(final_url):
            raise NavigationBlocked(
                "the action finished outside the authorized egress scope"
            )
        reported_url = sanitize_url(final_url)
        if reported_url is None:
            raise ActionFailed("the action finished on an unsupported URL")
        requests, truncated = observer.snapshot() if observer is not None else ((), False)
        return ActionOutcome(
            url=reported_url,
            navigated=navigated,
            requests=requests,
            truncated=truncated,
        )

    def inspect(self, session_id: str) -> DOMSnapshot:
        page = self._pages.get(session_id)
        if page is None:
            raise DriverUnavailable("no browser page exists for this session")
        policy = self._policies.get(session_id)
        page_url = str(page.url)
        if page_url == "about:blank":
            raise InspectionFailed(
                "the session has not navigated to an authorized page yet"
            )
        if policy is not None and not policy.allows(page_url):
            raise NavigationBlocked(
                "the current page is outside the authorized egress scope"
            )
        try:
            summary = page.evaluate(DOM_SUMMARY_SCRIPT)
            snapshot = summarize_dom(summary, page_url)
        except (InspectionFailed, NavigationBlocked):
            raise
        except Exception as exc:
            raise InspectionFailed("the browser could not inspect the page") from exc
        final_url = str(page.url)
        if policy is not None and not policy.allows(final_url):
            raise NavigationBlocked(
                "the page finished outside the authorized egress scope"
            )
        return snapshot

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        page = self._pages.get(session_id)
        if page is None:
            raise DriverUnavailable("no browser page exists for this session")
        javascript = self._javascript.get(session_id)
        if javascript is None:
            raise DriverUnavailable("no JavaScript observer exists for this session")
        policy = self._policies.get(session_id)
        page_url = str(page.url)
        if page_url == "about:blank":
            raise InspectionFailed(
                "the session has not navigated to an authorized page yet"
            )
        if policy is not None and not policy.allows(page_url):
            raise NavigationBlocked(
                "the current page is outside the authorized egress scope"
            )
        try:
            summary = page.evaluate(JS_SUMMARY_SCRIPT)
            issues, issue_count, issues_truncated = javascript.snapshot()
            snapshot = summarize_javascript(
                summary, issues, issue_count, issues_truncated, page_url
            )
        except (InspectionFailed, NavigationBlocked):
            raise
        except Exception as exc:
            raise InspectionFailed(
                "the browser could not inspect JavaScript state"
            ) from exc
        final_url = str(page.url)
        if policy is not None and not policy.allows(final_url):
            raise NavigationBlocked(
                "the page finished outside the authorized egress scope"
            )
        return snapshot

    def close_context(self, session_id: str) -> None:
        context = self._contexts.get(session_id)
        if context is None:
            return
        context.close()
        self._contexts.pop(session_id, None)
        self._pages.pop(session_id, None)
        self._observers.pop(session_id, None)
        self._policies.pop(session_id, None)
        self._javascript.pop(session_id, None)

    def stop(self) -> None:
        for session_id in list(self._contexts):
            try:
                self.close_context(session_id)
            except Exception:
                pass
        self._pages.clear()
        self._observers.clear()
        self._policies.clear()
        self._javascript.clear()
        browser, playwright = self._browser, self._playwright
        self._browser = None
        self._playwright = None
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        if playwright is not None:
            try:
                playwright.stop()
            except Exception:
                pass


@dataclass
class _Task:
    function: Callable[..., Any]
    args: tuple[Any, ...]
    event: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: Optional[BaseException] = None


class OwnerThread:
    """Serial executor that owns every thread-affine runtime call."""

    def __init__(self) -> None:
        self._tasks: "queue.Queue[Optional[_Task]]" = queue.Queue()
        self._thread = threading.Thread(
            target=self._run, name="playwright-owner", daemon=True
        )
        self._thread.start()

    def _run(self) -> None:
        while True:
            task = self._tasks.get()
            if task is None:
                return
            try:
                task.result = task.function(*task.args)
            except BaseException as exc:  # noqa: BLE001 - re-raised in the caller
                task.error = exc
            finally:
                task.event.set()

    def call(self, function: Callable[..., Any], *args: Any, timeout: float) -> Any:
        task = _Task(function=function, args=args)
        self._tasks.put(task)
        if not task.event.wait(timeout):
            raise DriverUnavailable("the browser owner thread did not answer in time")
        if task.error is not None:
            raise task.error
        return task.result

    def stop(self, timeout: float = STOP_TIMEOUT_SECONDS) -> None:
        self._tasks.put(None)
        self._thread.join(timeout=timeout)


class PlaywrightDriver:
    """Driver that creates one isolated Chromium context per session."""

    name = "playwright"
    browser = "chromium"

    def __init__(
        self,
        headless: bool = True,
        max_contexts: int = DEFAULT_MAX_CONTEXTS,
        runtime_factory: Optional[Callable[[], BrowserRuntime]] = None,
        operation_timeout: float = OPERATION_TIMEOUT_SECONDS,
        start_timeout: float = START_TIMEOUT_SECONDS,
    ) -> None:
        if not MIN_CONTEXTS <= max_contexts <= MAX_CONTEXTS:
            raise ValueError(
                f"max_contexts must be between {MIN_CONTEXTS} and {MAX_CONTEXTS}"
            )
        if operation_timeout <= 0 or start_timeout <= 0:
            raise ValueError("browser driver timeouts must be positive")
        self._max_contexts = max_contexts
        self._operation_timeout = operation_timeout
        self._start_timeout = start_timeout
        self._factory = runtime_factory or (lambda: ChromiumRuntime(headless=headless))
        self._executor = OwnerThread()
        self._lock = threading.Lock()
        self._runtime: Optional[BrowserRuntime] = None
        self._contexts: Set[str] = set()
        self._failure: Optional[str] = None
        self._closed = False

    def available(self) -> bool:
        try:
            self._ensure_started()
            return True
        except DriverUnavailable:
            return False

    def _ensure_started(self) -> BrowserRuntime:
        with self._lock:
            if self._closed:
                raise DriverUnavailable("the browser driver is shut down")
            if self._runtime is not None:
                return self._runtime
            if self._failure is not None:
                raise DriverUnavailable(self._failure)
            runtime = self._factory()
            try:
                self._executor.call(runtime.start, timeout=self._start_timeout)
            except DriverUnavailable as exc:
                self._stop_failed_runtime(runtime)
                self._failure = str(exc) or "the browser driver is unavailable"
                raise DriverUnavailable(self._failure) from exc
            except Exception as exc:
                self._stop_failed_runtime(runtime)
                self._failure = "the browser driver could not start"
                raise DriverUnavailable(self._failure) from exc
            self._runtime = runtime
            return runtime

    def _stop_failed_runtime(self, runtime: BrowserRuntime) -> None:
        """Best-effort cleanup after a failed start on the owner thread."""

        try:
            self._executor.call(runtime.stop, timeout=STOP_TIMEOUT_SECONDS)
        except BaseException:
            pass

    def open(self, session: Session) -> None:
        runtime = self._ensure_started()
        with self._lock:
            if session.session_id in self._contexts:
                raise DriverUnavailable("a browser context already exists for this session")
            if len(self._contexts) >= self._max_contexts:
                raise DriverUnavailable("the browser context limit was reached")
            self._contexts.add(session.session_id)
        try:
            self._executor.call(
                runtime.new_context, session, timeout=self._operation_timeout
            )
        except BaseException:
            with self._lock:
                self._contexts.discard(session.session_id)
            raise

    def navigate(self, session_id: str, url: str) -> Navigation:
        with self._lock:
            if self._closed:
                raise DriverUnavailable("the browser driver is shut down")
            if session_id not in self._contexts:
                raise DriverUnavailable("the session has no browser context")
            runtime = self._runtime
            if runtime is None:
                raise DriverUnavailable("the browser runtime is not started")
        navigation = self._executor.call(
            runtime.navigate,
            session_id,
            url,
            timeout=self._operation_timeout + 5.0,
        )
        try:
            validate_navigation_url(navigation.url)
        except ValidationError as exc:
            raise DriverUnavailable(
                "the browser finished on an unsupported URL scheme"
            ) from exc
        if not 0 <= navigation.status <= 599:
            raise DriverUnavailable("the browser returned an invalid status code")
        return navigation

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        with self._lock:
            if self._closed:
                raise DriverUnavailable("the browser driver is shut down")
            if session_id not in self._contexts:
                raise DriverUnavailable("the session has no browser context")
            runtime = self._runtime
            if runtime is None:
                raise DriverUnavailable("the browser runtime is not started")
        outcome = self._executor.call(
            runtime.act,
            session_id,
            action,
            timeout=self._operation_timeout + 5.0,
        )
        try:
            validate_navigation_url(outcome.url)
        except ValidationError as exc:
            raise DriverUnavailable(
                "the browser finished on an unsupported URL scheme"
            ) from exc
        if len(outcome.requests) > MAX_OBSERVATIONS:
            raise DriverUnavailable("the browser returned too many observations")
        return outcome

    def inspect(self, session_id: str) -> DOMSnapshot:
        with self._lock:
            if self._closed:
                raise DriverUnavailable("the browser driver is shut down")
            if session_id not in self._contexts:
                raise DriverUnavailable("the session has no browser context")
            runtime = self._runtime
            if runtime is None:
                raise DriverUnavailable("the browser runtime is not started")
        snapshot = self._executor.call(
            runtime.inspect,
            session_id,
            timeout=self._operation_timeout,
        )
        try:
            validate_navigation_url(snapshot.url)
        except ValidationError as exc:
            raise DriverUnavailable(
                "the browser inspected an unsupported URL scheme"
            ) from exc
        return snapshot

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        with self._lock:
            if self._closed:
                raise DriverUnavailable("the browser driver is shut down")
            if session_id not in self._contexts:
                raise DriverUnavailable("the session has no browser context")
            runtime = self._runtime
            if runtime is None:
                raise DriverUnavailable("the browser runtime is not started")
        snapshot = self._executor.call(
            runtime.inspect_javascript,
            session_id,
            timeout=self._operation_timeout,
        )
        try:
            validate_navigation_url(snapshot.url)
        except ValidationError as exc:
            raise DriverUnavailable(
                "the browser inspected an unsupported URL scheme"
            ) from exc
        return snapshot

    def close(self, session_id: str) -> None:
        with self._lock:
            if session_id not in self._contexts:
                return
            runtime = self._runtime
        if runtime is None:
            with self._lock:
                self._contexts.discard(session_id)
            return
        try:
            self._executor.call(
                runtime.close_context, session_id, timeout=self._operation_timeout
            )
        except BaseException:
            # Keep the id tracked so the caller can retry the close instead of
            # leaking a live browser context.
            raise
        with self._lock:
            self._contexts.discard(session_id)

    def shutdown(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            runtime = self._runtime
            self._runtime = None
            self._contexts.clear()
        if runtime is not None:
            try:
                self._executor.call(runtime.stop, timeout=STOP_TIMEOUT_SECONDS)
            except BaseException:
                pass
        self._executor.stop()


def build_driver(name: str, headless: bool = True) -> Any:
    """Build the configured driver, rejecting unknown names."""

    if name == "unavailable":
        from .driver import UnavailableDriver

        return UnavailableDriver()
    if name == "playwright":
        return PlaywrightDriver(headless=headless)
    raise ValueError(f"unknown browser driver {name!r}")
