#!/usr/bin/env python3
"""Opt-in smoke test for the real Playwright/Chromium driver.

This script is deliberately outside ``make check``: it needs Playwright, a
downloaded Chromium build, and a real browser process. It starts the worker on a
free loopback port, exercises the authenticated session lifecycle, one real
navigation, and click/fill/submit interactions against a local page, and shuts
the worker down gracefully.

Run from ``browser/`` after installing the optional dependency:

    python3 -m pip install -e '.[playwright]'
    python3 -m playwright install chromium
    python3 scripts/smoke_playwright.py
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

BROWSER_DIR = Path(__file__).resolve().parent.parent
STARTUP_TIMEOUT = 45.0
REQUEST_TIMEOUT = 15.0
SCOPE_HASH = "e" * 64
LOG_SECRET_MARKER = "smoke-query-marker"
SMOKE_FILL_MARKER = "smoke-fill-marker"
SMOKE_USER_AGENT = "HeimdallSmoke/1.0 (+https://github.com/raffaelsilverio/Heimdall)"
SMOKE_HEADER_NAME = "X-Heimdall-Smoke"
SMOKE_HEADER_VALUE = "profile-marker"
OBSERVED_REQUESTS: list[dict[str, Any]] = []
OBSERVED_LOCK = threading.Lock()


class LocalPage(BaseHTTPRequestHandler):
    """Tiny page so navigation can be exercised without external network."""

    def do_GET(self) -> None:  # noqa: N802
        with OBSERVED_LOCK:
            OBSERVED_REQUESTS.append(
                {"path": self.path, "headers": dict(self.headers.items())}
            )
        body = (
            b"<!doctype html><title>heimdall smoke</title>"
            b"<script src=\"https://blocked.example.invalid/app.js\"></script>"
            b"<a id=\"smoke-link\" href=\"/clicked\">click</a>"
            b"<form id=\"smoke-form\" method=\"get\" action=\"/done\">"
            b"<input id=\"smoke-field\" name=\"field\" type=\"text\">"
            b"<button id=\"smoke-submit\" type=\"submit\">Go</button>"
            b"</form>"
            b"<p>ok</p>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def call(
    base: str,
    token: str,
    method: str,
    path: str,
    payload: Optional[dict[str, Any]] = None,
) -> tuple[int, Any]:
    data = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(base + path, data=data, method=method)
    request.add_header("Authorization", "Bearer " + token)
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            body = response.read()
            return response.status, json.loads(body) if body else None
    except urllib.error.HTTPError as exc:
        body = exc.read()
        return exc.code, json.loads(body) if body else None


def wait_for_health(base: str, token: str, deadline: float) -> dict[str, Any]:
    last_error = "no response"
    while time.monotonic() < deadline:
        try:
            status, payload = call(base, token, "GET", "/healthz")
            if status == 200 and isinstance(payload, dict):
                return payload
            last_error = f"status {status}"
        except (urllib.error.URLError, OSError) as exc:
            last_error = str(exc)
        time.sleep(0.25)
    raise RuntimeError(f"the browser worker did not become healthy: {last_error}")


def fail(message: str, log_path: Path) -> int:
    print(f"smoke failed: {message}", file=sys.stderr)
    if log_path.exists():
        print("--- worker log ---", file=sys.stderr)
        print(log_path.read_text(errors="replace")[-4000:], file=sys.stderr)
    return 1


def run_smoke(base: str, token: str, page_url: str, environment: dict[str, str]) -> int:
    with tempfile.TemporaryDirectory(prefix="heimdall-browser-smoke-") as directory:
        log_path = Path(directory) / "worker.log"
        with log_path.open("w", encoding="utf-8") as log:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "heimdall_browser",
                    "--driver",
                    "playwright",
                    "--port",
                    base.rsplit(":", 1)[1],
                    "--max-sessions",
                    "2",
                ],
                cwd=str(BROWSER_DIR),
                env=environment,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:
                health = wait_for_health(
                    base, token, time.monotonic() + STARTUP_TIMEOUT
                )
                driver = health.get("driver", {})
                if driver.get("name") != "playwright" or not driver.get("available"):
                    return fail(f"unexpected health payload: {health!r}", log_path)

                page = urlsplit(page_url)
                request = {
                    "program_id": "smoke-program",
                    "test_account_id": "smoke-account",
                    "scope_hash": SCOPE_HASH,
                    "policy_revision": 1,
                    "request_profile": {
                        "user_agent": SMOKE_USER_AGENT,
                        "headers": [
                            {"name": SMOKE_HEADER_NAME, "value": SMOKE_HEADER_VALUE}
                        ],
                    },
                    "egress_scope": {
                        "entries": [
                            {
                                "effect": "include",
                                "type": "url",
                                "value": f"{page.scheme}://{page.netloc}/",
                            }
                        ]
                    },
                }
                status, opened = call(base, token, "POST", "/v1/sessions", request)
                if status != 201 or not isinstance(opened, dict):
                    return fail(f"open session returned {status}: {opened!r}", log_path)
                session_id = opened.get("session_id")
                if not isinstance(session_id, str):
                    return fail("open session omitted the session id", log_path)
                forbidden = ("cookie", "token", "authorization", "storage_state")
                serialized = json.dumps(opened).lower()
                if any(word in serialized for word in forbidden):
                    return fail("session metadata leaked a secret field", log_path)

                status, duplicate = call(base, token, "POST", "/v1/sessions", request)
                if status != 409:
                    return fail(f"duplicate session returned {status}: {duplicate!r}", log_path)

                status, fetched = call(base, token, "GET", f"/v1/sessions/{session_id}")
                if status != 200 or fetched != opened:
                    return fail(f"get session returned {status}: {fetched!r}", log_path)

                status, navigation = call(
                    base,
                    token,
                    "POST",
                    f"/v1/sessions/{session_id}/navigate",
                    {"url": page_url},
                )
                if status != 200 or not isinstance(navigation, dict):
                    return fail(f"navigate returned {status}: {navigation!r}", log_path)
                if navigation.get("url") != page_url or navigation.get("status") != 200:
                    return fail(f"unexpected navigation outcome: {navigation!r}", log_path)
                if navigation.get("truncated") is not False:
                    return fail(f"navigation unexpectedly truncated: {navigation!r}", log_path)
                observed = navigation.get("requests")
                if not isinstance(observed, list):
                    return fail(f"navigation omitted observations: {navigation!r}", log_path)
                sanitized_page_url = page_url.split("?", 1)[0]
                main = [
                    item for item in observed if item.get("url") == sanitized_page_url
                ]
                if len(main) != 1 or main[0].get("method") != "GET" or main[0].get("status") != 200:
                    return fail(f"main navigation was not observed: {observed!r}", log_path)
                for forbidden in ("cookie", "authorization", "set-cookie", "body"):
                    if forbidden in json.dumps(navigation).lower():
                        return fail("navigation observations leaked a secret field", log_path)
                if LOG_SECRET_MARKER in json.dumps(observed):
                    return fail("navigation observations leaked the query string", log_path)
                blocked = [
                    item
                    for item in observed
                    if item.get("url") == "https://blocked.example.invalid/app.js"
                ]
                if len(blocked) != 1 or blocked[0].get("blocked") is not True:
                    return fail(
                        f"the out-of-scope subresource was not blocked: {observed!r}",
                        log_path,
                    )

                with OBSERVED_LOCK:
                    observed = list(OBSERVED_REQUESTS)
                navigation_requests = [
                    item for item in observed if item["path"].startswith("/smoke")
                ]
                if not navigation_requests:
                    return fail("the local page observed no navigation request", log_path)
                headers = navigation_requests[0]["headers"]
                if headers.get("User-Agent") != SMOKE_USER_AGENT:
                    return fail(
                        f"observed User-Agent {headers.get('User-Agent')!r}", log_path
                    )
                if headers.get(SMOKE_HEADER_NAME) != SMOKE_HEADER_VALUE:
                    return fail(
                        f"observed mandatory header {headers.get(SMOKE_HEADER_NAME)!r}",
                        log_path,
                    )
                serialized_headers = json.dumps(headers).lower()
                if "authorization" in serialized_headers or "cookie" in serialized_headers:
                    return fail("the browser forwarded worker credentials", log_path)

                def act(payload: dict[str, Any]) -> tuple[int, Any]:
                    return call(
                        base,
                        token,
                        "POST",
                        f"/v1/sessions/{session_id}/act",
                        payload,
                    )

                status, filled = act(
                    {
                        "action": "fill",
                        "selector": "#smoke-field",
                        "value": SMOKE_FILL_MARKER,
                    }
                )
                if (
                    status != 200
                    or not isinstance(filled, dict)
                    or filled.get("navigated") is not False
                ):
                    return fail(f"fill returned {status}: {filled!r}", log_path)
                serialized_fill = json.dumps(filled)
                if SMOKE_FILL_MARKER in serialized_fill or "#smoke-field" in serialized_fill:
                    return fail("fill outcome leaked the selector or value", log_path)

                status, submitted = act(
                    {"action": "submit", "selector": "form#smoke-form"}
                )
                if (
                    status != 200
                    or not isinstance(submitted, dict)
                    or submitted.get("navigated") is not True
                ):
                    return fail(f"submit returned {status}: {submitted!r}", log_path)
                if submitted.get("url") != f"{page.scheme}://{page.netloc}/done":
                    return fail(f"submit URL was not sanitized: {submitted!r}", log_path)
                if SMOKE_FILL_MARKER in json.dumps(submitted):
                    return fail("submit outcome leaked the fill value", log_path)

                status, clicked = act({"action": "click", "selector": "#smoke-link"})
                if (
                    status != 200
                    or not isinstance(clicked, dict)
                    or clicked.get("navigated") is not True
                ):
                    return fail(f"click returned {status}: {clicked!r}", log_path)
                if clicked.get("url") != f"{page.scheme}://{page.netloc}/clicked":
                    return fail(f"unexpected click outcome: {clicked!r}", log_path)

                with OBSERVED_LOCK:
                    observed_paths = [item["path"] for item in OBSERVED_REQUESTS]
                if not any(
                    path.startswith("/done?field=" + SMOKE_FILL_MARKER)
                    for path in observed_paths
                ):
                    return fail("the form submission did not carry the filled value", log_path)

                status, _ = call(base, token, "DELETE", f"/v1/sessions/{session_id}")
                if status != 204:
                    return fail(f"close session returned {status}", log_path)
                status, _ = call(base, token, "GET", f"/v1/sessions/{session_id}")
                if status != 404:
                    return fail(f"closed session still readable: {status}", log_path)
            finally:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

        if process.returncode != 0:
            return fail(f"worker exited with {process.returncode}", log_path)
        worker_log = log_path.read_text(errors="replace")
        if LOG_SECRET_MARKER in worker_log:
            return fail("worker log leaked the navigation query string", log_path)
        if SMOKE_FILL_MARKER in worker_log:
            return fail("worker log leaked the fill value", log_path)
    print("smoke ok: playwright chromium session lifecycle, navigation and interactions passed")
    return 0


def main() -> int:
    token = secrets.token_urlsafe(32)
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    environment = dict(os.environ)
    environment["HEIMDALL_BROWSER_TOKEN"] = token

    page_server = ThreadingHTTPServer(("127.0.0.1", 0), LocalPage)
    page_thread = threading.Thread(target=page_server.serve_forever, daemon=True)
    page_thread.start()
    page_url = f"http://127.0.0.1:{page_server.server_address[1]}/smoke?{LOG_SECRET_MARKER}=1"
    try:
        return run_smoke(base, token, page_url, environment)
    finally:
        page_server.shutdown()
        page_server.server_close()
        page_thread.join(timeout=2)


if __name__ == "__main__":
    raise SystemExit(main())
