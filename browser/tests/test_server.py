from __future__ import annotations

import http.client
import json
import threading
import unittest

from heimdall_browser.protocol import (
    PROTOCOL_VERSION,
    Action,
    ActionOutcome,
    DOMCounts,
    DOMControl,
    DOMSnapshot,
    JavaScriptSnapshot,
    JSIssue,
    JSScript,
    JSStorage,
    Navigation,
)
from heimdall_browser.server import WorkerHTTPServer
from heimdall_browser.sessions import SessionManager

SCOPE_HASH = "c" * 64
TOKEN = "t" * 40
PROFILE = {
    "user_agent": "HeimdallTest/1.0",
    "headers": [{"name": "X-Heimdall-Program", "value": "program-1"}],
}
EGRESS = {
    "entries": [
        {"effect": "include", "type": "domain", "value": "app.example.test", "ports": [443]}
    ]
}


class FakeDriver:
    name = "fake"
    browser = "chromium"

    def __init__(self) -> None:
        self.navigations: list[tuple[str, str]] = []
        self.actions: list[tuple[str, Action]] = []
        self.inspections: list[str] = []
        self.javascript_inspections: list[str] = []

    def available(self) -> bool:
        return True

    def open(self, session: object) -> None:
        return None

    def navigate(self, session_id: str, url: str) -> Navigation:
        self.navigations.append((session_id, url))
        return Navigation(url=url, status=200)

    def act(self, session_id: str, action: Action) -> ActionOutcome:
        self.actions.append((session_id, action))
        return ActionOutcome(
            url="https://app.example.test/dashboard", navigated=True
        )

    def inspect(self, session_id: str) -> DOMSnapshot:
        self.inspections.append(session_id)
        return DOMSnapshot(
            url="https://app.example.test/dashboard",
            elements=12,
            counts=DOMCounts(1, 1, 1, 1, 0, 0, 1, 0),
            forms=(),
            controls=(
                DOMControl(
                    tag="a",
                    type="",
                    name="help",
                    url="https://app.example.test/help",
                ),
            ),
            truncated=False,
        )

    def inspect_javascript(self, session_id: str) -> JavaScriptSnapshot:
        self.javascript_inspections.append(session_id)
        return JavaScriptSnapshot(
            url="https://app.example.test/dashboard",
            issues=(
                JSIssue(
                    kind="pageerror",
                    name="TypeError",
                    source="https://app.example.test/app.js",
                    line=9,
                    column=3,
                    message_sha256="a" * 64,
                    stack_sha256="b" * 64,
                ),
            ),
            issue_count=1,
            storage=JSStorage(
                local_keys=("theme",), session_keys=("csrf",), truncated=False
            ),
            scripts=(
                JSScript(
                    src="https://app.example.test/app.js", type="module", inline=False
                ),
            ),
            inline_handler_elements=2,
            truncated=False,
        )

    def close(self, session_id: str) -> None:
        return None


class WorkerServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.driver = FakeDriver()
        self.manager = SessionManager(self.driver)
        self.server = WorkerHTTPServer(("127.0.0.1", 0), self.manager, TOKEN)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.host, self.port = self.server.server_address[:2]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def call(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        token: str | None = TOKEN,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(self.host, self.port, timeout=2)
        request_headers = dict(headers or {})
        if token is not None:
            request_headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            request_headers.setdefault("Content-Type", "application/json")
            request_headers.setdefault("Content-Length", str(len(body)))
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            payload = response.read()
            return response.status, dict(response.getheaders()), payload
        finally:
            connection.close()

    def open_session(self, program: str = "program-1", account: str = "account-1") -> dict[str, object]:
        body = json.dumps(
            {
                "program_id": program,
                "test_account_id": account,
                "scope_hash": SCOPE_HASH,
                "policy_revision": 4,
                "request_profile": PROFILE,
                "egress_scope": EGRESS,
            }
        ).encode()
        status, _, payload = self.call("POST", "/v1/sessions", body)
        self.assertEqual(status, 201, payload)
        return json.loads(payload)

    def test_health_requires_the_bearer_token(self) -> None:
        status, _, payload = self.call("GET", "/healthz", token=None)
        self.assertEqual(status, 401, payload)
        self.assertNotIn(TOKEN.encode(), payload)
        status, _, payload = self.call("GET", "/healthz", token="x" * 40)
        self.assertEqual(status, 401, payload)

        status, headers, payload = self.call("GET", "/healthz")
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["version"], PROTOCOL_VERSION)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertNotIn(TOKEN.encode(), payload)

    def test_access_log_contains_route_and_status_only(self) -> None:
        with self.assertLogs("heimdall_browser", level="INFO") as captured:
            status, _, payload = self.call("GET", "/healthz")
        self.assertEqual(status, 200, payload)
        joined = "\n".join(captured.output)
        self.assertIn("route=health", joined)
        self.assertIn("status=200", joined)
        self.assertNotIn("/healthz", joined)
        self.assertNotIn(TOKEN, joined)

    def test_session_lifecycle_never_returns_secrets(self) -> None:
        session = self.open_session()
        self.assertEqual(session["program_id"], "program-1")
        self.assertEqual(session["test_account_id"], "account-1")
        self.assertEqual(session["scope_hash"], SCOPE_HASH)
        self.assertEqual(session["policy_revision"], 4)
        for forbidden in ("cookie", "token", "authorization", "storage_state", "credential"):
            self.assertNotIn(forbidden, json.dumps(session).lower())

        status, _, payload = self.call("GET", f"/v1/sessions/{session['session_id']}")
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload), session)

        status, _, payload = self.call("DELETE", f"/v1/sessions/{session['session_id']}")
        self.assertEqual(status, 204, payload)
        status, _, payload = self.call("GET", f"/v1/sessions/{session['session_id']}")
        self.assertEqual(status, 404, payload)

    def test_navigation_returns_url_status_and_secret_free_observations(self) -> None:
        session = self.open_session()
        target = "https://app.example.test/dashboard?tab=1"
        body = json.dumps({"url": target}).encode()
        status, headers, payload = self.call(
            "POST", f"/v1/sessions/{session['session_id']}/navigate", body
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload),
            {"url": target, "status": 200, "requests": [], "truncated": False},
        )
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(self.driver.navigations, [(session["session_id"], target)])
        for forbidden in ("cookie", "token", "authorization", "storage_state"):
            self.assertNotIn(forbidden, payload.decode().lower())

        status, _, payload = self.call(
            "POST", "/v1/sessions/unknown/navigate", body
        )
        self.assertEqual(status, 404, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "session_not_found")

        for raw in (b"not json", b"{}", b'{"url":"file:///etc/passwd"}', b'{"url":"javascript:alert(1)"}'):
            with self.subTest(raw=raw):
                status, _, payload = self.call(
                    "POST", f"/v1/sessions/{session['session_id']}/navigate", raw
                )
                self.assertEqual(status, 400, payload)
                self.assertNotIn(b"passwd", payload)
                self.assertNotIn(b"alert", payload)

    def test_actions_never_return_the_selector_or_fill_value(self) -> None:
        session = self.open_session()
        value = "s3cret-marker"
        body = json.dumps(
            {"action": "fill", "selector": "#password", "value": value}
        ).encode()
        status, headers, payload = self.call(
            "POST", f"/v1/sessions/{session['session_id']}/act", body
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload),
            {
                "url": "https://app.example.test/dashboard",
                "navigated": True,
                "requests": [],
                "truncated": False,
            },
        )
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertNotIn(value.encode(), payload)
        self.assertNotIn(b"#password", payload)
        self.assertEqual(len(self.driver.actions), 1)
        recorded = self.driver.actions[0][1]
        self.assertEqual((recorded.kind, recorded.selector, recorded.value),
                         ("fill", "#password", value))

        invalid = [
            b"not json",
            b"{}",
            b'{"action":"press","selector":"#login"}',
            b'{"action":"fill","selector":"#login"}',
            b'{"action":"click","selector":"#login","value":"x"}',
            b'{"action":"fill","selector":"#login","value":"bad\\nvalue"}',
        ]
        for raw in invalid:
            with self.subTest(raw=raw):
                status, _, payload = self.call(
                    "POST", f"/v1/sessions/{session['session_id']}/act", raw
                )
                self.assertEqual(status, 400, payload)
                self.assertNotIn(b"bad", payload)

        status, _, payload = self.call("POST", "/v1/sessions/unknown/act", body)
        self.assertEqual(status, 404, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "session_not_found")

    def test_dom_snapshot_is_secret_free_and_read_only(self) -> None:
        session = self.open_session()
        path = f"/v1/sessions/{session['session_id']}/dom"
        status, headers, payload = self.call("GET", path)
        self.assertEqual(status, 200, payload)
        snapshot = json.loads(payload)
        self.assertEqual(snapshot["url"], "https://app.example.test/dashboard")
        self.assertEqual(snapshot["counts"]["forms"], 1)
        self.assertEqual(snapshot["controls"][0]["url"], "https://app.example.test/help")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        for forbidden in ("value", "placeholder", "cookie", "token", "authorization", "storage"):
            self.assertNotIn(forbidden, payload.decode().lower())
        self.assertEqual(self.driver.inspections, [session["session_id"]])

        # A wrong method on the snapshot route must not close the session.
        status, _, payload = self.call("DELETE", path)
        self.assertEqual(status, 405, payload)
        status, _, payload = self.call("GET", f"/v1/sessions/{session['session_id']}")
        self.assertEqual(status, 200, payload)

        status, _, payload = self.call(
            "GET", "/v1/sessions/unknown/dom"
        )
        self.assertEqual(status, 404, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "session_not_found")

        status, _, payload = self.call("GET", path, token=None)
        self.assertEqual(status, 401, payload)

    def test_javascript_snapshot_is_secret_free_and_read_only(self) -> None:
        session = self.open_session()
        path = f"/v1/sessions/{session['session_id']}/js"
        status, headers, payload = self.call("GET", path)
        self.assertEqual(status, 200, payload)
        snapshot = json.loads(payload)
        self.assertEqual(snapshot["url"], "https://app.example.test/dashboard")
        self.assertEqual(snapshot["issue_count"], 1)
        self.assertEqual(snapshot["issues"][0]["kind"], "pageerror")
        self.assertEqual(snapshot["storage"]["local_keys"], ["theme"])
        self.assertEqual(snapshot["storage"]["session_keys"], ["csrf"])
        self.assertEqual(snapshot["scripts"][0]["src"], "https://app.example.test/app.js")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        lowered = payload.decode().lower()
        for forbidden in ("value", "cookie", "authorization", "credential", "local_values"):
            self.assertNotIn(forbidden, lowered)
        self.assertEqual(self.driver.javascript_inspections, [session["session_id"]])

        status, _, payload = self.call("DELETE", path)
        self.assertEqual(status, 405, payload)
        status, _, payload = self.call("GET", f"/v1/sessions/{session['session_id']}")
        self.assertEqual(status, 200, payload)

        status, _, payload = self.call("GET", "/v1/sessions/unknown/js")
        self.assertEqual(status, 404, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "session_not_found")

    def test_duplicate_session_is_rejected(self) -> None:
        self.open_session()
        body = json.dumps(
            {
                "program_id": "program-1",
                "test_account_id": "account-1",
                "scope_hash": SCOPE_HASH,
                "policy_revision": 4,
                "request_profile": PROFILE,
                "egress_scope": EGRESS,
            }
        ).encode()
        status, _, payload = self.call("POST", "/v1/sessions", body)
        self.assertEqual(status, 409, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "session_exists")

    def test_rejects_malformed_bodies(self) -> None:
        reserved_header = json.dumps(
            {
                "program_id": "program-1",
                "test_account_id": "account-1",
                "scope_hash": SCOPE_HASH,
                "policy_revision": 4,
                "request_profile": {
                    "user_agent": "HeimdallTest/1.0",
                    "headers": [{"name": "Authorization", "value": "smuggled-secret"}],
                },
                "egress_scope": EGRESS,
            }
        ).encode()
        cases = [
            b"not json",
            b'{"program_id":"p","program_id":"q"}',
            b'{"program_id":"p"}',
            b'{"program_id":"program-1","test_account_id":"account-1","scope_hash":"short","policy_revision":1}',
            reserved_header,
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                status, _, payload = self.call("POST", "/v1/sessions", raw)
                self.assertEqual(status, 400, payload)
                self.assertEqual(json.loads(payload)["error"]["code"], "invalid_request")
                self.assertNotIn(b"smuggled-secret", payload)

    def test_rejects_oversized_and_chunked_bodies(self) -> None:
        status, _, payload = self.call(
            "POST",
            "/v1/sessions",
            b"",
            headers={"Content-Length": str(17 * 1024)},
        )
        self.assertEqual(status, 413, payload)

        status, _, payload = self.call(
            "POST",
            "/v1/sessions",
            b"{}",
            headers={"Transfer-Encoding": "chunked", "Content-Length": "2"},
        )
        self.assertEqual(status, 400, payload)

    def test_rejects_unknown_routes_and_methods(self) -> None:
        for path in ("/", "/v1/unknown", "/v1/sessions/abc/extra"):
            with self.subTest(path=path):
                status, _, payload = self.call("GET", path)
                self.assertEqual(status, 404, payload)
        status, _, payload = self.call("PUT", "/v1/sessions")
        self.assertEqual(status, 405, payload)
        status, _, payload = self.call("POST", "/healthz", b"{}")
        self.assertEqual(status, 405, payload)

    def test_rejects_query_strings_without_reflecting_them(self) -> None:
        status, _, payload = self.call("GET", "/healthz?token=secret")
        self.assertEqual(status, 404, payload)
        self.assertNotIn(b"secret", payload)

    def test_build_server_rejects_unsafe_bindings(self) -> None:
        from heimdall_browser.server import build_server

        for host in ("0.0.0.0", "localhost", "::1", "example.com"):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    build_server(self.manager, TOKEN, host=host, port=8090)
        for token in ("", "short", "x" * 33 + " "):
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    build_server(self.manager, token, port=8090)


if __name__ == "__main__":
    unittest.main()
