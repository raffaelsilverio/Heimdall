from __future__ import annotations

import unittest

from heimdall_browser.network import NetworkObserver
from heimdall_browser.protocol import MAX_OBSERVATIONS, ObservedRequest


class FakeRequest:
    def __init__(self, method: str, url: str) -> None:
        self.method = method
        self.url = url


class FakeResponse:
    def __init__(self, method: str, url: str, status: int) -> None:
        self.request = FakeRequest(method, url)
        self.url = url
        self.status = status


class NetworkObserverTests(unittest.TestCase):
    def test_records_http_responses_and_redirects(self) -> None:
        observer = NetworkObserver()
        observer.on_response(FakeResponse("GET", "https://app.example.test/", 302))
        observer.on_response(FakeResponse("POST", "https://app.example.test/login", 200))
        observer.on_request_failed(FakeRequest("GET", "https://api.example.test/data"))

        requests, truncated = observer.snapshot()
        self.assertFalse(truncated)
        self.assertEqual(
            requests,
            (
                ObservedRequest("GET", "https://app.example.test/", 302, True),
                ObservedRequest("POST", "https://app.example.test/login", 200, False),
                ObservedRequest("GET", "https://api.example.test/data", 0, False),
            ),
        )

    def test_classifies_every_redirect_status(self) -> None:
        observer = NetworkObserver()
        for status in (301, 302, 303, 307, 308):
            observer.on_response(
                FakeResponse("GET", f"https://app.example.test/{status}", status)
            )
        observer.on_response(FakeResponse("GET", "https://app.example.test/ok", 200))
        observer.on_response(FakeResponse("GET", "https://app.example.test/cached", 304))
        requests, _ = observer.snapshot()
        self.assertEqual([item.redirect for item in requests], [True] * 5 + [False, False])

    def test_strips_queries_fragments_and_rejects_credentials(self) -> None:
        observer = NetworkObserver()
        observer.on_response(
            FakeResponse("GET", "https://app.example.test/path?token=secret#frag", 200)
        )
        observer.on_response(
            FakeResponse("GET", "https://user:pass@app.example.test/path", 200)
        )
        requests, _ = observer.snapshot()
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].url, "https://app.example.test/path")
        serialized = str([item.to_dict() for item in requests]).lower()
        for forbidden in ("secret", "user", "pass", "frag"):
            self.assertNotIn(forbidden, serialized)

    def test_ignores_non_http_urls_and_oversized_urls(self) -> None:
        observer = NetworkObserver()
        for url in (
            "data:text/html,hi",
            "blob:https://app.example.test/id",
            "about:blank",
            "https://app.example.test/" + "a" * 2100,
            "",
        ):
            observer.on_response(FakeResponse("GET", url, 200))
        requests, truncated = observer.snapshot()
        self.assertEqual(requests, ())
        self.assertFalse(truncated)

    def test_ignores_invalid_methods_and_statuses(self) -> None:
        observer = NetworkObserver()
        observer.on_response(FakeResponse("get", "https://app.example.test/", 200))
        observer.on_response(FakeResponse("", "https://app.example.test/", 200))
        observer.on_response(FakeResponse("GET", "https://app.example.test/", 700))
        observer.on_response(FakeResponse("GET", "https://app.example.test/", -1))
        observer.on_request_failed(FakeRequest("bogus\u00e9", "https://app.example.test/"))
        requests, _ = observer.snapshot()
        self.assertEqual(requests, ())

    def test_caps_observations_and_resets(self) -> None:
        observer = NetworkObserver(limit=2)
        for index in range(3):
            observer.on_response(
                FakeResponse("GET", f"https://app.example.test/{index}", 200)
            )
        requests, truncated = observer.snapshot()
        self.assertTrue(truncated)
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0].url, "https://app.example.test/0")

        observer.reset()
        requests, truncated = observer.snapshot()
        self.assertEqual(requests, ())
        self.assertFalse(truncated)

    def test_default_limit_matches_the_protocol(self) -> None:
        observer = NetworkObserver()
        self.assertEqual(observer._limit, MAX_OBSERVATIONS)

    def test_rejects_non_positive_limit(self) -> None:
        with self.assertRaises(ValueError):
            NetworkObserver(limit=0)

    def test_snapshot_never_contains_headers_cookies_or_bodies(self) -> None:
        observer = NetworkObserver()
        observer.on_response(FakeResponse("SET", "https://app.example.test/", 200))
        requests, _ = observer.snapshot()
        serialized = str([item.to_dict() for item in requests]).lower()
        for forbidden in ("cookie", "authorization", "header", "body", "token"):
            self.assertNotIn(forbidden, serialized)


if __name__ == "__main__":
    unittest.main()
