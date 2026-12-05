from __future__ import annotations

import hashlib
import json
import unittest

from heimdall_browser.javascript import (
    JavaScriptObserver,
    summarize_javascript,
)
from heimdall_browser.protocol import (
    MAX_JS_ISSUES,
    MAX_JS_KEY_BYTES,
    MAX_JS_SCRIPTS,
    MAX_JS_STORAGE_KEYS,
)


class FakePageError(Exception):
    def __init__(self, name: str, message: str, stack: str) -> None:
        super().__init__(message)
        self.name = name
        self.message = message
        self.stack = stack


class FakeConsoleMessage:
    def __init__(self, kind: str, text: str, url: str = "", line: int = 0, column: int = 0) -> None:
        self.type = kind
        self.text = text
        self.location = {"url": url, "lineNumber": line, "columnNumber": column}


def empty_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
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
    payload.update(overrides)
    return payload


class JavaScriptObserverTests(unittest.TestCase):
    def test_page_error_is_hashed_and_never_keeps_the_message(self) -> None:
        observer = JavaScriptObserver()
        observer.on_page_error(
            FakePageError(
                "TypeError",
                "token=s3cret-marker",
                "TypeError: token=s3cret-marker\n    at https://app.example.test/app.js:42:7",
            )
        )
        issues, count, truncated = observer.snapshot()
        self.assertEqual(count, 1)
        self.assertFalse(truncated)
        issue = issues[0]
        self.assertEqual(issue.kind, "pageerror")
        self.assertEqual(issue.name, "TypeError")
        self.assertEqual(issue.source, "https://app.example.test/app.js")
        self.assertEqual((issue.line, issue.column), (42, 7))
        self.assertEqual(
            issue.message_sha256,
            hashlib.sha256(b"token=s3cret-marker").hexdigest(),
        )
        self.assertEqual(len(issue.stack_sha256), 64)
        self.assertNotIn("s3cret-marker", json.dumps(issue.to_dict()))
        self.assertNotIn("s3cret-marker", repr(issues))

    def test_empty_error_text_still_hashes_the_message(self) -> None:
        observer = JavaScriptObserver()
        observer.on_page_error(FakePageError("Error", "", ""))
        issue = observer.snapshot()[0][0]
        self.assertEqual(issue.message_sha256, hashlib.sha256(b"").hexdigest())
        self.assertEqual(issue.stack_sha256, "")

    def test_console_errors_are_hashed_and_non_errors_are_ignored(self) -> None:
        observer = JavaScriptObserver()
        observer.on_console(FakeConsoleMessage("log", "not captured"))
        observer.on_console(
            FakeConsoleMessage(
                "error",
                "user=s3cret-marker",
                "https://app.example.test/app.js?token=query-secret#frag",
                12,
                4,
            )
        )
        issues, count, _ = observer.snapshot()
        self.assertEqual(count, 1)
        issue = issues[0]
        self.assertEqual(issue.kind, "console")
        self.assertEqual(issue.name, "")
        self.assertEqual(issue.source, "https://app.example.test/app.js")
        self.assertEqual((issue.line, issue.column), (12, 4))
        self.assertEqual(issue.stack_sha256, "")
        self.assertEqual(
            issue.message_sha256,
            hashlib.sha256(b"user=s3cret-marker").hexdigest(),
        )
        self.assertNotIn("s3cret-marker", json.dumps(issue.to_dict()))
        self.assertNotIn("query-secret", json.dumps(issue.to_dict()))

    def test_issue_cap_keeps_the_latest_and_reports_counts(self) -> None:
        observer = JavaScriptObserver()
        for index in range(MAX_JS_ISSUES + 3):
            observer.on_page_error(FakePageError("Error", f"error-{index}", ""))
        issues, count, truncated = observer.snapshot()
        self.assertEqual(len(issues), MAX_JS_ISSUES)
        self.assertEqual(count, MAX_JS_ISSUES + 3)
        self.assertTrue(truncated)
        self.assertEqual(
            issues[-1].message_sha256,
            hashlib.sha256(f"error-{MAX_JS_ISSUES + 2}".encode()).hexdigest(),
        )


class SummarizeJavaScriptTests(unittest.TestCase):
    def test_summarizes_storage_scripts_and_handlers_secret_free(self) -> None:
        observer = JavaScriptObserver()
        observer.on_page_error(
            FakePageError("Error", "message-secret", "Error\n at https://app.example.test/a.js:1:2")
        )
        issues, count, truncated = observer.snapshot()
        snapshot = summarize_javascript(
            empty_payload(
                local_keys=["theme", "session_id", "x" * (MAX_JS_KEY_BYTES + 5)],
                local_total=3,
                session_keys=["csrf", "theme", "session_id"],
                session_total=3,
                scripts=[
                    {"src": "/app.js?token=script-secret#x", "type": "module", "inline": False},
                    {"src": "javascript:alert(1)", "type": "text/javascript", "inline": True},
                    {"src": "/inline.js", "type": "  ", "inline": "yes"},
                ],
                script_total=3,
                inline_handler_elements=7,
                scanned_elements=20,
                element_total=20,
            ),
            issues,
            count,
            truncated,
            "https://app.example.test/dashboard?token=page-secret#frag",
        )
        self.assertEqual(snapshot.url, "https://app.example.test/dashboard")
        self.assertEqual(snapshot.issue_count, 1)
        self.assertEqual(len(snapshot.issues), 1)
        self.assertEqual(snapshot.storage.local_keys, ("theme", "session_id", "x" * MAX_JS_KEY_BYTES))
        self.assertEqual(snapshot.storage.session_keys, ("csrf", "theme", "session_id"))
        self.assertFalse(snapshot.storage.truncated)
        self.assertEqual([script.src for script in snapshot.scripts], [
            "https://app.example.test/app.js",
            "",
            "https://app.example.test/inline.js",
        ])
        self.assertEqual([script.type for script in snapshot.scripts], [
            "module", "text/javascript", ""
        ])
        self.assertEqual([script.inline for script in snapshot.scripts], [False, True, False])
        self.assertEqual(snapshot.inline_handler_elements, 7)
        self.assertFalse(snapshot.truncated)

        serialized = json.dumps(snapshot.to_dict())
        for forbidden in (
            "message-secret",
            "script-secret",
            "page-secret",
            "s3cret",
            '"local_values"',
            '"value"',
        ):
            self.assertNotIn(forbidden, serialized)

    def test_drops_non_printable_storage_keys_and_flags_the_gap(self) -> None:
        snapshot = summarize_javascript(
            empty_payload(
                local_keys=["ok", "bad\nkey", "café"],
                local_total=3,
            ),
            (),
            0,
            False,
            "https://app.example.test/",
        )
        self.assertEqual(snapshot.storage.local_keys, ("ok",))
        self.assertTrue(snapshot.storage.truncated)
        self.assertTrue(snapshot.truncated)

    def test_caps_storage_scripts_and_reports_truncation(self) -> None:
        snapshot = summarize_javascript(
            empty_payload(
                local_keys=[f"key-{index}" for index in range(MAX_JS_STORAGE_KEYS + 2)],
                local_total=MAX_JS_STORAGE_KEYS + 2,
                session_keys=[f"session-{index}" for index in range(2)],
                session_total=2,
                scripts=[
                    {"src": f"https://example.test/{index}.js", "type": "text/javascript", "inline": False}
                    for index in range(MAX_JS_SCRIPTS + 2)
                ],
                script_total=MAX_JS_SCRIPTS + 2,
                scanned_elements=5000,
                element_total=5001,
            ),
            (),
            0,
            False,
            "https://app.example.test/",
        )
        self.assertEqual(len(snapshot.storage.local_keys), MAX_JS_STORAGE_KEYS)
        self.assertTrue(snapshot.storage.truncated)
        self.assertEqual(len(snapshot.scripts), MAX_JS_SCRIPTS)
        self.assertTrue(snapshot.truncated)
        self.assertEqual(snapshot.issue_count, 0)

    def test_issue_count_is_at_least_the_returned_issues(self) -> None:
        snapshot = summarize_javascript(
            empty_payload(),
            (),
            0,
            False,
            "https://app.example.test/",
        )
        self.assertEqual(snapshot.issue_count, 0)
        self.assertFalse(snapshot.truncated)

    def test_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            summarize_javascript({}, (), 0, False, "javascript:alert(1)")
        with self.assertRaises(ValueError):
            summarize_javascript([], (), 0, False, "https://app.example.test/")
        with self.assertRaises(ValueError):
            summarize_javascript("summary", (), 0, False, "https://app.example.test/")


if __name__ == "__main__":
    unittest.main()
