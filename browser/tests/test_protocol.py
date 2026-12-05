from __future__ import annotations

import unittest
from datetime import datetime, timezone

from heimdall_browser.protocol import (
    MAX_ACTION_SELECTOR_BYTES,
    MAX_ACTION_VALUE_BYTES,
    Session,
    ValidationError,
    decode_json,
    parse_action_request,
    parse_egress_scope,
    parse_navigation_request,
    parse_request_profile,
    parse_session_request,
    validate_navigation_url,
)

SCOPE_HASH = "a" * 64


def valid_profile() -> dict[str, object]:
    return {
        "user_agent": "HeimdallTest/1.0",
        "headers": [{"name": "X-Heimdall-Program", "value": "profile-marker"}],
    }


def valid_egress() -> dict[str, object]:
    return {
        "entries": [
            {"effect": "include", "type": "domain", "value": "app.example.test", "ports": [443]},
            {"effect": "exclude", "type": "url", "value": "https://app.example.test/private"},
        ]
    }


def valid_body() -> dict[str, object]:
    return {
        "program_id": "program-1",
        "test_account_id": "account-1",
        "scope_hash": SCOPE_HASH,
        "policy_revision": 2,
        "request_profile": valid_profile(),
        "egress_scope": valid_egress(),
    }


class ParseSessionRequestTests(unittest.TestCase):
    def test_accepts_canonical_request(self) -> None:
        request = parse_session_request(valid_body())
        self.assertEqual(request.program_id, "program-1")
        self.assertEqual(request.test_account_id, "account-1")
        self.assertEqual(request.scope_hash, SCOPE_HASH)
        self.assertEqual(request.policy_revision, 2)
        self.assertEqual(request.profile.user_agent, "HeimdallTest/1.0")
        self.assertEqual(
            request.profile.header_dict(), {"X-Heimdall-Program": "profile-marker"}
        )
        self.assertEqual(len(request.egress), 2)
        self.assertEqual(request.egress[0].kind, "domain")
        self.assertEqual(request.egress[0].ports, (443,))

    def test_rejects_non_object_and_wrong_keys(self) -> None:
        cases = [
            [],
            "body",
            {},
            {**valid_body(), "extra": True},
            {key: value for key, value in valid_body().items() if key != "scope_hash"},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    parse_session_request(payload)

    def test_rejects_unsafe_identifiers(self) -> None:
        for field in ("program_id", "test_account_id"):
            for value in ("", "-leading", "has space", "x" * 129, "semi;colon", 12):
                with self.subTest(field=field, value=value):
                    body = valid_body()
                    body[field] = value
                    with self.assertRaises(ValidationError):
                        parse_session_request(body)

    def test_rejects_invalid_scope_hash(self) -> None:
        for value in ("", "A" * 64, "a" * 63, "g" * 64, 12):
            with self.subTest(value=value):
                body = valid_body()
                body["scope_hash"] = value
                with self.assertRaises(ValidationError):
                    parse_session_request(body)

    def test_rejects_invalid_policy_revision(self) -> None:
        for value in (True, False, 0, -1, 1_000_000_001, 1.5, "2"):
            with self.subTest(value=value):
                body = valid_body()
                body["policy_revision"] = value
                with self.assertRaises(ValidationError):
                    parse_session_request(body)


class ParseEgressScopeTests(unittest.TestCase):
    def test_accepts_and_normalizes_entries(self) -> None:
        entries = parse_egress_scope(
            {
                "entries": [
                    {"effect": "include", "type": "wildcard_domain", "value": "*.Example.Test.", "ports": [443, 80, 443]},
                    {"effect": "include", "type": "ip", "value": "192.0.2.10"},
                    {"effect": "exclude", "type": "cidr", "value": "192.0.2.0/24"},
                ]
            }
        )
        self.assertEqual(entries[0].value, "example.test")
        self.assertEqual(entries[0].ports, (80, 443))
        self.assertEqual(entries[1].value, "192.0.2.10")
        self.assertEqual(entries[2].value, "192.0.2.0/24")

    def test_rejects_unsafe_or_malformed_entries(self) -> None:
        cases: list[object] = [
            [],
            {},
            {"entries": []},
            {"entries": [{"effect": "include", "type": "domain", "value": "a.test"}], "extra": True},
            {"entries": [{"effect": "deny", "type": "domain", "value": "a.test"}]},
            {"entries": [{"effect": "include", "type": "regex", "value": ".*"}]},
            {"entries": [{"effect": "include", "type": "domain", "value": "*.a.test"}]},
            {"entries": [{"effect": "include", "type": "wildcard_domain", "value": "a.*.test"}]},
            {"entries": [{"effect": "include", "type": "url", "value": "file:///etc/passwd"}]},
            {"entries": [{"effect": "include", "type": "url", "value": "https://u:p@a.test/"}]},
            {"entries": [{"effect": "include", "type": "url", "value": "https://a.test/#frag"}]},
            {"entries": [{"effect": "include", "type": "ip", "value": "not-an-ip"}]},
            {"entries": [{"effect": "include", "type": "cidr", "value": "192.0.2.0/99"}]},
            {"entries": [{"effect": "include", "type": "domain", "value": "a.test", "ports": [0]}]},
            {"entries": [{"effect": "include", "type": "domain", "value": "a.test", "ports": [True]}]},
            {"entries": [{"effect": "include", "type": "domain", "value": "a.test", "ports": [70000]}]},
            {"entries": [{"effect": "include", "type": "domain", "value": "a.test", "unknown": 1}]},
            {"entries": [{"effect": "exclude", "type": "domain", "value": "a.test"}]},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    parse_egress_scope(payload)

    def test_rejects_more_than_the_entry_limit(self) -> None:
        entry = {"effect": "include", "type": "domain", "value": "a.test"}
        with self.assertRaises(ValidationError):
            parse_egress_scope({"entries": [entry] * 65})


class ParseRequestProfileTests(unittest.TestCase):
    def test_accepts_a_normalized_profile(self) -> None:
        profile = parse_request_profile(valid_profile())
        self.assertEqual(profile.user_agent, "HeimdallTest/1.0")
        self.assertEqual(profile.headers[0].name, "X-Heimdall-Program")

    def test_accepts_an_empty_header_list(self) -> None:
        profile = parse_request_profile({"user_agent": "HeimdallTest/1.0", "headers": []})
        self.assertEqual(profile.headers, ())
        self.assertEqual(profile.header_dict(), {})

    def test_rejects_wrong_shape(self) -> None:
        cases: list[object] = [
            [],
            "profile",
            {},
            {"user_agent": "HeimdallTest/1.0"},
            {"user_agent": "HeimdallTest/1.0", "headers": [], "extra": True},
            {"user_agent": "HeimdallTest/1.0", "headers": {}},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    parse_request_profile(payload)

    def test_rejects_invalid_user_agents(self) -> None:
        for value in (
            "",
            " ",
            " leading",
            "trailing ",
            "x" * 257,
            "line\nbreak",
            12,
            None,
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    parse_request_profile({"user_agent": value, "headers": []})

    def test_accepts_internal_spaces_in_values(self) -> None:
        profile = parse_request_profile(
            {
                "user_agent": "Heimdall/1.0 (+https://github.com/raffaelsilverio/Heimdall)",
                "headers": [{"name": "X-Test", "value": "two words"}],
            }
        )
        self.assertEqual(
            profile.user_agent,
            "Heimdall/1.0 (+https://github.com/raffaelsilverio/Heimdall)",
        )
        self.assertEqual(profile.headers[0].value, "two words")

    def test_rejects_reserved_and_malformed_headers(self) -> None:
        cases = [
            [{"name": "Authorization", "value": "secret"}],
            [{"name": "cookie", "value": "a=b"}],
            [{"name": "User-Agent", "value": "other"}],
            [{"name": "Host", "value": "example.test"}],
            [{"name": "X-Test", "value": "one"}, {"name": "x-test", "value": "two"}],
            [{"name": "Bad Header", "value": "x"}],
            [{"name": "X-Test", "value": ""}],
            [{"name": "X-Test", "value": "a\r\nb"}],
            [{"name": "X-Test", "value": "x" * 513}],
            [{"name": "X-Test", "value": "ok", "extra": True}],
            [{"name": "X-Test"}],
            [{"name": "X-Test", "value": "ok"}] * 17,
        ]
        for headers in cases:
            with self.subTest(headers=headers):
                with self.assertRaises(ValidationError):
                    parse_request_profile(
                        {"user_agent": "HeimdallTest/1.0", "headers": headers}
                    )

    def test_session_metadata_never_echoes_the_profile(self) -> None:
        request = parse_session_request(valid_body())
        from heimdall_browser.protocol import Session
        from datetime import datetime, timezone

        session = Session(
            session_id="11111111-1111-4111-8111-111111111111",
            request=request,
            created_at=datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc),
        )
        serialized = str(session.to_dict()).lower()
        for forbidden in ("user_agent", "x-heimdall-program", "profile-marker"):
            self.assertNotIn(forbidden, serialized)


class ParseNavigationRequestTests(unittest.TestCase):
    def test_accepts_http_and_https_targets(self) -> None:
        for url in (
            "https://app.example.test/path?query=1#section",
            "http://127.0.0.1:8080/",
            "https://xn--bcher-kva.example/",
        ):
            with self.subTest(url=url):
                self.assertEqual(parse_navigation_request({"url": url}), url)

    def test_rejects_wrong_shape(self) -> None:
        for payload in (
            [],
            "url",
            {},
            {"url": "https://example.test", "extra": True},
            {"target": "https://example.test"},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    parse_navigation_request(payload)

    def test_rejects_unsafe_urls(self) -> None:
        for url in (
            "",
            "https://example.test/" + "a" * 2100,
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "//example.test",
            "https://",
            "https://user:pass@example.test/",
            "https://example.test:99999/",
            "https://example.test/ has space",
            "https://example.test\\@evil.test/",
            "https://example.test/\n",
            "ftp://example.test/",
            12,
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValidationError):
                    validate_navigation_url(url)


class ParseActionRequestTests(unittest.TestCase):
    def test_accepts_click_fill_and_submit(self) -> None:
        click = parse_action_request({"action": "click", "selector": "#login"})
        self.assertEqual((click.kind, click.selector, click.value), ("click", "#login", ""))

        fill = parse_action_request(
            {"action": "fill", "selector": "input[name=user]", "value": "alice"}
        )
        self.assertEqual((fill.kind, fill.selector, fill.value),
                         ("fill", "input[name=user]", "alice"))

        empty = parse_action_request(
            {"action": "fill", "selector": "#token", "value": ""}
        )
        self.assertEqual(empty.value, "")

        submit = parse_action_request({"action": "submit", "selector": "form#login"})
        self.assertEqual((submit.kind, submit.selector), ("submit", "form#login"))

    def test_fill_value_is_hidden_from_repr(self) -> None:
        action = parse_action_request(
            {"action": "fill", "selector": "#password", "value": "s3cret-marker"}
        )
        self.assertNotIn("s3cret-marker", repr(action))

    def test_rejects_unknown_or_ambiguous_bodies(self) -> None:
        cases = [
            [],
            "click",
            {},
            {"action": "press", "selector": "#login"},
            {"action": "click"},
            {"action": "click", "selector": "#login", "value": "x"},
            {"action": "fill", "selector": "#login"},
            {"action": "fill", "selector": "#login", "value": "x", "extra": True},
            {"action": "submit", "selector": "#login", "value": "x"},
            {"action": "click", "selector": ""},
            {"action": "click", "selector": " #login"},
            {"action": "click", "selector": "#login "},
            {"action": "click", "selector": "#login\n"},
            {"action": "click", "selector": "#lógin"},
            {"action": "click", "selector": "#" + "a" * MAX_ACTION_SELECTOR_BYTES},
            {"action": "fill", "selector": "#login", "value": "x" * (MAX_ACTION_VALUE_BYTES + 1)},
            {"action": "fill", "selector": "#login", "value": "pass\nword"},
            {"action": "fill", "selector": "#login", "value": "café"},
            {"action": "fill", "selector": "#login", "value": 7},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    parse_action_request(payload)

    def test_errors_never_echo_the_fill_value(self) -> None:
        with self.assertRaises(ValidationError) as captured:
            parse_action_request(
                {"action": "fill", "selector": "#login", "value": "s3cret\nmarker"}
            )
        self.assertNotIn("s3cret", str(captured.exception))


class DecodeJSONTests(unittest.TestCase):
    def test_decodes_single_object(self) -> None:
        self.assertEqual(decode_json(b'{"a":1}'), {"a": 1})

    def test_rejects_duplicate_keys(self) -> None:
        with self.assertRaises(ValidationError):
            decode_json(b'{"a":1,"a":2}')

    def test_rejects_non_finite_constants(self) -> None:
        for raw in (b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValidationError):
                    decode_json(raw)

    def test_rejects_invalid_utf8_and_trailing_data(self) -> None:
        for raw in (b"\xff", b'{"a":1} trailing', b""):
            with self.subTest(raw=raw):
                with self.assertRaises(ValidationError):
                    decode_json(raw)


if __name__ == "__main__":
    unittest.main()
