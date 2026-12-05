from __future__ import annotations

import json
import unittest

from heimdall_browser.dom import summarize_dom
from heimdall_browser.protocol import (
    MAX_DOM_CONTROLS,
    MAX_DOM_ELEMENTS,
    MAX_DOM_FIELDS,
    MAX_DOM_FORMS,
    MAX_DOM_NAME_BYTES,
)

PAGE = "https://app.example.test/dashboard?token=page-secret#fragment"


def field(name: str = "username", **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "name": name,
        "type": "text",
        "required": False,
        "disabled": False,
        "autocomplete": "",
    }
    payload.update(overrides)
    return payload


class SummarizeDOMTests(unittest.TestCase):
    def test_summarizes_structure_without_values_or_page_text(self) -> None:
        snapshot = summarize_dom(
            {
                "elements": 42,
                "forms": [
                    {
                        "action": "/login?token=action-secret#fragment",
                        "method": "POST",
                        "fields": [
                            field("username", autocomplete="username", value="value-secret"),
                            field(
                                "password",
                                type="password",
                                required=True,
                                placeholder="placeholder-secret",
                            ),
                        ],
                    }
                ],
                "controls": [
                    {"tag": "A", "type": "", "name": "", "url": "/help?token=link-secret#x"},
                    {"tag": "button", "type": "submit", "name": "login", "url": "https://evil.test/"},
                ],
                "counts": {
                    "forms": 1,
                    "inputs": 2,
                    "buttons": 1,
                    "links": 1,
                    "selects": 0,
                    "textareas": 0,
                    "scripts": 3,
                    "iframes": 0,
                },
                "truncated": False,
            },
            PAGE,
        )

        self.assertEqual(snapshot.url, "https://app.example.test/dashboard")
        self.assertEqual(snapshot.elements, 42)
        self.assertEqual(snapshot.counts.forms, 1)
        self.assertEqual(snapshot.counts.scripts, 3)
        self.assertFalse(snapshot.truncated)

        self.assertEqual(len(snapshot.forms), 1)
        form = snapshot.forms[0]
        self.assertEqual(form.action, "https://app.example.test/login")
        self.assertEqual(form.method, "post")
        self.assertEqual([item.name for item in form.fields], ["username", "password"])
        self.assertEqual(form.fields[0].autocomplete, "username")
        self.assertTrue(form.fields[1].required)
        self.assertFalse(form.fields[1].disabled)

        self.assertEqual([item.tag for item in snapshot.controls], ["a", "button"])
        self.assertEqual(snapshot.controls[0].url, "https://app.example.test/help")
        self.assertEqual(snapshot.controls[1].url, "")

        serialized = json.dumps(snapshot.to_dict())
        for forbidden in (
            "value-secret",
            "placeholder-secret",
            "action-secret",
            "link-secret",
            "page-secret",
            "placeholder",
            "fragment",
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertNotIn('"value"', serialized)

    def test_caps_lists_and_reports_truncation(self) -> None:
        forms = []
        for index in range(MAX_DOM_FORMS + 2):
            forms.append(
                {
                    "action": "",
                    "method": "get",
                    "fields": [field(f"field-{item}") for item in range(MAX_DOM_FIELDS + 2)],
                }
            )
        snapshot = summarize_dom(
            {
                "forms": forms,
                "controls": [
                    {"tag": "input", "type": "text", "name": f"c-{index}", "url": ""}
                    for index in range(MAX_DOM_CONTROLS + 2)
                ],
                "counts": {},
                "truncated": False,
            },
            "https://app.example.test/",
        )
        self.assertEqual(len(snapshot.forms), MAX_DOM_FORMS)
        self.assertEqual(len(snapshot.forms[0].fields), MAX_DOM_FIELDS)
        self.assertEqual(len(snapshot.controls), MAX_DOM_CONTROLS)
        self.assertTrue(snapshot.truncated)

    def test_sanitizes_names_types_methods_and_counts(self) -> None:
        snapshot = summarize_dom(
            {
                "elements": -3,
                "forms": [
                    {
                        "action": 7,
                        "method": "DELETE",
                        "fields": [
                            field("café"),
                            field("x" * (MAX_DOM_NAME_BYTES + 10)),
                            field(" spaced "),
                            "not-a-dict",
                        ],
                    }
                ],
                "controls": [
                    {"tag": "script", "type": "text", "name": "ignored", "url": ""},
                    {"tag": "a", "type": "text", "name": "link", "url": "javascript:alert(1)"},
                    {"tag": "a", "type": "text", "name": "userinfo", "url": "https://user:pass@evil.test/"},
                ],
                "counts": {
                    "forms": True,
                    "inputs": -1,
                    "buttons": MAX_DOM_ELEMENTS + 10,
                    "links": "3",
                },
            },
            "https://app.example.test/",
        )
        self.assertEqual(snapshot.elements, 0)
        self.assertEqual(snapshot.counts.forms, 0)
        self.assertEqual(snapshot.counts.inputs, 0)
        self.assertEqual(snapshot.counts.buttons, MAX_DOM_ELEMENTS)
        self.assertEqual(snapshot.counts.links, 0)
        self.assertEqual(snapshot.counts.scripts, 0)

        form = snapshot.forms[0]
        self.assertEqual(form.action, "")
        self.assertEqual(form.method, "get")
        self.assertEqual(form.fields[0].name, "")
        self.assertEqual(len(form.fields[1].name), MAX_DOM_NAME_BYTES)
        self.assertEqual(form.fields[2].name, "spaced")
        self.assertEqual(len(form.fields), 3)
        self.assertEqual(len(snapshot.controls), 2)
        self.assertEqual([control.url for control in snapshot.controls], ["", ""])
        self.assertTrue(snapshot.truncated)

    def test_resolves_relative_urls_against_the_sanitized_page(self) -> None:
        snapshot = summarize_dom(
            {
                "forms": [
                    {"action": "../submit?token=secret", "method": "get", "fields": []},
                    {"action": "https://other.example.test/x#frag", "method": "get", "fields": []},
                ],
                "controls": [
                    {"tag": "a", "type": "", "name": "", "url": "?next=/dashboard"},
                ],
                "counts": {},
            },
            "https://app.example.test/account/profile",
        )
        self.assertEqual(snapshot.forms[0].action, "https://app.example.test/submit")
        self.assertEqual(snapshot.forms[1].action, "https://other.example.test/x")
        self.assertEqual(snapshot.controls[0].url, "https://app.example.test/account/profile")

    def test_drops_urls_that_are_not_printable_http(self) -> None:
        snapshot = summarize_dom(
            {
                "forms": [
                    {"action": "/has space", "method": "get", "fields": []},
                    {"action": "\\evil", "method": "get", "fields": []},
                    {"action": "https://example.test/ok", "method": "get", "fields": []},
                ],
                "controls": [
                    {"tag": "a", "type": "", "name": "", "url": "/has space"},
                    {"tag": "a", "type": "", "name": "", "url": "https://example.test/ok"},
                ],
                "counts": {},
            },
            "https://app.example.test/",
        )
        self.assertEqual([form.action for form in snapshot.forms], [
            "", "", "https://example.test/ok"
        ])
        self.assertEqual([control.url for control in snapshot.controls], [
            "", "https://example.test/ok"
        ])

    def test_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            summarize_dom({}, "javascript:alert(1)")
        with self.assertRaises(ValueError):
            summarize_dom([], "https://app.example.test/")
        with self.assertRaises(ValueError):
            summarize_dom("summary", "https://app.example.test/")

    def test_missing_sections_produce_an_empty_snapshot(self) -> None:
        snapshot = summarize_dom({}, "https://app.example.test/")
        self.assertEqual(snapshot.forms, ())
        self.assertEqual(snapshot.controls, ())
        self.assertEqual(snapshot.elements, 0)
        self.assertFalse(snapshot.truncated)
        self.assertEqual(
            snapshot.to_dict()["counts"],
            {
                "forms": 0,
                "inputs": 0,
                "buttons": 0,
                "links": 0,
                "selects": 0,
                "textareas": 0,
                "scripts": 0,
                "iframes": 0,
            },
        )

    def test_truncated_flag_from_the_browser_is_preserved(self) -> None:
        snapshot = summarize_dom(
            {"forms": [], "controls": [], "counts": {}, "truncated": True},
            "https://app.example.test/",
        )
        self.assertTrue(snapshot.truncated)


if __name__ == "__main__":
    unittest.main()
