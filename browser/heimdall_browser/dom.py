"""Bounded, secret-free DOM inspection.

The inspector runs one static script in the page and keeps only structural
metadata: element counts, forms, field names/types/state, and interactive
controls. It never collects text, control values, placeholders, labels, cookies,
storage, headers, or arbitrary attributes. URLs are resolved and sanitized, and
every list is capped so a hostile or very large page cannot produce an unbounded
response.
"""

from __future__ import annotations

from typing import Any

from .inspection import (
    bounded_int,
    printable_text,
    sanitize_inspected_url,
    sanitize_page_url,
)
from .protocol import (
    DOMControl,
    DOMCounts,
    DOMField,
    DOMForm,
    DOMSnapshot,
    MAX_DOM_AUTOCOMPLETE_BYTES,
    MAX_DOM_CONTROLS,
    MAX_DOM_ELEMENTS,
    MAX_DOM_FIELDS,
    MAX_DOM_FORMS,
    MAX_DOM_NAME_BYTES,
    MAX_DOM_TAG_BYTES,
    MAX_DOM_TYPE_BYTES,
)

_CONTROL_TAGS = frozenset({"a", "button", "input", "select", "textarea"})
_FORM_METHODS = frozenset({"get", "post"})
_COUNT_KEYS = (
    "forms",
    "inputs",
    "buttons",
    "links",
    "selects",
    "textareas",
    "scripts",
    "iframes",
)

# Static script with no interpolated values. It caps its own loops, but the
# Python sanitizer never trusts the returned shapes or sizes.
DOM_SUMMARY_SCRIPT = """() => {
  const MAX_FORMS = 8;
  const MAX_FIELDS = 32;
  const MAX_CONTROLS = 64;
  const text = (value) => (typeof value === "string" ? value.slice(0, 256) : "");
  const fieldOf = (element) => ({
    name: text(element.getAttribute("name") || ""),
    type: text(element.type || element.getAttribute("type") || ""),
    required: element.required === true,
    disabled: element.disabled === true,
    autocomplete: text(element.getAttribute("autocomplete") || "")
  });
  const forms = [];
  const allForms = document.forms || [];
  let truncated = false;
  for (let index = 0; index < allForms.length; index += 1) {
    if (forms.length >= MAX_FORMS) {
      truncated = true;
      break;
    }
    const form = allForms[index];
    const fields = [];
    const elements = form.elements || [];
    for (let item = 0; item < elements.length; item += 1) {
      const element = elements[item];
      const tag = (element && element.tagName ? element.tagName : "").toLowerCase();
      if (tag !== "input" && tag !== "select" && tag !== "textarea" && tag !== "button") {
        continue;
      }
      if (fields.length >= MAX_FIELDS) {
        truncated = true;
        break;
      }
      fields.push(fieldOf(element));
    }
    forms.push({
      action: text(form.getAttribute("action") || ""),
      method: text((form.getAttribute("method") || "get").toLowerCase()),
      fields: fields
    });
  }
  const controls = [];
  const candidates = document.querySelectorAll("a, button, input, select, textarea");
  for (let index = 0; index < candidates.length; index += 1) {
    if (controls.length >= MAX_CONTROLS) {
      truncated = true;
      break;
    }
    const element = candidates[index];
    const tag = (element && element.tagName ? element.tagName : "").toLowerCase();
    if (tag !== "a" && tag !== "button" && tag !== "input" && tag !== "select" && tag !== "textarea") {
      continue;
    }
    controls.push({
      tag: tag,
      type: text(element.type || element.getAttribute("type") || "").toLowerCase(),
      name: text(element.getAttribute("name") || ""),
      url: tag === "a" ? text(element.getAttribute("href") || "") : ""
    });
  }
  const count = (selector) => document.querySelectorAll(selector).length;
  return {
    elements: document.getElementsByTagName("*").length,
    forms: forms,
    controls: controls,
    counts: {
      forms: allForms.length,
      inputs: count("input"),
      buttons: count("button"),
      links: count("a"),
      selects: count("select"),
      textareas: count("textarea"),
      scripts: count("script"),
      iframes: count("iframe")
    },
    truncated: truncated
  };
}"""


def summarize_dom(payload: Any, page_url: str) -> DOMSnapshot:
    """Sanitize one browser DOM summary into the wire contract.

    ``page_url`` is the page that was inspected. It is sanitized before use, so
    relative form actions and link targets are resolved against a URL without
    query or fragment. A non-http(s) page URL is rejected.
    """

    sanitized_page = sanitize_page_url(page_url)
    if not isinstance(payload, dict):
        raise ValueError("the browser returned an invalid DOM summary")
    forms, forms_truncated = _forms(payload.get("forms"), sanitized_page)
    controls, controls_truncated = _controls(payload.get("controls"), sanitized_page)
    return DOMSnapshot(
        url=sanitized_page,
        elements=bounded_int(payload.get("elements"), MAX_DOM_ELEMENTS),
        counts=_counts(payload.get("counts")),
        forms=forms,
        controls=controls,
        truncated=bool(payload.get("truncated"))
        or forms_truncated
        or controls_truncated,
    )


def _forms(raw: Any, page_url: str) -> tuple[tuple[DOMForm, ...], bool]:
    if not isinstance(raw, list):
        return (), False
    truncated = len(raw) > MAX_DOM_FORMS
    forms = []
    for item in raw[:MAX_DOM_FORMS]:
        if not isinstance(item, dict):
            truncated = True
            continue
        fields, fields_truncated = _fields(item.get("fields"))
        truncated = truncated or fields_truncated
        forms.append(
            DOMForm(
                action=sanitize_inspected_url(item.get("action"), page_url),
                method=_method(item.get("method")),
                fields=fields,
            )
        )
    return tuple(forms), truncated


def _fields(raw: Any) -> tuple[tuple[DOMField, ...], bool]:
    if not isinstance(raw, list):
        return (), False
    truncated = len(raw) > MAX_DOM_FIELDS
    fields = []
    for item in raw[:MAX_DOM_FIELDS]:
        if not isinstance(item, dict):
            truncated = True
            continue
        fields.append(
            DOMField(
                name=printable_text(item.get("name"), MAX_DOM_NAME_BYTES),
                type=printable_text(item.get("type"), MAX_DOM_TYPE_BYTES),
                required=item.get("required") is True,
                disabled=item.get("disabled") is True,
                autocomplete=printable_text(
                    item.get("autocomplete"), MAX_DOM_AUTOCOMPLETE_BYTES
                ),
            )
        )
    return tuple(fields), truncated


def _controls(raw: Any, page_url: str) -> tuple[tuple[DOMControl, ...], bool]:
    if not isinstance(raw, list):
        return (), False
    truncated = len(raw) > MAX_DOM_CONTROLS
    controls = []
    for item in raw[:MAX_DOM_CONTROLS]:
        if not isinstance(item, dict):
            truncated = True
            continue
        tag = printable_text(item.get("tag"), MAX_DOM_TAG_BYTES).lower()
        if tag not in _CONTROL_TAGS:
            truncated = True
            continue
        controls.append(
            DOMControl(
                tag=tag,
                type=printable_text(item.get("type"), MAX_DOM_TYPE_BYTES).lower(),
                name=printable_text(item.get("name"), MAX_DOM_NAME_BYTES),
                url=sanitize_inspected_url(item.get("url"), page_url) if tag == "a" else "",
            )
        )
    return tuple(controls), truncated


def _counts(raw: Any) -> DOMCounts:
    values = raw if isinstance(raw, dict) else {}
    return DOMCounts(
        **{key: bounded_int(values.get(key), MAX_DOM_ELEMENTS) for key in _COUNT_KEYS}  # type: ignore[arg-type]
    )


def _method(value: Any) -> str:
    if isinstance(value, str):
        method = value.strip(" ").lower()
        if method in _FORM_METHODS:
            return method
    return "get"
