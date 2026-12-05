"""Bounded, secret-free JavaScript and storage inspection.

Uncaught page errors and ``console.error`` messages are hashed immediately. The
raw message and stack never enter a snapshot, log, or response. Storage is
reported by key only; values never leave the browser. Script sources are
sanitized and inline handlers are counted, not collected.
"""

from __future__ import annotations

import re
import threading
from collections import deque
from typing import Any, Deque

from .inspection import (
    bounded_int,
    printable_text,
    sanitize_inspected_url,
    sanitize_page_url,
    sha256_hex,
)
from .protocol import (
    JSIssue,
    JSScript,
    JSStorage,
    JavaScriptSnapshot,
    MAX_JS_ELEMENTS,
    MAX_JS_ISSUE_NAME_BYTES,
    MAX_JS_ISSUES,
    MAX_JS_KEY_BYTES,
    MAX_JS_MESSAGE_BYTES,
    MAX_JS_SCAN_ELEMENTS,
    MAX_JS_SCRIPTS,
    MAX_JS_SCRIPT_TYPE_BYTES,
    MAX_JS_STACK_BYTES,
    MAX_JS_STORAGE_KEYS,
)

_STACK_LOCATION = re.compile(r"(https?://[^\s)]+):(\d+):(\d+)")

# Static script with no interpolated values. It only reads storage keys, script
# metadata, and inline handler presence; values and script text stay in the page.
JS_SUMMARY_SCRIPT = """() => {
  const MAX_KEYS = 64;
  const MAX_SCRIPTS = 32;
  const MAX_ELEMENTS = 5000;
  const text = (value) => (typeof value === "string" ? value.slice(0, 256) : "");
  const storageKeys = (kind) => {
    try {
      const storage = kind === "local" ? window.localStorage : window.sessionStorage;
      const total = storage.length;
      const keys = [];
      for (let index = 0; index < total && keys.length < MAX_KEYS; index += 1) {
        const key = storage.key(index);
        if (typeof key === "string") {
          keys.push(text(key));
        }
      }
      return {keys: keys, total: total};
    } catch (error) {
      return {keys: [], total: 0};
    }
  };
  const scripts = [];
  const nodes = document.querySelectorAll("script");
  for (let index = 0; index < nodes.length && scripts.length < MAX_SCRIPTS; index += 1) {
    const node = nodes[index];
    scripts.push({
      src: text(node.getAttribute("src") || ""),
      type: text(node.getAttribute("type") || "").toLowerCase(),
      inline: node.firstChild !== null
    });
  }
  let handlers = 0;
  let scanned = 0;
  const all = document.getElementsByTagName("*");
  for (let index = 0; index < all.length && scanned < MAX_ELEMENTS; index += 1) {
    scanned += 1;
    const attributes = all[index].attributes || [];
    for (let item = 0; item < attributes.length; item += 1) {
      const name = (attributes[item].name || "").toLowerCase();
      if (name.startsWith("on")) {
        handlers += 1;
        break;
      }
    }
  }
  const local = storageKeys("local");
  const session = storageKeys("session");
  return {
    local_keys: local.keys,
    local_total: local.total,
    session_keys: session.keys,
    session_total: session.total,
    scripts: scripts,
    script_total: nodes.length,
    inline_handler_elements: handlers,
    scanned_elements: scanned,
    element_total: all.length
  };
}"""


class JavaScriptObserver:
    """Thread-safe collector for one browser session's JavaScript issues."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._issues: Deque[JSIssue] = deque(maxlen=MAX_JS_ISSUES)
        self._seen = 0

    def snapshot(self) -> tuple[tuple[JSIssue, ...], int, bool]:
        with self._lock:
            issues = tuple(self._issues)
            seen = self._seen
        return issues, seen, seen > len(issues)

    def on_page_error(self, error: Any) -> None:
        try:
            name = error.name
            message = error.message
            stack = error.stack
        except Exception:  # noqa: BLE001 - a closed page can raise anything
            return
        source, line, column = _stack_location(stack)
        self._record(
            JSIssue(
                kind="pageerror",
                name=printable_text(name, MAX_JS_ISSUE_NAME_BYTES) or "Error",
                source=sanitize_inspected_url(source, ""),
                line=line,
                column=column,
                message_sha256=sha256_hex(message, MAX_JS_MESSAGE_BYTES),
                stack_sha256=(
                    sha256_hex(stack, MAX_JS_STACK_BYTES)
                    if isinstance(stack, str) and stack
                    else ""
                ),
            )
        )

    def on_console(self, message: Any) -> None:
        try:
            kind = message.type
            text = message.text
            location = message.location
        except Exception:  # noqa: BLE001 - a closed page can raise anything
            return
        if kind != "error":
            return
        url, line, column = "", 0, 0
        if isinstance(location, dict):
            url = location.get("url", "")
            line = location.get("lineNumber", 0)
            column = location.get("columnNumber", 0)
        self._record(
            JSIssue(
                kind="console",
                name="",
                source=sanitize_inspected_url(url, ""),
                line=bounded_int(line, MAX_JS_ELEMENTS),
                column=bounded_int(column, MAX_JS_ELEMENTS),
                message_sha256=sha256_hex(text, MAX_JS_MESSAGE_BYTES),
                stack_sha256="",
            )
        )

    def _record(self, issue: JSIssue) -> None:
        with self._lock:
            self._issues.append(issue)
            self._seen += 1


def summarize_javascript(
    payload: Any,
    issues: tuple[JSIssue, ...],
    issue_count: int,
    issues_truncated: bool,
    page_url: str,
) -> JavaScriptSnapshot:
    """Sanitize one browser JS summary and merge the observed issues."""

    sanitized_page = sanitize_page_url(page_url)
    if not isinstance(payload, dict):
        raise ValueError("the browser returned an invalid JavaScript summary")
    local_keys, local_truncated = _storage_keys(
        payload.get("local_keys"), payload.get("local_total")
    )
    session_keys, session_truncated = _storage_keys(
        payload.get("session_keys"), payload.get("session_total")
    )
    scripts, scripts_truncated = _scripts(payload.get("scripts"), sanitized_page)
    script_total = bounded_int(payload.get("script_total"), MAX_JS_ELEMENTS)
    scanned = bounded_int(payload.get("scanned_elements"), MAX_JS_ELEMENTS)
    element_total = bounded_int(payload.get("element_total"), MAX_JS_ELEMENTS)
    return JavaScriptSnapshot(
        url=sanitized_page,
        issues=issues,
        issue_count=max(issue_count, len(issues)),
        storage=JSStorage(
            local_keys=local_keys,
            session_keys=session_keys,
            truncated=local_truncated or session_truncated,
        ),
        scripts=scripts,
        inline_handler_elements=bounded_int(
            payload.get("inline_handler_elements"), MAX_JS_SCAN_ELEMENTS
        ),
        truncated=(
            issues_truncated
            or local_truncated
            or session_truncated
            or scripts_truncated
            or script_total > len(scripts)
            or element_total > scanned
        ),
    )


def _storage_keys(raw_keys: Any, raw_total: Any) -> tuple[tuple[str, ...], bool]:
    total = bounded_int(raw_total, MAX_JS_ELEMENTS)
    if not isinstance(raw_keys, list):
        return (), total > 0
    keys = []
    seen = set()
    for item in raw_keys[:MAX_JS_STORAGE_KEYS]:
        key = printable_text(item, MAX_JS_KEY_BYTES)
        if not key or key in seen:
            continue
        seen.add(key)
        keys.append(key)
    truncated = total > len(keys) or len(raw_keys) > MAX_JS_STORAGE_KEYS
    return tuple(keys), truncated


def _scripts(raw: Any, page_url: str) -> tuple[tuple[JSScript, ...], bool]:
    if not isinstance(raw, list):
        return (), False
    truncated = len(raw) > MAX_JS_SCRIPTS
    scripts = []
    for item in raw[:MAX_JS_SCRIPTS]:
        if not isinstance(item, dict):
            truncated = True
            continue
        scripts.append(
            JSScript(
                src=sanitize_inspected_url(item.get("src"), page_url),
                type=printable_text(
                    item.get("type"), MAX_JS_SCRIPT_TYPE_BYTES
                ).lower(),
                inline=item.get("inline") is True,
            )
        )
    return tuple(scripts), truncated


def _stack_location(stack: Any) -> tuple[str, int, int]:
    if not isinstance(stack, str):
        return "", 0, 0
    stack = stack[:MAX_JS_STACK_BYTES]
    match = _STACK_LOCATION.search(stack)
    if match is None:
        return "", 0, 0
    return (
        match.group(1),
        bounded_int(int(match.group(2)), MAX_JS_ELEMENTS),
        bounded_int(int(match.group(3)), MAX_JS_ELEMENTS),
    )
