"""Versioned wire protocol shared with the Go core."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit

PROTOCOL_VERSION = "1"
MAX_BODY_BYTES = 16 * 1024
MAX_POLICY_REVISION = 1_000_000_000
MAX_URL_BYTES = 2048
MAX_OBSERVATIONS = 64
MAX_OBSERVATION_METHOD_BYTES = 16
MAX_EGRESS_ENTRIES = 64
MAX_EGRESS_VALUE_BYTES = 2048
MAX_EGRESS_PORTS = 16
MAX_REQUEST_HEADERS = 16
MAX_USER_AGENT_BYTES = 256
MAX_HEADER_NAME_BYTES = 64
MAX_HEADER_VALUE_BYTES = 512
MAX_ACTION_SELECTOR_BYTES = 512
MAX_ACTION_VALUE_BYTES = 1024
MAX_DOM_FORMS = 8
MAX_DOM_FIELDS = 32
MAX_DOM_CONTROLS = 64
MAX_DOM_TAG_BYTES = 16
MAX_DOM_NAME_BYTES = 128
MAX_DOM_TYPE_BYTES = 32
MAX_DOM_AUTOCOMPLETE_BYTES = 64
MAX_DOM_ELEMENTS = 1_000_000_000
MAX_JS_ISSUES = 32
MAX_JS_SCRIPTS = 32
MAX_JS_ELEMENTS = 1_000_000_000
MAX_JS_STORAGE_KEYS = 64
MAX_JS_KEY_BYTES = 128
MAX_JS_SCRIPT_TYPE_BYTES = 32
MAX_JS_ISSUE_NAME_BYTES = 64
MAX_JS_MESSAGE_BYTES = 4096
MAX_JS_STACK_BYTES = 8192
MAX_JS_SCAN_ELEMENTS = 5000

_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SCOPE_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")
_SESSION_KEYS = frozenset(
    {
        "program_id",
        "test_account_id",
        "scope_hash",
        "policy_revision",
        "request_profile",
        "egress_scope",
    }
)
_REQUEST_PROFILE_KEYS = frozenset({"user_agent", "headers"})
_HEADER_KEYS = frozenset({"name", "value"})
_NAVIGATION_KEYS = frozenset({"url"})
_ACTION_KINDS = frozenset({"click", "fill", "submit"})
_ACTION_BASE_KEYS = frozenset({"action", "selector"})
_ACTION_FILL_KEYS = frozenset({"action", "selector", "value"})
_EGRESS_SCOPE_KEYS = frozenset({"entries"})
_EGRESS_ENTRY_KEYS = frozenset({"effect", "type", "value", "ports"})
_EGRESS_EFFECTS = frozenset({"include", "exclude"})
_EGRESS_TYPES = frozenset({"domain", "wildcard_domain", "url", "ip", "cidr"})
_DOMAIN_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Reserved exactly as in the Go core's request profile: framing and credential
# headers stay owned by the transport, never by a program rule.
_RESERVED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-connection",
        "keep-alive",
        "upgrade",
        "trailer",
        "te",
        "expect",
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "user-agent",
    }
)


class ValidationError(ValueError):
    """A request body that must be rejected without echoing its contents."""

    code = "invalid_request"
    status = 400

    def __init__(self, message: str) -> None:
        super().__init__(message)


@dataclass(frozen=True)
class RequestHeader:
    name: str
    value: str


@dataclass(frozen=True)
class RequestProfile:
    """Mandatory program request identity applied to every browser request.

    Values are sent to the browser only; they are never returned in session
    metadata or written to logs.
    """

    user_agent: str
    headers: tuple[RequestHeader, ...]

    def header_dict(self) -> dict[str, str]:
        return {header.name: header.value for header in self.headers}


@dataclass(frozen=True)
class EgressEntry:
    """One normalized program scope entry used to guard browser egress.

    The core sends its normalized active scope so the worker can abort requests
    and redirects that leave it. The worker never broadens this policy and the
    core remains authoritative for top-level navigation authorization.
    """

    effect: str
    kind: str
    value: str
    ports: tuple[int, ...]


@dataclass(frozen=True)
class SessionRequest:
    program_id: str
    test_account_id: str
    scope_hash: str
    policy_revision: int
    profile: RequestProfile
    egress: tuple[EgressEntry, ...]


@dataclass(frozen=True)
class Session:
    session_id: str
    request: SessionRequest
    created_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "program_id": self.request.program_id,
            "test_account_id": self.request.test_account_id,
            "scope_hash": self.request.scope_hash,
            "policy_revision": self.request.policy_revision,
            "created_at": self.created_at.astimezone(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }


@dataclass(frozen=True)
class ObservedRequest:
    """One secret-free network observation: no headers, bodies, or cookies."""

    method: str
    url: str
    status: int
    redirect: bool
    blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "redirect": self.redirect,
            "blocked": self.blocked,
        }


@dataclass(frozen=True)
class Navigation:
    """Secret-free outcome of one top-level navigation.

    ``requests`` carries bounded request/response metadata observed while the
    navigation settled. It never carries headers, bodies, cookies, or
    credentials; ``truncated`` reports that the observation cap was reached.
    """

    url: str
    status: int
    requests: tuple[ObservedRequest, ...] = ()
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status,
            "requests": [request.to_dict() for request in self.requests],
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class Action:
    """One authorized page interaction.

    ``value`` is the text typed by ``fill``. It is commonly a credential, so it
    is excluded from the dataclass repr and never returned in any response or
    written to a log.
    """

    kind: str
    selector: str
    value: str = field(default="", repr=False)


@dataclass(frozen=True)
class ActionOutcome:
    """Secret-free outcome of one page interaction.

    ``navigated`` reports whether the action caused a document navigation.
    ``requests`` carries the same bounded, secret-free observations as a
    navigation; the action selector and fill value are never echoed.
    """

    url: str
    navigated: bool
    requests: tuple[ObservedRequest, ...] = ()
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "navigated": self.navigated,
            "requests": [request.to_dict() for request in self.requests],
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class DOMField:
    """Structural metadata for one form control.

    Only the name, type, and HTML state flags are exposed. Values, placeholders,
    labels, text content, and arbitrary attributes are never collected.
    """

    name: str
    type: str
    required: bool
    disabled: bool
    autocomplete: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type,
            "required": self.required,
            "disabled": self.disabled,
            "autocomplete": self.autocomplete,
        }


@dataclass(frozen=True)
class DOMForm:
    action: str
    method: str
    fields: tuple[DOMField, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "method": self.method,
            "fields": [field.to_dict() for field in self.fields],
        }


@dataclass(frozen=True)
class DOMControl:
    tag: str
    type: str
    name: str
    url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "type": self.type,
            "name": self.name,
            "url": self.url,
        }


@dataclass(frozen=True)
class DOMCounts:
    forms: int
    inputs: int
    buttons: int
    links: int
    selects: int
    textareas: int
    scripts: int
    iframes: int

    def to_dict(self) -> dict[str, int]:
        return {
            "forms": self.forms,
            "inputs": self.inputs,
            "buttons": self.buttons,
            "links": self.links,
            "selects": self.selects,
            "textareas": self.textareas,
            "scripts": self.scripts,
            "iframes": self.iframes,
        }


@dataclass(frozen=True)
class DOMSnapshot:
    """Bounded, secret-free structural snapshot of the current page.

    The snapshot never contains page text, control values, cookies, storage, or
    arbitrary attributes. URLs are sanitized and lists are capped; ``truncated``
    reports that a cap was reached.
    """

    url: str
    elements: int
    counts: DOMCounts
    forms: tuple[DOMForm, ...]
    controls: tuple[DOMControl, ...]
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "elements": self.elements,
            "counts": self.counts.to_dict(),
            "forms": [form.to_dict() for form in self.forms],
            "controls": [control.to_dict() for control in self.controls],
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class JSIssue:
    """Secret-free metadata for one captured JavaScript error.

    The page-controlled message and stack are hashed immediately and never
    stored or returned. Only the digest, error class name, and sanitized
    location cross the wire.
    """

    kind: str
    name: str
    source: str
    line: int
    column: int
    message_sha256: str
    stack_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "source": self.source,
            "line": self.line,
            "column": self.column,
            "message_sha256": self.message_sha256,
            "stack_sha256": self.stack_sha256,
        }


@dataclass(frozen=True)
class JSScript:
    src: str
    type: str
    inline: bool

    def to_dict(self) -> dict[str, Any]:
        return {"src": self.src, "type": self.type, "inline": self.inline}


@dataclass(frozen=True)
class JSStorage:
    """Storage metadata: keys only, never values."""

    local_keys: tuple[str, ...]
    session_keys: tuple[str, ...]
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "local_keys": list(self.local_keys),
            "session_keys": list(self.session_keys),
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class JavaScriptSnapshot:
    """Bounded, secret-free JavaScript and storage inspection snapshot."""

    url: str
    issues: tuple[JSIssue, ...]
    issue_count: int
    storage: JSStorage
    scripts: tuple[JSScript, ...]
    inline_handler_elements: int
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "issues": [issue.to_dict() for issue in self.issues],
            "issue_count": self.issue_count,
            "storage": self.storage.to_dict(),
            "scripts": [script.to_dict() for script in self.scripts],
            "inline_handler_elements": self.inline_handler_elements,
            "truncated": self.truncated,
        }


def _require_object(payload: Any) -> Mapping[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationError("body must be a JSON object")
    return payload


def _canonical_identifier(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        raise ValidationError(f"{key} must be a string")
    if not _ID_PATTERN.fullmatch(value):
        raise ValidationError(f"{key} is not a canonical identifier")
    return value


def parse_session_request(payload: Any) -> SessionRequest:
    body = _require_object(payload)
    if set(body) != _SESSION_KEYS:
        raise ValidationError(
            "body must contain exactly program_id, test_account_id, scope_hash, "
            "policy_revision, request_profile, and egress_scope"
        )
    program_id = _canonical_identifier(body, "program_id")
    test_account_id = _canonical_identifier(body, "test_account_id")
    scope_hash = body.get("scope_hash")
    if not isinstance(scope_hash, str) or not _SCOPE_HASH_PATTERN.fullmatch(scope_hash):
        raise ValidationError("scope_hash must be 64 lowercase hexadecimal characters")
    policy_revision = body.get("policy_revision")
    if (
        isinstance(policy_revision, bool)
        or not isinstance(policy_revision, int)
        or not 1 <= policy_revision <= MAX_POLICY_REVISION
    ):
        raise ValidationError(
            f"policy_revision must be an integer between 1 and {MAX_POLICY_REVISION}"
        )
    return SessionRequest(
        program_id=program_id,
        test_account_id=test_account_id,
        scope_hash=scope_hash,
        policy_revision=policy_revision,
        profile=parse_request_profile(body.get("request_profile")),
        egress=parse_egress_scope(body.get("egress_scope")),
    )


def parse_request_profile(payload: Any) -> RequestProfile:
    body = _require_object(payload)
    if set(body) != _REQUEST_PROFILE_KEYS:
        raise ValidationError("request_profile must contain exactly user_agent and headers")
    user_agent = _printable_value(body.get("user_agent"), "user_agent", MAX_USER_AGENT_BYTES)
    raw_headers = body.get("headers")
    if not isinstance(raw_headers, list):
        raise ValidationError("request_profile.headers must be a list")
    if len(raw_headers) > MAX_REQUEST_HEADERS:
        raise ValidationError(
            f"request_profile.headers must contain at most {MAX_REQUEST_HEADERS} headers"
        )
    headers: list[RequestHeader] = []
    seen: set[str] = set()
    for raw_header in raw_headers:
        header = _require_object(raw_header)
        if set(header) != _HEADER_KEYS:
            raise ValidationError("each request header must contain exactly name and value")
        name = header.get("name")
        if not isinstance(name, str) or not _HEADER_NAME_PATTERN.fullmatch(name):
            raise ValidationError("request header name is not a valid HTTP token")
        lowered = name.lower()
        if lowered in _RESERVED_HEADERS:
            raise ValidationError(
                f"request header {name!r} is managed by the transport and cannot be configured"
            )
        if lowered in seen:
            raise ValidationError(f"request header {name!r} is configured more than once")
        seen.add(lowered)
        value = _printable_value(
            header.get("value"), f"request header {name!r} value", MAX_HEADER_VALUE_BYTES
        )
        headers.append(RequestHeader(name=name, value=value))
    return RequestProfile(user_agent=user_agent, headers=tuple(headers))


def _printable_value(value: Any, label: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    if not 1 <= len(value) <= maximum:
        raise ValidationError(f"{label} must be between 1 and {maximum} bytes")
    if value != value.strip(" "):
        raise ValidationError(f"{label} must not have leading or trailing spaces")
    if not value.strip(" "):
        raise ValidationError(f"{label} must not be empty")
    for character in value:
        if not 0x20 <= ord(character) <= 0x7E:
            raise ValidationError(f"{label} must contain printable ASCII bytes only")
    return value


def parse_egress_scope(payload: Any) -> tuple[EgressEntry, ...]:
    body = _require_object(payload)
    if set(body) != _EGRESS_SCOPE_KEYS:
        raise ValidationError("egress_scope must contain exactly entries")
    raw_entries = body.get("entries")
    if not isinstance(raw_entries, list):
        raise ValidationError("egress_scope.entries must be a list")
    if not 1 <= len(raw_entries) <= MAX_EGRESS_ENTRIES:
        raise ValidationError(
            f"egress_scope.entries must contain between 1 and {MAX_EGRESS_ENTRIES} entries"
        )
    entries: list[EgressEntry] = []
    has_include = False
    for raw_entry in raw_entries:
        entry = _parse_egress_entry(raw_entry)
        if entry.effect == "include":
            has_include = True
        entries.append(entry)
    if not has_include:
        raise ValidationError("egress_scope must contain at least one include entry")
    return tuple(entries)


def _parse_egress_entry(payload: Any) -> EgressEntry:
    body = _require_object(payload)
    keys = set(body)
    if keys not in (_EGRESS_ENTRY_KEYS, _EGRESS_ENTRY_KEYS - {"ports"}):
        raise ValidationError(
            "each egress entry must contain exactly effect, type, value, and optional ports"
        )
    effect = body.get("effect")
    if effect not in _EGRESS_EFFECTS:
        raise ValidationError("egress entry effect must be include or exclude")
    kind = body.get("type")
    if kind not in _EGRESS_TYPES:
        raise ValidationError("egress entry type is not supported")
    value = _scope_value(body.get("value"), kind)
    ports = _scope_ports(body.get("ports", []))
    return EgressEntry(effect=effect, kind=kind, value=value, ports=ports)


def _scope_value(value: Any, kind: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_EGRESS_VALUE_BYTES:
        raise ValidationError(
            f"egress entry value must be between 1 and {MAX_EGRESS_VALUE_BYTES} bytes"
        )
    for character in value:
        if not 0x21 <= ord(character) <= 0x7E:
            raise ValidationError("egress entry value must contain printable ASCII bytes only")
    if kind in ("domain", "wildcard_domain"):
        return _scope_domain(value, kind)
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValidationError("egress entry ip address is not valid") from exc
    if kind == "cidr":
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise ValidationError("egress entry cidr range is not valid") from exc
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - validates the port
    except ValueError as exc:
        raise ValidationError("egress entry url is not valid") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValidationError("egress entry url must be an absolute http(s) URL")
    if parts.username is not None or parts.password is not None:
        raise ValidationError("egress entry url must not include credentials")
    if parts.fragment:
        raise ValidationError("egress entry url must not include a fragment")
    return value


def _scope_domain(value: str, kind: str) -> str:
    if kind == "wildcard_domain":
        if value.startswith("*."):
            value = value[2:]
        if "*" in value:
            raise ValidationError("egress wildcard domain supports only a leading '*.'")
    if "*" in value or "/" in value or ":" in value:
        raise ValidationError("egress entry domain is not a DNS name")
    domain = value.lower().rstrip(".")
    if not 1 <= len(domain) <= 253:
        raise ValidationError("egress entry domain must be between 1 and 253 characters")
    for label in domain.split("."):
        if len(label) > 63 or not _DOMAIN_LABEL_PATTERN.fullmatch(label):
            raise ValidationError("egress entry domain is not a valid DNS name")
    return domain


def _scope_ports(value: Any) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise ValidationError("egress entry ports must be a list")
    if len(value) > MAX_EGRESS_PORTS:
        raise ValidationError(
            f"egress entry ports must contain at most {MAX_EGRESS_PORTS} ports"
        )
    ports: set[int] = set()
    for port in value:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValidationError("egress entry ports must be integers between 1 and 65535")
        ports.add(port)
    return tuple(sorted(ports))


def parse_navigation_request(payload: Any) -> str:
    body = _require_object(payload)
    if set(body) != _NAVIGATION_KEYS:
        raise ValidationError("body must contain exactly url")
    return validate_navigation_url(body.get("url"))


def validate_navigation_url(url: Any) -> str:
    if not isinstance(url, str):
        raise ValidationError("url must be a string")
    if not 1 <= len(url) <= MAX_URL_BYTES:
        raise ValidationError(f"url must be between 1 and {MAX_URL_BYTES} bytes")
    for character in url:
        if not 0x21 <= ord(character) <= 0x7E:
            raise ValidationError("url must contain printable ASCII bytes only")
    if "\\" in url:
        raise ValidationError("url must not contain backslashes")
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        parts.port  # noqa: B018 - validates the port
    except ValueError as exc:
        raise ValidationError("url is not a valid absolute URL") from exc
    if parts.scheme not in ("http", "https"):
        raise ValidationError("url must use http or https")
    if not hostname:
        raise ValidationError("url must include a host")
    if parts.username is not None or parts.password is not None:
        raise ValidationError("url must not include credentials")
    return url


def parse_action_request(payload: Any) -> Action:
    body = _require_object(payload)
    kind = body.get("action")
    if kind not in _ACTION_KINDS:
        raise ValidationError("action must be click, fill, or submit")
    expected = _ACTION_FILL_KEYS if kind == "fill" else _ACTION_BASE_KEYS
    if set(body) != expected:
        raise ValidationError("action body has unexpected fields for the requested action")
    selector = _action_selector(body.get("selector"))
    value = ""
    if kind == "fill":
        value = _action_value(body.get("value"))
    return Action(kind=kind, selector=selector, value=value)


def _action_selector(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("selector must be a string")
    if not 1 <= len(value) <= MAX_ACTION_SELECTOR_BYTES:
        raise ValidationError(
            f"selector must be between 1 and {MAX_ACTION_SELECTOR_BYTES} bytes"
        )
    if value != value.strip(" "):
        raise ValidationError("selector must not have leading or trailing spaces")
    for character in value:
        if not 0x20 <= ord(character) <= 0x7E:
            raise ValidationError("selector must contain printable ASCII bytes only")
    return value


def _action_value(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("value must be a string")
    if len(value) > MAX_ACTION_VALUE_BYTES:
        raise ValidationError(
            f"value must be at most {MAX_ACTION_VALUE_BYTES} bytes"
        )
    for character in value:
        if not 0x20 <= ord(character) <= 0x7E:
            raise ValidationError("value must contain printable ASCII bytes only")
    return value


def _reject_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant {value}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key}")
        result[key] = value
    return result


def decode_json(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValidationError("body must be valid UTF-8 JSON") from exc
    try:
        return json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_no_duplicate_keys,
        )
    except (ValueError, TypeError) as exc:
        raise ValidationError("body must be a single JSON value") from exc


def error_payload(code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}
