"""Versioned wire protocol shared with the Go core."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit

PROTOCOL_VERSION = "1"
MAX_BODY_BYTES = 16 * 1024
MAX_POLICY_REVISION = 1_000_000_000
MAX_URL_BYTES = 2048
MAX_REQUEST_HEADERS = 16
MAX_USER_AGENT_BYTES = 256
MAX_HEADER_NAME_BYTES = 64
MAX_HEADER_VALUE_BYTES = 512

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
    }
)
_REQUEST_PROFILE_KEYS = frozenset({"user_agent", "headers"})
_HEADER_KEYS = frozenset({"name", "value"})
_NAVIGATION_KEYS = frozenset({"url"})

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
class SessionRequest:
    program_id: str
    test_account_id: str
    scope_hash: str
    policy_revision: int
    profile: RequestProfile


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
class Navigation:
    """Secret-free outcome of one top-level navigation."""

    url: str
    status: int

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "status": self.status}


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
            "policy_revision, and request_profile"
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
