"""Defense-in-depth enforcement of the program's active scope in the worker.

The Go core remains authoritative: it authorizes every top-level navigation and
closes the session if the final URL leaves the scope. This module adds a second
barrier so subresources, redirects, and any other browser request can only reach
origins the core already authorized. It mirrors the core's active-URL rules:

* only absolute ``http``/``https`` URLs without credentials are network targets;
* domain, wildcard-domain, IP, and CIDR entries require explicit ports;
* URL entries pin scheme, host, port, and path;
* exclusions win, including path-specific URL exclusions.

When the two implementations ever disagree the worker is the stricter one, so a
bug here cannot widen what the core authorized.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Optional, Tuple
from urllib.parse import unquote, urlsplit

from .protocol import EgressEntry

_HTTP_SCHEMES = frozenset({"http", "https"})


def _normalize_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _address(value: str) -> Optional[Any]:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _entry_host(entry: EgressEntry) -> Optional[str]:
    if entry.kind != "url":
        return _normalize_host(entry.value)
    try:
        parts = urlsplit(entry.value)
        hostname = parts.hostname
    except ValueError:
        return None
    return _normalize_host(hostname) if hostname else None


def _entry_matches_host(entry: EgressEntry, host: str) -> bool:
    if entry.kind == "domain":
        return host == _normalize_host(entry.value)
    if entry.kind == "wildcard_domain":
        base = _normalize_host(entry.value)
        return host != base and host.endswith("." + base)
    if entry.kind == "url":
        return host == _entry_host(entry)
    if entry.kind == "ip":
        address, expected = _address(host), _address(entry.value)
        return address is not None and expected is not None and address == expected
    if entry.kind == "cidr":
        address = _address(host)
        if address is None:
            return False
        try:
            return address in ipaddress.ip_network(entry.value, strict=False)
        except ValueError:
            return False
    return False


def _port_allowed(ports: Tuple[int, ...], port: int) -> bool:
    return not ports or port in ports


def _path_matches(target_path: str, scope_value: str) -> bool:
    try:
        scope_path = unquote(urlsplit(scope_value).path)
    except ValueError:
        return False
    if scope_path == "":
        scope_path = "/"
    target_path = unquote(target_path) or "/"
    if scope_path == "/":
        return target_path.startswith("/")
    if scope_path.endswith("/"):
        return target_path.startswith(scope_path)
    return target_path == scope_path or target_path.startswith(scope_path + "/")


def _parse_target(url: str) -> Optional[Tuple[str, str, int, str]]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in _HTTP_SCHEMES or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    if not 1 <= port <= 65535:
        return None
    return parts.scheme, _normalize_host(parts.hostname), port, parts.path


def _entry_url_matches(entry: EgressEntry, scheme: str, host: str, port: int, path: str) -> bool:
    try:
        scope = urlsplit(entry.value)
        scope_port = scope.port
    except ValueError:
        return False
    if scope.scheme not in _HTTP_SCHEMES:
        return False
    if scope_port is None:
        scope_port = 443 if scope.scheme == "https" else 80
    if scheme != scope.scheme or host != _normalize_host(scope.hostname or "") or port != scope_port:
        return False
    return _path_matches(path, entry.value)


class EgressPolicy:
    """Immutable allow/deny policy derived from the program's active scope."""

    def __init__(self, entries: Tuple[EgressEntry, ...]) -> None:
        self._entries = entries

    def allows(self, url: str) -> bool:
        target = _parse_target(url)
        if target is None:
            return False
        scheme, host, port, path = target

        allowed = False
        for entry in self._entries:
            if not _entry_matches_host(entry, host) or not _port_allowed(entry.ports, port):
                continue
            if entry.effect == "exclude":
                if entry.kind != "url" or _path_matches(path, entry.value):
                    return False
                continue
            if entry.effect != "include":
                continue
            if entry.kind == "url" and not _entry_url_matches(entry, scheme, host, port, path):
                continue
            allowed = True
        if not allowed:
            return False

        # Active-URL rule: domain, wildcard-domain, IP and CIDR entries need an
        # explicit port, and URL entries must match exactly.
        for entry in self._entries:
            if entry.effect != "include" or not _entry_matches_host(entry, host):
                continue
            if entry.kind == "url":
                if _entry_url_matches(entry, scheme, host, port, path) and _port_allowed(
                    entry.ports, port
                ):
                    return True
                continue
            if entry.ports and port in entry.ports:
                return True
        return False
