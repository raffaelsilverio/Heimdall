from __future__ import annotations

import unittest

from heimdall_browser.egress import EgressPolicy
from heimdall_browser.protocol import EgressEntry


def policy(*entries: EgressEntry) -> EgressPolicy:
    return EgressPolicy(tuple(entries))


def entry(effect: str, kind: str, value: str, ports: tuple[int, ...] = ()) -> EgressEntry:
    return EgressEntry(effect=effect, kind=kind, value=value, ports=ports)


class DomainPolicyTests(unittest.TestCase):
    def test_domain_requires_an_explicit_port(self) -> None:
        self.assertFalse(policy(entry("include", "domain", "app.example.test")).allows(
            "https://app.example.test/"
        ))
        allowed = policy(
            entry("include", "domain", "app.example.test", (443,))
        )
        self.assertTrue(allowed.allows("https://app.example.test/dashboard?tab=1"))
        self.assertFalse(allowed.allows("http://app.example.test/"))
        self.assertFalse(allowed.allows("https://app.example.test:8443/"))
        self.assertFalse(allowed.allows("https://other.example.test/"))

    def test_wildcard_domain_excludes_the_base_domain(self) -> None:
        allowed = policy(
            entry("include", "wildcard_domain", "example.test", (443,))
        )
        self.assertTrue(allowed.allows("https://api.example.test/"))
        self.assertFalse(allowed.allows("https://example.test/"))
        self.assertFalse(allowed.allows("https://example.test.evil.test/"))

    def test_domain_exclusion_wins(self) -> None:
        allowed = policy(
            entry("include", "wildcard_domain", "example.test", (443,)),
            entry("exclude", "domain", "admin.example.test"),
        )
        self.assertTrue(allowed.allows("https://api.example.test/"))
        self.assertFalse(allowed.allows("https://admin.example.test/"))

    def test_ip_and_cidr_entries(self) -> None:
        exact = policy(entry("include", "ip", "192.0.2.10", (443,)))
        self.assertTrue(exact.allows("https://192.0.2.10/"))
        self.assertFalse(exact.allows("https://192.0.2.11/"))

        subnet = policy(entry("include", "cidr", "192.0.2.0/24", (443,)))
        self.assertTrue(subnet.allows("https://192.0.2.200/"))
        self.assertFalse(subnet.allows("https://192.0.3.1/"))

    def test_ipv4_mapped_ipv6_target_matches_ipv4_entry(self) -> None:
        allowed = policy(entry("include", "ip", "192.0.2.10", (443,)))
        self.assertTrue(allowed.allows("https://[::ffff:192.0.2.10]/"))


class URLPolicyTests(unittest.TestCase):
    def test_root_url_entry_allows_every_path(self) -> None:
        allowed = policy(entry("include", "url", "https://app.example.test/"))
        self.assertTrue(allowed.allows("https://app.example.test/anything/here"))
        self.assertFalse(allowed.allows("http://app.example.test/"))

    def test_url_entry_pins_scheme_host_port_and_path(self) -> None:
        allowed = policy(entry("include", "url", "https://app.example.test/app"))
        self.assertTrue(allowed.allows("https://app.example.test/app"))
        self.assertTrue(allowed.allows("https://app.example.test/app/page"))
        self.assertFalse(allowed.allows("https://app.example.test/application"))
        self.assertFalse(allowed.allows("https://app.example.test/other"))
        self.assertFalse(allowed.allows("https://app.example.test:8443/app"))

    def test_trailing_slash_url_entry_is_a_prefix(self) -> None:
        allowed = policy(entry("include", "url", "https://app.example.test/app/"))
        self.assertTrue(allowed.allows("https://app.example.test/app/page"))
        self.assertFalse(allowed.allows("https://app.example.test/app"))

    def test_url_exclusion_is_path_scoped(self) -> None:
        allowed = policy(
            entry("include", "url", "https://app.example.test/"),
            entry("exclude", "url", "https://app.example.test/private"),
        )
        self.assertTrue(allowed.allows("https://app.example.test/public"))
        self.assertFalse(allowed.allows("https://app.example.test/private"))
        self.assertFalse(allowed.allows("https://app.example.test/private/data"))

    def test_query_strings_do_not_change_path_matching(self) -> None:
        allowed = policy(entry("include", "url", "https://app.example.test/app"))
        self.assertTrue(allowed.allows("https://app.example.test/app?token=secret"))

    def test_url_entry_ignores_the_scope_query_string(self) -> None:
        allowed = policy(
            entry("include", "url", "https://app.example.test/app?tenant=1")
        )
        self.assertTrue(allowed.allows("https://app.example.test/app?tenant=2"))


class TargetValidationTests(unittest.TestCase):
    def test_rejects_non_network_or_ambiguous_targets(self) -> None:
        allowed = policy(entry("include", "domain", "app.example.test", (443,)))
        for url in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
            "about:blank",
            "https://[::1/",
            "https://user:pass@app.example.test/",
            "https://app.example.test:99999/",
            "https:///missing-host",
            "",
        ):
            with self.subTest(url=url):
                self.assertFalse(allowed.allows(url))


if __name__ == "__main__":
    unittest.main()
