# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import asyncio

import pytest

from openjail import egress


def test_normalize_host():
    assert egress.normalize_host("Example.COM.") == "example.com"
    assert egress.normalize_host("пример.рф") == "xn--e1afmkfd.xn--p1ai"
    for bad in ("", "a b", "user@host", "a/b", "-bad.com", "a..b"):
        with pytest.raises(egress.EgressError):
            egress.normalize_host(bad)


def test_wildcard_matches_subdomains_only():
    rule = egress.parse_rule("*.example.com")
    assert rule.matches("api.example.com")
    assert not rule.matches("example.com")
    assert not rule.matches("badexample.com")


def test_exact_rule_does_not_match_subdomains():
    rule = egress.parse_rule("api.example.com")
    assert rule.matches("api.example.com")
    assert not rule.matches("x.api.example.com")


def test_ip_literals_are_rejected():
    with pytest.raises(egress.EgressError, match="IP literals"):
        egress.parse_rule("1.2.3.4")
    with pytest.raises(egress.EgressError):
        egress.parse_rule("[::1]")


def test_policy_subset():
    assert egress.find_uncovered(["*.example.com"], ["api.example.com"]) is None
    assert egress.find_uncovered(["*.example.com"], ["example.com"]) == "example.com"
    assert egress.find_uncovered(["api.example.com"], ["*.example.com"]) == "*.example.com"
    assert egress.find_uncovered([], ["api.example.com"]) == "api.example.com"


def test_allowlist_permits_host_and_port():
    allow = egress.Allowlist.from_patterns(
        ["api.example.com", "*.npmjs.org"], [443], False
    )
    assert allow.permits("api.example.com", 443)
    assert allow.permits("registry.npmjs.org", 443)
    assert not allow.permits("api.example.com", 80)
    assert not allow.permits("evil.example", 443)


def test_resolve_pinned_rejects_private_by_default():
    async def scenario():
        with pytest.raises(egress.Denied, match="non-public"):
            await egress.resolve_pinned("localhost", 80, allow_private=False)
        pinned = await egress.resolve_pinned("localhost", 80, allow_private=True)
        assert pinned

    asyncio.run(scenario())
