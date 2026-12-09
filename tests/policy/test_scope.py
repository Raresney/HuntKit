"""Scope matching, moved out of the workspace into huntkit.policy.scope."""

from __future__ import annotations

from huntkit.policy.scope import Scope, as_network, covers, match


def test_wildcard_and_exclusion():
    s = Scope.of(["*.example.com"], ["admin.example.com"])
    assert s.allows_host("example.com")
    assert s.allows_host("API.Example.com")
    assert not s.allows_host("admin.example.com")
    assert not s.allows_host("badexample.com")


def test_empty_scope_allows_everything_not_excluded():
    assert Scope().is_empty()
    assert Scope().allows_host("anything.org")
    assert not Scope.of([], ["x.org"]).allows_host("x.org")


def test_allows_dispatches_on_cidr():
    s = Scope.of(["10.0.0.0/16"], [])
    assert s.allows("10.0.3.0/24")
    assert not s.allows("10.1.0.0/24")
    assert s.allows("10.0.0.9")
    assert not s.allows("example.com")


def test_network_rules():
    s = Scope.of(["10.0.0.0/16", "*.example.com"], ["10.0.5.0/24"])
    assert not s.allows_network("10.0.5.128/25")  # overlaps an exclusion
    assert not s.allows_network("not-a-net")
    assert Scope.of([], []).allows_network("192.0.2.0/24")
    assert not Scope.of(["*.example.com"], []).allows_network("192.0.2.0/24")


def test_helpers():
    assert as_network("example.com") is None
    assert as_network("10.0.0.300/8") is None
    v4, v6 = as_network("10.0.0.0/8"), as_network("::1/128")
    assert v4 is not None and v6 is not None
    assert not covers(v4, v6)
    assert not match("example.com", "10.0.0.0/8")
