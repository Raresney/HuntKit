"""Scope matching: which hosts and networks a program authorises.

This is the one place that decides whether a target is in scope. Workspaces
delegate to it, and the policy gateway runs it as the first check on every
action.

Patterns accept a leading ``*.`` wildcard (``*.example.com`` matches the apex
and any subdomain) and ``a.b.c.d/n`` CIDR networks (an IP host matches when it
falls inside the range). With no in-scope patterns defined, everything not
explicitly excluded is in scope.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Scope:
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()

    @classmethod
    def of(cls, include: Iterable[str], exclude: Iterable[str]) -> Scope:
        return cls(tuple(include), tuple(exclude))

    def is_empty(self) -> bool:
        return not (self.include or self.exclude)

    def allows_host(self, host: str) -> bool:
        """True if ``host`` matches an in-scope pattern and no out-of-scope one."""
        if any(match(host, p) for p in self.exclude):
            return False
        if not self.include:
            return True
        return any(match(host, p) for p in self.include)

    def allows_network(self, cidr: str) -> bool:
        """True if an IP/CIDR seed is authorised.

        A seed network is in scope when no out-of-scope network overlaps it
        and, if any IP/CIDR in-scope entry exists, the seed falls entirely
        inside one. A range seed can never reach beyond what scope allows.
        """
        net = as_network(cidr)
        if net is None:
            return False
        for p in self.exclude:
            other = as_network(p)
            if other is not None and other.version == net.version and net.overlaps(other):
                return False
        if not self.include:
            return True
        nets = [n for n in (as_network(p) for p in self.include) if n is not None]
        return any(covers(n, net) for n in nets)

    def allows(self, target: str) -> bool:
        """Scope check for a gateway target: a CIDR seed or a single host."""
        if "/" in target:
            return self.allows_network(target)
        return self.allows_host(target)


def as_network(value: str) -> Network | None:
    """Parse a scope entry as an IP network, or None if it is not one."""
    value = value.strip()
    if "/" not in value and not looks_like_ip(value):
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def covers(outer: Network, inner: Network) -> bool:
    """True if network ``inner`` lies entirely within network ``outer``."""
    if outer.version != inner.version:
        return False
    return int(outer.network_address) <= int(inner.network_address) and int(
        inner.broadcast_address
    ) <= int(outer.broadcast_address)


def match(host: str, pattern: str) -> bool:
    host = host.lower().strip()
    pattern = pattern.lower().strip()
    if "/" in pattern:  # CIDR network: host must be an IP inside it
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host == pattern[2:] or host.endswith(suffix)
    return host == pattern
