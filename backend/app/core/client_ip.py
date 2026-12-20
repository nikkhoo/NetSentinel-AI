"""Client IP resolution behind reverse proxies (DECISIONS.md D-028).

`X-Forwarded-For` is honoured only when the direct peer is inside a configured trusted-proxy network.
Everything else (untrusted peer, empty trust list, malformed header) falls back to the direct peer address.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence

from starlette.requests import Request

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
TrustedProxies = tuple[Network, ...]

# Defensive limits for the forwarded chain: real chains are one to three hops.
MAX_FORWARDED_HEADER_CHARS = 1024
MAX_FORWARDED_HOPS = 20


def parse_trusted_proxies(cidrs: Iterable[str]) -> TrustedProxies:
    """Parse already-validated CIDR strings (see Settings.trusted_proxy_cidrs) into networks."""
    return tuple(ipaddress.ip_network(item, strict=True) for item in cidrs)


def parse_ip(value: str) -> IPAddress | None:
    """Strictly parse a bare IP address (no port, brackets or zone id). IPv4-mapped IPv6 becomes IPv4."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_trusted(ip: IPAddress, trusted: TrustedProxies) -> bool:
    return any(ip.version == net.version and ip in net for net in trusted)


def resolve_client_ip(peer: str | None, forwarded_for: Sequence[str], trusted: TrustedProxies) -> str | None:
    """Return the client IP as a string, or None when even the direct peer is not an IP address.

    `forwarded_for` holds the values of every X-Forwarded-For header line. The chain is walked from the right,
    skipping trusted proxies; the first untrusted address is the client. Walking from the left would let a
    client forge the address by sending its own header.
    """
    peer_ip = parse_ip(peer) if peer else None
    if peer_ip is None:
        return None
    if not trusted or not _is_trusted(peer_ip, trusted):
        return str(peer_ip)
    joined = ",".join(forwarded_for)
    if not joined.strip() or len(joined) > MAX_FORWARDED_HEADER_CHARS:
        return str(peer_ip)
    entries = [part.strip() for part in joined.split(",")]
    if len(entries) > MAX_FORWARDED_HOPS:
        return str(peer_ip)
    chain = [parse_ip(entry) if entry else None for entry in entries]
    if any(ip is None for ip in chain):
        return str(peer_ip)  # malformed header: ignore it entirely
    for ip in reversed(chain):
        assert ip is not None
        if not _is_trusted(ip, trusted):
            return str(ip)
    first = chain[0]
    assert first is not None
    return str(first)


def client_ip_from_request(request: Request) -> str | None:
    trusted: TrustedProxies = getattr(request.app.state, "trusted_proxies", ())
    peer = request.client.host if request.client else None
    return resolve_client_ip(peer, request.headers.getlist("x-forwarded-for"), trusted)
