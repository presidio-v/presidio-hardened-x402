# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Destination guard: refuse requests to non-public network addresses.

Shared by the MPA webhook SSRF defence and the LLM tool adapters. Two rules
make it different from ``ipaddress.ip_address(x).is_global``:

- IPv6 forms that embed an IPv4 address (IPv4-mapped ``::ffff:a.b.c.d``,
  IPv4-compatible ``::a.b.c.d``, well-known NAT64 ``64:ff9b::/96``, 6to4
  ``2002::/16``) are judged by the embedded IPv4 address. The local-use NAT64
  prefix ``64:ff9b:1::/48`` is blocked outright: RFC 6052 places the IPv4 bits
  of a /48 prefix around the u-octet, and a local translator has no public role. Python's own
  handling of mapped addresses differs between 3.11/3.12 and 3.13.
- ``is_global`` is not used: it reports multicast (``224.0.0.1``), site-local
  (``fec0::1``) and NAT64 prefixes as global. The predicates below are explicit.

Hostnames are not IP addresses; :func:`ip_is_blocked` returns ``False`` for
them, and callers resolve them with :func:`resolve_checked` first.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket

import httpx

__all__ = [
    "BlockedDestinationError",
    "GuardedTransport",
    "ip_is_blocked",
    "resolve_checked",
]

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Ranges the stdlib predicates miss or that vary by Python version.
_EXTRA_BLOCKED: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),  # "this network"
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT shared address space
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("fc00::/7"),  # unique local
    ipaddress.ip_network("fec0::/10"),  # site-local (deprecated)
    ipaddress.ip_network("2001::/32"),  # Teredo
    ipaddress.ip_network("64:ff9b:1::/48"),  # local-use NAT64 (RFC 8215)
)

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")


class BlockedDestinationError(ValueError):
    """A request destination is a non-public address, or could not be checked."""


def _embedded_ipv4(addr: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr in _NAT64:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    if addr in _IPV4_COMPATIBLE and int(addr) > 1:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return None


def _blocked(addr: _IPAddress) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(addr)
        if embedded is not None:
            return _blocked(embedded)
        if addr.is_site_local:
            return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or any(addr in net for net in _EXTRA_BLOCKED if net.version == addr.version)
    )


def ip_is_blocked(addr_str: str) -> bool:
    """True when *addr_str* is an IP address outside the public unicast space.

    A zone index (``fe80::1%eth0``) is stripped first. Strings that are not IP
    addresses (hostnames) return ``False``.
    """
    try:
        addr = ipaddress.ip_address(addr_str.split("%", 1)[0])
    except ValueError:
        return False
    return _blocked(addr)


async def resolve_checked(host: str, port: int = 443) -> tuple[str, ...]:
    """Resolve *host* and raise if any A/AAAA record is blocked.

    Returns the checked addresses, so the caller can connect to one of them
    instead of letting the HTTP client resolve the name a second time (DNS
    rebinding). Resolution runs on the loop's executor, so a slow DNS server
    cannot stall the event loop.
    """
    if ip_is_blocked(host):
        raise BlockedDestinationError("destination address is not public")
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        pass
    else:
        return (host,)
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedDestinationError("destination host did not resolve") from exc
    addresses: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if ip_is_blocked(addr):
            raise BlockedDestinationError("destination host resolves to a non-public address")
        addresses.append(addr)
    if not addresses:
        raise BlockedDestinationError("destination host did not resolve")
    return tuple(dict.fromkeys(addresses))


class GuardedTransport(httpx.AsyncBaseTransport):
    """An httpx transport that only connects to checked public addresses.

    Each request's host is resolved once, every address is checked, and the
    connection goes to a checked address (tried in order). TLS still verifies the
    certificate against the original hostname (``sni_hostname``), and the
    ``Host`` header keeps the name. Only ``https`` is accepted.

    Connections are not kept alive: after the rewrite the connection pool is
    keyed by IP, so a pooled TLS connection opened for one hostname would carry
    a later request for another hostname at the same IP without checking that
    name's certificate. A caller-supplied *inner* transport must keep the same
    property (no keep-alive, or one transport per hostname).
    """

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None) -> None:
        self._inner = inner or httpx.AsyncHTTPTransport(
            limits=httpx.Limits(max_keepalive_connections=0)
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            raise BlockedDestinationError("only https destinations are allowed")
        # The ASCII (IDNA) host is what the Host header carries; resolve and verify
        # that same name, not a re-encoding of the Unicode form.
        host = request.url.raw_host.decode("ascii")
        addresses = await resolve_checked(host, request.url.port or 443)
        if addresses == (host,):
            return await self._inner.handle_async_request(request)
        last_error: httpx.ConnectError | None = None
        for address in addresses:
            pinned = httpx.Request(
                request.method,
                request.url.copy_with(host=address),
                headers=request.headers,
                stream=request.stream,
                extensions={**request.extensions, "sni_hostname": host},
            )
            try:
                return await self._inner.handle_async_request(pinned)
            except httpx.ConnectError as exc:
                last_error = exc
        assert last_error is not None  # noqa: S101 - addresses is never empty
        raise last_error

    async def aclose(self) -> None:
        await self._inner.aclose()
