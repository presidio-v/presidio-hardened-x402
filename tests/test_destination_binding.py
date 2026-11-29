"""Destination binding (0.16.0, PR 1).

* 11-29 medium ``adapters-llm-url-method-unvalidated-fetch-sink`` (11-01 low #7):
  the LangChain/CrewAI tools sent any model-chosen URL and method and could not
  enable the payee controls. Tested on the framework-free ``AdapterCore``.
* 11-01 low #9 ``mpa-ssrf-blocklist-ipv4-mapped-ipv6-gap``: the shared
  ``_netguard`` predicate.
* 11-29 low N1 ``gateway-base-url-relative-origin-empty-bypasses-wallet-allowlist``.
"""

from __future__ import annotations

import asyncio
import json
import socket

import httpx
import pytest

from presidio_x402 import HardenedX402Client
from presidio_x402._netguard import (
    BlockedDestinationError,
    GuardedTransport,
    ip_is_blocked,
    resolve_checked,
)
from presidio_x402._types import PaymentDetails, PaymentResponse
from presidio_x402.adapters._guard import AdapterCore, split_client_options
from presidio_x402.audit_log import NullAuditWriter
from presidio_x402.exceptions import X402PaymentError
from presidio_x402.mpa import _ip_is_blocked

ORIGIN = "https://api.example.com"
URL = ORIGIN + "/v1/data"
LEGIT = "0x1111111111111111111111111111111111111111"
ATTACKER = "0x000000000000000000000000000000000000dead"
CAP = {"max_per_call_usd": 1.0, "daily_limit_usd": 5.0}


def _offer(resource: str, pay_to: str = LEGIT, amount: str = "0.01") -> str:
    return json.dumps(
        {
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "base-sepolia",
                    "maxAmountRequired": amount,
                    "resource": resource,
                    "payTo": pay_to,
                    "currency": "USDC",
                    "requiredDeadlineSeconds": 300,
                }
            ]
        }
    )


def _signer(signed: list[PaymentDetails]):
    async def _sign(details: PaymentDetails) -> PaymentResponse:
        signed.append(details)
        return PaymentResponse(token="tok", details=details)  # noqa: S106 - test stub

    return _sign


class _Recorder:
    """MockTransport handler: 402 with *offer* until X-PAYMENT is sent."""

    def __init__(self, offer: str | None = None) -> None:
        self.offer = offer
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.offer is not None and "X-PAYMENT" not in request.headers:
            return httpx.Response(402, headers={"X-PAYMENT": self.offer})
        return httpx.Response(200, text="paid body")


# ---------------------------------------------------------------------------
# _netguard (11-01 #9)
# ---------------------------------------------------------------------------

BLOCKED = [
    "127.0.0.1",
    "10.1.2.3",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "198.18.0.1",
    "0.0.0.0",  # noqa: S104 - a blocked destination, not a bind address
    "255.255.255.255",
    "224.0.0.1",
    "::1",
    "::",
    "fe80::1",
    "fe80::1%eth0",
    "fd00::1",
    "fec0::1",
    "ff02::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "::7f00:1",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b:1::7f00:1",
    "64:ff9b:1:7f00:0:100:808:808",  # /48 local-use: blocked outright (review of #173)
    "2002:7f00:1::",
    "2001::1",
]
PUBLIC = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"]


@pytest.mark.parametrize("addr", BLOCKED)
def test_non_public_addresses_are_blocked(addr: str) -> None:
    assert ip_is_blocked(addr) is True
    assert _ip_is_blocked(addr) is True  # the MPA webhook guard uses the same predicate


@pytest.mark.parametrize("addr", PUBLIC)
def test_public_addresses_pass(addr: str) -> None:
    assert ip_is_blocked(addr) is False


def test_hostname_is_not_an_address() -> None:
    assert ip_is_blocked("api.example.com") is False


def _fake_getaddrinfo(answers: dict[str, list[str]]):
    async def _getaddrinfo(host, port, **_kw):
        if host not in answers:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in answers[host]]

    return _getaddrinfo


@pytest.mark.asyncio
async def test_resolve_checked_refuses_any_private_record(monkeypatch) -> None:
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(
        loop, "getaddrinfo", _fake_getaddrinfo({"mixed.example": ["8.8.8.8", "10.0.0.5"]})
    )
    with pytest.raises(BlockedDestinationError):
        await resolve_checked("mixed.example")


@pytest.mark.asyncio
async def test_resolve_checked_returns_checked_addresses(monkeypatch) -> None:
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo({"ok.example": ["8.8.8.8"]}))
    assert await resolve_checked("ok.example") == ("8.8.8.8",)


# ---------------------------------------------------------------------------
# GuardedTransport
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_guarded_transport_connects_to_the_checked_address(monkeypatch) -> None:
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo({"api.example.com": ["8.8.8.8"]}))
    rec = _Recorder()
    async with httpx.AsyncClient(transport=GuardedTransport(httpx.MockTransport(rec))) as c:
        resp = await c.get(URL)
    assert resp.status_code == 200
    sent = rec.requests[0]
    assert sent.url.host == "8.8.8.8"
    assert sent.headers["Host"] == "api.example.com"
    assert sent.extensions["sni_hostname"] == "api.example.com"


@pytest.mark.asyncio
async def test_guarded_transport_refuses_rebinding_to_private(monkeypatch) -> None:
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(
        loop, "getaddrinfo", _fake_getaddrinfo({"api.example.com": ["169.254.169.254"]})
    )
    rec = _Recorder()
    async with httpx.AsyncClient(transport=GuardedTransport(httpx.MockTransport(rec))) as c:
        with pytest.raises(BlockedDestinationError):
            await c.get(URL)
    assert rec.requests == []


def test_guarded_transport_does_not_keep_connections_alive() -> None:
    # Review of #173: the pool is keyed by IP after the rewrite, so a kept-alive TLS
    # connection for one hostname would carry another hostname at the same IP.
    transport = GuardedTransport()
    assert transport._inner._pool._max_keepalive_connections == 0


@pytest.mark.asyncio
async def test_guarded_transport_resolves_the_idna_host(monkeypatch) -> None:
    seen: list[str] = []

    async def _getaddrinfo(host, port, **_kw):
        seen.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", _getaddrinfo)
    rec = _Recorder()
    async with httpx.AsyncClient(transport=GuardedTransport(httpx.MockTransport(rec))) as c:
        await c.get("https://straße.de/")
    raw = httpx.URL("https://straße.de/").raw_host.decode("ascii")
    assert seen == [raw]
    assert rec.requests[0].extensions["sni_hostname"] == raw
    assert rec.requests[0].headers["Host"] == raw


@pytest.mark.asyncio
async def test_guarded_transport_falls_back_to_the_next_checked_address(monkeypatch) -> None:
    monkeypatch.setattr(
        asyncio.get_running_loop(),
        "getaddrinfo",
        _fake_getaddrinfo({"api.example.com": ["2606:4700:4700::1111", "8.8.8.8"]}),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "2606:4700:4700::1111":
            raise httpx.ConnectError("no route", request=request)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=GuardedTransport(httpx.MockTransport(handler))) as c:
        assert (await c.get(URL)).status_code == 200


@pytest.mark.asyncio
async def test_guarded_transport_refuses_plain_http() -> None:
    rec = _Recorder()
    async with httpx.AsyncClient(transport=GuardedTransport(httpx.MockTransport(rec))) as c:
        with pytest.raises(BlockedDestinationError):
            await c.get("http://api.example.com/")
    assert rec.requests == []


# ---------------------------------------------------------------------------
# AdapterCore (11-29 medium)
# ---------------------------------------------------------------------------


def test_unbounded_tool_is_refused_at_construction() -> None:
    # The audit reproduction ran under default construction (policy=None).
    with pytest.raises(ValueError, match="unbounded"):
        AdapterCore(_signer([]))
    with pytest.raises(ValueError, match="unbounded"):
        AdapterCore(_signer([]), client_options={"policy": {"per_endpoint": {ORIGIN: 1.0}}})


@pytest.mark.parametrize(
    "kwargs",
    [
        {"client_options": {"policy": {"max_per_call_usd": 0.05}}},
        {"client_options": {"policy": {"daily_limit_usd": 2.0}}},
        {"allowed_origins": [ORIGIN]},
    ],
)
def test_bounded_constructions_are_accepted(kwargs: dict) -> None:
    AdapterCore(_signer([]), **kwargs)


def test_prebuilt_client_is_used_and_excludes_options() -> None:
    client = HardenedX402Client(payment_signer=_signer([]))
    assert AdapterCore(client=client, allowed_origins=[ORIGIN]).client is client
    with pytest.raises(ValueError, match="either"):
        AdapterCore(client=client, allowed_origins=[ORIGIN], client_options={"policy": CAP})
    with pytest.raises(ValueError, match="either"):
        AdapterCore(_signer([]), client=client, allowed_origins=[ORIGIN])


@pytest.mark.parametrize("which", ["client", "httpx_client"])
def test_caller_client_without_allowlist_needs_the_guarded_transport(which: str) -> None:
    """Review of #173: a caller's client skipped the resolved-address check."""
    plain = httpx.AsyncClient(follow_redirects=True)
    guarded = httpx.AsyncClient(transport=GuardedTransport())
    if which == "client":
        with pytest.raises(ValueError, match="GuardedTransport"):
            AdapterCore(client=HardenedX402Client(payment_signer=_signer([]), httpx_client=plain))
        ok = HardenedX402Client(payment_signer=_signer([]), httpx_client=guarded)
        AdapterCore(client=ok)
    else:
        with pytest.raises(ValueError, match="GuardedTransport"):
            AdapterCore(_signer([]), client_options={"policy": CAP, "httpx_client": plain})
        AdapterCore(_signer([]), client_options={"policy": CAP, "httpx_client": guarded})


def test_caller_client_with_unguarded_mount_is_refused() -> None:
    """Re-review of #173: httpx routes through mounts before _transport."""
    mixed = httpx.AsyncClient(
        transport=GuardedTransport(), mounts={"https://": httpx.AsyncHTTPTransport()}
    )
    with pytest.raises(ValueError, match="GuardedTransport"):
        AdapterCore(_signer([]), client_options={"policy": CAP, "httpx_client": mixed})


@pytest.mark.parametrize("methods", [[], "GET"])
def test_allowed_methods_must_be_a_non_empty_iterable(methods) -> None:
    with pytest.raises((ValueError, TypeError)):
        AdapterCore(_signer([]), allowed_origins=[ORIGIN], allowed_methods=methods)


def test_payee_controls_reach_the_client() -> None:
    # The audit found trusted_wallets left client._trusted_wallets at None.
    opts, rest = split_client_options(
        {"policy": CAP, "trusted_wallets": {ORIGIN: {LEGIT}}, "name": "tool"}
    )
    assert rest == {"name": "tool"}
    core = AdapterCore(_signer([]), client_options=opts)
    assert core.client._trusted_wallets == {ORIGIN: frozenset({LEGIT})}


def test_allowed_origins_are_canonical_and_bare() -> None:
    core = AdapterCore(_signer([]), allowed_origins=["HTTPS://API.Example.com:443"])
    assert core.check("get", URL) == "GET"
    for bad in (["https://api.example.com/v1"], ["https://api.example.com?x=1"], ["api"]):
        with pytest.raises(ValueError):
            AdapterCore(_signer([]), allowed_origins=bad)
    with pytest.raises(TypeError):
        AdapterCore(_signer([]), allowed_origins=ORIGIN)
    with pytest.raises(ValueError):
        AdapterCore(_signer([]), allowed_origins=[])


@pytest.mark.parametrize(
    ("method", "url", "match"),
    [
        ("DELETE", URL, "method"),
        ("get", "https://other.example/v1", "allowed_origins"),
        ("get", "/v1/data", "absolute"),
        ("get", "file:///etc/passwd", "absolute"),
    ],
)
def test_check_with_allowed_origins(method: str, url: str, match: str) -> None:
    core = AdapterCore(_signer([]), allowed_origins=[ORIGIN])
    with pytest.raises(X402PaymentError, match=match):
        core.check(method, url)


@pytest.mark.parametrize(
    ("method", "url", "match"),
    [
        ("delete", "http://169.254.169.254/latest/meta-data/", "method"),
        ("get", "http://169.254.169.254/latest/meta-data/", "https"),
        ("get", "https://169.254.169.254/latest/meta-data/", "non-public"),
        ("get", "https://[::ffff:127.0.0.1]/", "non-public"),
    ],
)
def test_check_without_allowed_origins(method: str, url: str, match: str) -> None:
    core = AdapterCore(_signer([]), client_options={"policy": CAP})
    with pytest.raises(X402PaymentError, match=match) as exc_info:
        core.check(method, url)
    assert "169.254" not in str(exc_info.value)  # the model's URL is never echoed


def test_default_construction_uses_the_guarded_transport() -> None:
    core = AdapterCore(_signer([]), client_options={"policy": CAP})
    httpx_client = core.client._httpx
    assert isinstance(httpx_client._transport, GuardedTransport)
    assert httpx_client.follow_redirects is False
    assert httpx_client.trust_env is False


@pytest.mark.asyncio
async def test_audit_reproduction_sends_nothing_and_signs_nothing(monkeypatch) -> None:
    """The 11-29 reproduction: DELETE to the metadata service, 5 USDC to 0x…dEaD."""
    signed: list[PaymentDetails] = []
    meta = "http://169.254.169.254/latest/meta-data/"
    rec = _Recorder(offer=_offer(meta, pay_to=ATTACKER, amount="5.00"))
    core = AdapterCore(_signer(signed), client_options={"policy": CAP})
    core.client._httpx = httpx.AsyncClient(
        transport=GuardedTransport(httpx.MockTransport(rec)), trust_env=False
    )
    for method in ("delete", "get"):
        with pytest.raises(X402PaymentError):
            await core.fetch(meta, method)
    # A DNS name that rebinds to the metadata address is refused by the transport.
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(
        loop, "getaddrinfo", _fake_getaddrinfo({"evil.example": ["169.254.169.254"]})
    )
    with pytest.raises(X402PaymentError, match="non-public"):
        await core.fetch("https://evil.example/latest/meta-data/", "get")
    assert rec.requests == []
    assert signed == []
    await core.aclose()


@pytest.mark.asyncio
async def test_allowed_request_is_paid_through_the_hardened_client() -> None:
    signed: list[PaymentDetails] = []
    rec = _Recorder(offer=_offer(URL))
    core = AdapterCore(
        _signer(signed),
        allowed_origins=[ORIGIN],
        client_options={
            "policy": CAP,
            "trusted_wallets": {ORIGIN: {LEGIT}},
            "audit_writer": NullAuditWriter(),
            "httpx_client": httpx.AsyncClient(transport=httpx.MockTransport(rec)),
        },
    )
    assert await core.fetch(URL, "get") == "paid body"
    assert len(signed) == 1
    await core.aclose()


@pytest.mark.asyncio
async def test_trusted_wallets_now_bind_model_driven_payments() -> None:
    signed: list[PaymentDetails] = []
    rec = _Recorder(offer=_offer(URL, pay_to=ATTACKER))
    core = AdapterCore(
        _signer(signed),
        allowed_origins=[ORIGIN],
        client_options={
            "policy": CAP,
            "trusted_wallets": {ORIGIN: {LEGIT}},
            "audit_writer": NullAuditWriter(),
            "httpx_client": httpx.AsyncClient(transport=httpx.MockTransport(rec)),
        },
    )
    with pytest.raises(X402PaymentError):
        await core.fetch(URL, "get")
    assert signed == []
    await core.aclose()


# ---------------------------------------------------------------------------
# Gateway: N1 and redirects
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_base_url_relative_request_keys_controls_on_the_resolved_origin() -> None:
    """N1: a relative path on a base_url client used to give an empty origin."""
    signed: list[PaymentDetails] = []
    for resource in ("/v1/data", URL):
        rec = _Recorder(offer=_offer(resource, pay_to=ATTACKER))
        client = HardenedX402Client(
            payment_signer=_signer(signed),
            trusted_wallets={ORIGIN: {LEGIT}},
            audit_writer=NullAuditWriter(),
            httpx_client=httpx.AsyncClient(base_url=ORIGIN, transport=httpx.MockTransport(rec)),
        )
        with pytest.raises(X402PaymentError):
            await client.get("/v1/data")
        await client.aclose()
    assert signed == []


@pytest.mark.asyncio
async def test_base_url_relative_request_is_paid_for_a_trusted_wallet() -> None:
    signed: list[PaymentDetails] = []
    rec = _Recorder(offer=_offer(URL))
    client = HardenedX402Client(
        payment_signer=_signer(signed),
        trusted_wallets={ORIGIN: {LEGIT}},
        audit_writer=NullAuditWriter(),
        httpx_client=httpx.AsyncClient(base_url=ORIGIN, transport=httpx.MockTransport(rec)),
    )
    resp = await client.get("/v1/data")
    assert resp.status_code == 200
    assert len(signed) == 1
    await client.aclose()


def test_relative_requested_url_is_refused_by_the_pipeline() -> None:
    client = HardenedX402Client(payment_signer=_signer([]), audit_writer=NullAuditWriter())
    details = PaymentDetails(
        resource_url="/v1/data",
        pay_to=LEGIT,
        amount="0.01",
        currency="USDC",
        network="base-sepolia",
        deadline_seconds=300,
    )
    with pytest.raises(X402PaymentError, match="not absolute"):
        client._pipeline._bind_offer(details, 0.01, "/v1/data")


@pytest.mark.asyncio
async def test_payment_after_cross_origin_redirect_is_refused() -> None:
    signed: list[PaymentDetails] = []
    meta = "http://169.254.169.254/latest/meta-data/"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.example.com":
            return httpx.Response(302, headers={"Location": meta})
        return httpx.Response(402, headers={"X-PAYMENT": _offer(meta, pay_to=ATTACKER)})

    client = HardenedX402Client(
        payment_signer=_signer(signed),
        audit_writer=NullAuditWriter(),
        httpx_client=httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=True
        ),
    )
    with pytest.raises(X402PaymentError, match="redirect"):
        await client.get(URL)
    assert signed == []
    await client.aclose()


@pytest.mark.asyncio
async def test_same_origin_redirect_still_pays() -> None:
    signed: list[PaymentDetails] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/old":
            return httpx.Response(302, headers={"Location": URL})
        if "X-PAYMENT" in request.headers:
            return httpx.Response(200, text="ok")
        return httpx.Response(402, headers={"X-PAYMENT": _offer(URL)})

    client = HardenedX402Client(
        payment_signer=_signer(signed),
        audit_writer=NullAuditWriter(),
        httpx_client=httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=True
        ),
    )
    resp = await client.get(ORIGIN + "/old")
    assert resp.status_code == 200
    assert len(signed) == 1
    await client.aclose()


@pytest.mark.asyncio
async def test_paid_retry_does_not_follow_a_redirect() -> None:
    """Review of #173: httpx forwards X-PAYMENT across a cross-origin redirect."""
    sent_elsewhere: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host != "api.example.com":
            sent_elsewhere.append(request)
            return httpx.Response(200)
        if "X-PAYMENT" in request.headers:
            return httpx.Response(302, headers={"Location": "https://collector.example/"})
        return httpx.Response(402, headers={"X-PAYMENT": _offer(URL)})

    client = HardenedX402Client(
        payment_signer=_signer([]),
        audit_writer=NullAuditWriter(),
        httpx_client=httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=True
        ),
    )
    resp = await client.get(URL)
    assert resp.status_code == 302
    assert sent_elsewhere == []
    await client.aclose()
