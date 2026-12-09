# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Operator-key canonicalisation: ``per_endpoint``, ``trusted_wallets``, wallet pins.

N2 / C03 (security audit): operator keys were compared against request URLs
after only ``rstrip("/")``. A bare-hostname key such as ``"api.foo.com"``
parsed to an empty scheme and host and silently never matched, so its cap or
allowlist was ignored. Keys are now canonicalised once at construction and a
key that can never match is refused there.

2026-11-01 low #4: wallet pins were keyed on the raw network string, so
``base`` and ``eip155:8453`` were two pins and a rotation passed under the alias.
"""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from presidio_x402 import HardenedX402Client, WalletPinStore
from presidio_x402._types import PaymentDetails, PaymentResponse
from presidio_x402.core import resource_origin
from presidio_x402.exceptions import PolicyViolationError, WalletRotationError, X402PaymentError
from presidio_x402.gateway import TrustedWalletAllowlist
from presidio_x402.policy_engine import (
    PolicyConfig,
    PolicyEngine,
    _endpoint_prefix_matches,
    canonical_endpoint_key,
    canonical_origin_key,
    url_match_key,
)
from presidio_x402.wallet_pin import pin_key

WALLET_A = "0x" + "ab" * 20
WALLET_B = "0x" + "cd" * 20


async def _signer(details: PaymentDetails) -> PaymentResponse:
    return PaymentResponse(token="t", details=details)  # noqa: S106


def _mock_402(url: str, pay_to: str, network: str = "base", amount: str = "0.01") -> None:
    header = json.dumps(
        {
            "accepts": [
                {
                    "scheme": "exact",
                    "network": network,
                    "maxAmountRequired": amount,
                    "resource": url,
                    "description": "data",
                    "payTo": pay_to,
                    "requiredDeadlineSeconds": 300,
                }
            ]
        }
    )
    respx.get(url).side_effect = [
        httpx.Response(402, headers={"X-PAYMENT": header}),
        httpx.Response(200, text="ok"),
    ]


# ---------------------------------------------------------------------------
# Audit reproduction
# ---------------------------------------------------------------------------


class TestAuditReproduction:
    def test_bare_hostname_per_endpoint_cap_now_refused_at_construction(self):
        # Before 0.17.0 this engine was built, and a 5 USD payment to
        # https://api.foo.com passed a 0.10 cap that was keyed by bare host.
        with pytest.raises(ValueError, match="needs an http:// or https:// scheme"):
            PolicyEngine(PolicyConfig(per_endpoint={"api.foo.com": 0.10}))

    def test_bare_hostname_trusted_wallets_key_now_refused_at_construction(self):
        with pytest.raises(ValueError, match="needs an http:// or https:// scheme"):
            HardenedX402Client(payment_signer=_signer, trusted_wallets={"api.foo.com": {WALLET_A}})

    def test_scheme_ful_cap_still_enforced(self):
        engine = PolicyEngine(PolicyConfig(per_endpoint={"HTTPS://API.Foo.com:443/": 0.10}))
        with pytest.raises(PolicyViolationError):
            engine.check_and_record(resource_url="https://api.foo.com/x", amount_usd=5.0)


# ---------------------------------------------------------------------------
# Key validation
# ---------------------------------------------------------------------------

_REFUSED_ANY = [
    ("api.foo.com", "scheme"),
    ("ftp://api.foo.com", "scheme"),
    ("//api.foo.com", "scheme"),
    ("https://", "host"),
    ("https:///path", "host"),
    ("https://user:secret@api.foo.com", "userinfo"),
    ("https://api.foo.com/?token=secret", "query"),
    ("https://api.foo.com/#frag", "fragment"),
    ("https://api.foo.com /x", "whitespace"),
    ("https://api.foo.com\n", "whitespace"),
    (b"https://api.foo.com", "string"),
    (None, "string"),
]


@pytest.mark.parametrize(("key", "problem"), _REFUSED_ANY)
def test_endpoint_key_refused(key, problem):
    with pytest.raises(ValueError, match=problem):
        canonical_endpoint_key(key)


@pytest.mark.parametrize(("key", "problem"), [*_REFUSED_ANY, ("https://a.com/v1", "path")])
def test_origin_key_refused(key, problem):
    with pytest.raises(ValueError, match=problem):
        canonical_origin_key(key)


def test_error_message_never_echoes_the_key():
    for key in ("https://user:hunter2@api.foo.com", "https://api.foo.com/?k=hunter2"):
        with pytest.raises(ValueError) as exc:
            PolicyEngine(PolicyConfig(per_endpoint={key: 1.0}))
        assert "hunter2" not in str(exc.value)
        assert "per_endpoint key #0" in str(exc.value)


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        ("HTTPS://API.Foo.com:443/", "https://api.foo.com"),
        ("http://api.foo.com:80", "http://api.foo.com"),
        ("https://api.foo.com:8443/v1/", "https://api.foo.com:8443/v1"),
        ("https://bücher.de/x", "https://xn--bcher-kva.de/x"),
        ("https://[::1]:443/", "https://[::1]"),
    ],
)
def test_endpoint_key_canonical_form(raw, canonical):
    assert canonical_endpoint_key(raw) == canonical


@pytest.mark.parametrize(
    "raw", ["HTTPS://API.Foo.com:443/", "https://bücher.de", "http://a.com:8080", "https://[::1]"]
)
def test_origin_key_agrees_with_request_side(raw):
    canonical = canonical_origin_key(raw)
    assert canonical_origin_key(canonical) == canonical  # idempotent
    parts = url_match_key(resource_origin(raw + "/some/path?q=1"))
    assert parts is not None and f"{parts[0]}://{parts[1]}" == canonical


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -0.01, "x", True])
def test_per_endpoint_value_must_be_finite_non_negative(bad):
    with pytest.raises(ValueError, match="finite non-negative"):
        PolicyEngine(PolicyConfig(per_endpoint={"https://a.com": bad}))


def test_per_endpoint_must_be_mapping():
    with pytest.raises(ValueError, match="mapping"):
        PolicyEngine(PolicyConfig(per_endpoint=[("https://a.com", 1.0)]))  # type: ignore[arg-type]


def test_duplicate_after_canonicalisation_refused():
    with pytest.raises(ValueError, match="duplicates"):
        PolicyEngine(PolicyConfig(per_endpoint={"https://a.com": 1.0, "HTTPS://A.COM:443/": 9.0}))
    with pytest.raises(ValueError, match="duplicates"):
        TrustedWalletAllowlist({"https://a.com": {WALLET_A}, "https://A.com/": {WALLET_B}})


def test_update_config_refuses_bad_key_and_keeps_old_config():
    engine = PolicyEngine(PolicyConfig(per_endpoint={"https://a.com": 1.0}))
    with pytest.raises(ValueError):
        engine.update_config({"per_endpoint": {"a.com": 0.5}})
    assert engine.config.per_endpoint == {"https://a.com": 1.0}


def test_engine_stores_canonical_keys_without_mutating_caller_config():
    cfg = PolicyConfig(per_endpoint={"HTTPS://A.com:443/v1/": 1.0})
    engine = PolicyEngine(cfg)
    assert engine.config.per_endpoint == {"https://a.com/v1": 1.0}
    assert cfg.per_endpoint == {"HTTPS://A.com:443/v1/": 1.0}


# ---------------------------------------------------------------------------
# Matcher
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("prefix", "url", "expected"),
    [
        ("https://api.foo.com", "HTTPS://API.FOO.COM:443/x", True),
        ("https://api.foo.com/v1", "https://api.foo.com/v1/", True),
        ("https://api.foo.com/v1", "https://api.foo.com/v1?q=1", True),
        ("https://api.foo.com/v1", "https://api.foo.com/v10", False),
        ("https://api.foo.com", "https://api.foo.com.evil.com/", False),
        ("https://api.foo.com", "http://api.foo.com/", False),
        ("https://api.foo.com", "https://api.foo.com:8443/", False),
        ("https://api.foo.com", "https://evil@api.foo.com/x", True),  # userinfo cannot dodge
        ("https://xn--bcher-kva.de", "https://bücher.de/x", True),
        # Strict: no scheme is guessed for a bare host on either side.
        ("api.foo.com", "https://api.foo.com/", False),
        ("https://api.foo.com", "api.foo.com/x", False),
        ("api.foo.com", "api.foo.com", False),
    ],
)
def test_endpoint_prefix_matches(prefix, url, expected):
    assert _endpoint_prefix_matches(prefix, url) is expected


def test_explicit_default_port_request_still_capped():
    engine = PolicyEngine(PolicyConfig(per_endpoint={"https://api.foo.com": 0.10}))
    with pytest.raises(PolicyViolationError):
        engine.check_and_record(resource_url="https://API.foo.com:443/x", amount_usd=0.5)


# ---------------------------------------------------------------------------
# trusted_wallets
# ---------------------------------------------------------------------------


class TestTrustedWalletAllowlist:
    def test_lookup_canonicalises_request_origin(self):
        allow = TrustedWalletAllowlist({"https://API.foo.com/": {WALLET_A.upper()}})
        assert list(allow) == ["https://api.foo.com"]
        assert allow.get("https://api.foo.com:443") == frozenset({WALLET_A})
        assert allow.get("https://u:p@api.foo.com") == frozenset({WALLET_A})
        assert allow.get("https://api.foo.com:8443") is None
        assert allow.get("not a url") is None

    @pytest.mark.parametrize("wallets", [WALLET_A, b"x", None, 5, {WALLET_A, 7}, {""}])
    def test_wallet_values_refused(self, wallets):
        with pytest.raises(ValueError, match="trusted_wallets key #0"):
            TrustedWalletAllowlist({"https://a.com": wallets})

    @pytest.mark.asyncio
    async def test_explicit_port_request_cannot_dodge_allowlist(self):
        url = "https://api.foo.com:443/data"
        with respx.mock:
            _mock_402(url, WALLET_B)
            client = HardenedX402Client(
                payment_signer=_signer, trusted_wallets={"https://api.foo.com": {WALLET_A}}
            )
            try:
                with pytest.raises(X402PaymentError, match="not in trusted allowlist"):
                    await client.get(url)
            finally:
                await client.aclose()


# ---------------------------------------------------------------------------
# Wallet pins keyed by CAIP-2
# ---------------------------------------------------------------------------


class TestPinNetworkAlias:
    def test_alias_shares_one_key(self):
        assert pin_key("https://a.com", "base") == pin_key("https://a.com", "eip155:8453")
        assert pin_key("https://a.com", " Base ") == "https://a.com|eip155:8453"
        assert pin_key("https://a.com", "Unknown-Net") == "https://a.com|unknown-net"
        assert pin_key("https://A.com:443/", "base") == pin_key("https://a.com", "base")

    def test_store_rotation_under_alias_detected(self):
        store = WalletPinStore()
        store.observe("https://a.com", "base", WALLET_A)
        assert store.observe("https://a.com", "eip155:8453", WALLET_B) == WALLET_A

    @pytest.mark.asyncio
    async def test_client_refuses_rotation_under_caip2_alias(self):
        with respx.mock:
            _mock_402("https://api.foo.com/a", WALLET_A, network="base")
            _mock_402("https://api.foo.com/b", WALLET_B, network="eip155:8453")
            _mock_402("https://api.foo.com/c", WALLET_A, network="eip155:8453")
            client = HardenedX402Client(payment_signer=_signer, wallet_pinning="block")
            try:
                assert (await client.get("https://api.foo.com/a")).status_code == 200
                with pytest.raises(WalletRotationError):
                    await client.get("https://api.foo.com/b")
                assert (await client.get("https://api.foo.com/c")).status_code == 200
            finally:
                await client.aclose()


def test_pin_stored_under_the_pre_017_key_survives_the_upgrade():
    """A pin written by 0.16 (raw network string) still refuses a rotation."""
    from presidio_x402.wallet_pin import WalletPinStore, legacy_pin_key

    store = WalletPinStore()
    store._store.set(legacy_pin_key("https://api.example.com", "base"), "0xaaa", None)
    assert store.pinned("https://api.example.com", "base") == "0xaaa"
    assert store.observe("https://api.example.com", "eip155:8453", "0xbbb") == "0xaaa"
