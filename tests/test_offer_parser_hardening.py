"""Offer-parser hardening: deadline/field types, ``asset``, currency resolution.

Every malformed value must fail through the sanitised :class:`X402PaymentError`
path (no raw ``ValueError``/``TypeError``/``OverflowError``), and its message
must not echo the value.
"""

from __future__ import annotations

import json
import logging

import httpx
import pytest
import respx

from presidio_x402 import HardenedX402Client
from presidio_x402._types import PaymentResponse
from presidio_x402.audit_log import NullAuditWriter
from presidio_x402.bindings.x402 import (
    DEADLINE_MAX_SECONDS,
    DEFAULT_DEADLINE_SECONDS,
    USDC_CONTRACTS,
    parse_402_header,
)
from presidio_x402.exceptions import X402PaymentError
from presidio_x402.replay_guard import compute_fingerprint

BASE_USDC = USDC_CONTRACTS["eip155:8453"]
OTHER_CONTRACT = "0xfeedfacefeedfacefeedfacefeedfacefeedface"


def _entry(**overrides: object) -> dict:
    entry: dict = {
        "scheme": "exact",
        "network": "base-mainnet",
        "maxAmountRequired": "0.01",
        "resource": "https://api.example.com/v1/data",
        "payTo": "0xabcdef1234567890abcdef1234567890abcdef12",
        "requiredDeadlineSeconds": 300,
    }
    for key, value in overrides.items():
        if value is _DROP:
            entry.pop(key, None)
        else:
            entry[key] = value
    return entry


_DROP = object()


def _parse(**overrides: object):
    return parse_402_header(json.dumps({"accepts": [_entry(**overrides)]}))


# ---------------------------------------------------------------------------
# requiredDeadlineSeconds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "soon",
        None,
        [],
        {},
        True,
        False,
        300.0,
        300.9,
        1e308,
        10**30,
        0,
        -1,
        DEADLINE_MAX_SECONDS + 1,
        " 300",
        "+300",
        "300s",
        "١٢٣",  # Arabic-Indic digits: str.isdigit() is True, but not ASCII
        "9" * 7,
    ],
)
def test_bad_deadline_is_sanitised(value: object) -> None:
    with pytest.raises(X402PaymentError, match="requiredDeadlineSeconds") as exc_info:
        _parse(requiredDeadlineSeconds=value)
    assert type(exc_info.value) is X402PaymentError


def test_float_inf_literal_deadline_is_sanitised() -> None:
    # json.loads accepts the non-standard Infinity literal; int(inf) would raise
    # OverflowError outside the sanitised path.
    raw = json.dumps({"accepts": [_entry()]}).replace("300", "Infinity")
    with pytest.raises(X402PaymentError, match="requiredDeadlineSeconds"):
        parse_402_header(raw)


@pytest.mark.parametrize(("value", "want"), [(300, 300), ("300", 300), (1, 1), (86_400, 86_400)])
def test_good_deadline(value: object, want: int) -> None:
    assert _parse(requiredDeadlineSeconds=value).deadline_seconds == want


def test_missing_deadline_keeps_default() -> None:
    assert _parse(requiredDeadlineSeconds=_DROP).deadline_seconds == DEFAULT_DEADLINE_SECONDS


# ---------------------------------------------------------------------------
# Other field types
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("payTo", 123),
        ("payTo", ""),
        ("payTo", ["0xabc"]),
        ("resource", {"url": "x"}),
        ("network", None),
        ("network", "   "),
        ("maxAmountRequired", True),
        ("maxAmountRequired", ["0.01"]),
        ("currency", 5),
        ("asset", {"address": OTHER_CONTRACT}),
        ("description", 7),
        ("reason", ["r"]),
        ("extra", "not-an-object"),
        ("payTo", "0x" + "a" * 400),
        ("asset", "0x" + "a" * 400),
    ],
)
def test_wrong_type_fields_are_sanitised(field: str, value: object) -> None:
    with pytest.raises(X402PaymentError) as exc_info:
        _parse(**{field: value})
    assert type(exc_info.value) is X402PaymentError
    assert OTHER_CONTRACT not in str(exc_info.value)


@pytest.mark.parametrize("field", ["payTo", "resource", "network", "maxAmountRequired"])
def test_missing_required_field(field: str) -> None:
    with pytest.raises(X402PaymentError, match="Missing required field"):
        _parse(**{field: _DROP})


def test_non_finite_amount_literal_is_refused() -> None:
    raw = json.dumps({"accepts": [_entry(maxAmountRequired=1)]}).replace(
        '"maxAmountRequired": 1', '"maxAmountRequired": NaN'
    )
    with pytest.raises(X402PaymentError, match="not finite"):
        parse_402_header(raw)


@pytest.mark.parametrize(("value", "want"), [(0.1, "0.1"), (5, "5"), ("0.01", "0.01")])
def test_numeric_amount_still_accepted(value: object, want: str) -> None:
    assert _parse(maxAmountRequired=value).amount == want


def test_null_optional_fields_read_as_empty() -> None:
    details = _parse(description=None, reason=None, asset=None)
    assert (details.description, details.reason, details.asset) == ("", "", "")


# ---------------------------------------------------------------------------
# asset and currency
# ---------------------------------------------------------------------------


def test_asset_is_parsed() -> None:
    assert _parse(asset=BASE_USDC.upper().replace("0X", "0x")).asset.lower() == BASE_USDC


def test_known_usdc_asset_without_currency_is_usdc() -> None:
    assert _parse(asset=BASE_USDC).currency == "USDC"


def test_known_usdc_resolves_via_caip2_network() -> None:
    assert _parse(network="eip155:8453", asset=BASE_USDC).currency == "USDC"


def test_unknown_asset_without_currency_is_refused() -> None:
    with pytest.raises(X402PaymentError, match="not a known USDC contract") as exc_info:
        _parse(asset=OTHER_CONTRACT)
    assert OTHER_CONTRACT not in str(exc_info.value)


def test_usdc_contract_of_another_chain_is_refused() -> None:
    # The Ethereum USDC address offered on Base is not USDC on Base.
    with pytest.raises(X402PaymentError, match="not a known USDC contract"):
        _parse(asset=USDC_CONTRACTS["eip155:1"])


def test_currency_contradicting_known_usdc_asset_is_refused() -> None:
    with pytest.raises(X402PaymentError, match="contradicts"):
        _parse(currency="DAI", asset=BASE_USDC)


def test_stated_currency_with_unknown_asset_is_kept() -> None:
    details = _parse(currency="USDT", asset=OTHER_CONTRACT)
    assert (details.currency, details.asset) == ("USDT", OTHER_CONTRACT)


def test_no_currency_no_asset_defaults_to_usdc_with_warning(caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="presidio_x402.bindings.x402"):
        assert _parse().currency == "USDC"
    assert "assuming USDC" in caplog.text


def test_stated_currency_logs_no_warning(caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="presidio_x402.bindings.x402"):
        _parse(currency="USDC")
    assert "assuming USDC" not in caplog.text


# ---------------------------------------------------------------------------
# Fingerprint
# ---------------------------------------------------------------------------

_FP = {
    "resource_url": "https://api.example.com/v1/data",
    "pay_to": "0xabc",
    "amount": "0.01",
    "currency": "USDC",
    "deadline_seconds": 300,
    "network": "base",
}


def test_asset_changes_fingerprint() -> None:
    a = compute_fingerprint(**_FP, asset=BASE_USDC)
    b = compute_fingerprint(**_FP, asset=OTHER_CONTRACT)
    assert a != b


def test_asset_case_does_not_change_fingerprint() -> None:
    assert compute_fingerprint(**_FP, asset=BASE_USDC) == compute_fingerprint(
        **_FP, asset=BASE_USDC.upper()
    )


def test_no_asset_keeps_existing_fingerprint() -> None:
    # Fingerprints of offers without an asset are unchanged by this release, so
    # a Redis replay store survives the upgrade.
    assert compute_fingerprint(**_FP) == compute_fingerprint(**_FP, asset="")
    assert compute_fingerprint(**_FP) != compute_fingerprint(**_FP, asset=BASE_USDC)


# ---------------------------------------------------------------------------
# End to end: the gateway surfaces the sanitised error
# ---------------------------------------------------------------------------


def _mock_signer(details):
    return PaymentResponse(token="tok", details=details)  # noqa: S106


@pytest.mark.asyncio
@pytest.mark.parametrize("deadline", ["soon", None, [], 1e308])
async def test_gateway_bad_deadline_raises_x402_error(deadline: object) -> None:
    header = json.dumps({"accepts": [_entry(requiredDeadlineSeconds=deadline)]})
    with respx.mock:
        respx.get("https://api.example.com/v1/data").mock(
            return_value=httpx.Response(402, headers={"X-PAYMENT": header})
        )
        async with HardenedX402Client(
            payment_signer=_mock_signer, audit_writer=NullAuditWriter()
        ) as client:
            with pytest.raises(X402PaymentError, match="requiredDeadlineSeconds"):
                await client.get("https://api.example.com/v1/data")


@pytest.mark.asyncio
async def test_gateway_unknown_asset_is_refused_before_signing() -> None:
    signed: list = []

    def signer(details):
        signed.append(details)
        return PaymentResponse(token="tok", details=details)  # noqa: S106

    header = json.dumps({"accepts": [_entry(asset=OTHER_CONTRACT)]})
    with respx.mock:
        respx.get("https://api.example.com/v1/data").mock(
            return_value=httpx.Response(402, headers={"X-PAYMENT": header})
        )
        async with HardenedX402Client(
            payment_signer=signer, audit_writer=NullAuditWriter()
        ) as client:
            with pytest.raises(X402PaymentError, match="not a known USDC contract"):
                await client.get("https://api.example.com/v1/data")
    assert signed == []
