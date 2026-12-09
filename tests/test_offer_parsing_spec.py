"""x402 v1 (402 body) and v2 (``PAYMENT-REQUIRED`` header) offer parsing.

Fixtures under ``tests/fixtures/x402_spec/`` were produced by the reference SDK
(``x402==2.30.0``) with ``tests/fixtures/x402_spec/generate_fixtures.py``: the v1
body is ``PaymentRequiredV1.model_dump_json(by_alias=True, exclude_none=True)``
and the v2 header is ``x402.http.utils.encode_payment_required_header``.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest

from presidio_x402 import HardenedX402Client, X402Binding
from presidio_x402._types import PaymentDetails, PaymentResponse
from presidio_x402.audit_log import NullAuditWriter
from presidio_x402.bindings.x402 import (
    HEADER_PAYMENT,
    HEADER_PAYMENT_REQUIRED,
    HEADER_PAYMENT_SIGNATURE,
    MAX_ACCEPTS_ENTRIES,
    PAYMENT_BODY_MAX_BYTES,
    PAYMENT_HEADER_MAX_BYTES,
    X402Offer,
    atomic_to_decimal,
    parse_payment_required_v1,
    parse_payment_required_v2,
)
from presidio_x402.exceptions import PIIBlockedError, PolicyViolationError, X402PaymentError

FIXTURES = Path(__file__).parent / "fixtures" / "x402_spec"
V1_BODY = (FIXTURES / "v1_payment_required_body.json").read_text().strip()
V2_JSON = (FIXTURES / "v2_payment_required.json").read_text().strip()
V2_HEADER = (FIXTURES / "v2_payment_required_header.txt").read_text().strip()

URL = "https://api.example.com/v1/weather"
PAY_TO = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C"
USDC_BASE_SEPOLIA = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
PII_EMAIL = "alice.example@example.com"

LEGACY = json.dumps(
    {
        "accepts": [
            {
                "scheme": "exact",
                "network": "base-sepolia",
                "maxAmountRequired": "0.01",
                "resource": URL,
                "payTo": PAY_TO,
                "requiredDeadlineSeconds": 300,
            }
        ]
    }
)


def _v1(**entry_overrides) -> dict:
    data = json.loads(V1_BODY)
    data["accepts"][0].update(entry_overrides)
    return data


def _v2(**entry_overrides) -> dict:
    data = json.loads(V2_JSON)
    data["accepts"][0].update(entry_overrides)
    return data


def _b64(obj: object) -> str:
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return base64.b64encode(raw).decode()


def _drop(data: dict, key: str) -> dict:
    data["accepts"][0].pop(key)
    return data


# ---------------------------------------------------------------------------
# Fixtures are what the reference SDK emits
# ---------------------------------------------------------------------------


def test_fixture_header_decodes_to_fixture_json():
    assert json.loads(base64.b64decode(V2_HEADER)) == json.loads(V2_JSON)


# ---------------------------------------------------------------------------
# v1: PaymentRequired in the 402 body
# ---------------------------------------------------------------------------


def test_v1_body_parses_all_fields():
    d = parse_payment_required_v1(V1_BODY)
    assert d.x402_version == 1
    assert d.scheme == "exact"
    assert d.network == "base-sepolia"
    assert d.asset == USDC_BASE_SEPOLIA
    assert d.amount_atomic == "10000"
    assert d.amount == "0.01"
    assert d.currency == "USDC"
    assert d.pay_to == PAY_TO
    assert d.deadline_seconds == 300
    assert d.resource_url == URL
    assert d.description == "Weather report for the requested city"
    assert d.mime_type == "application/json"
    assert d.extra == {"name": "USDC", "version": "2"}


def test_v1_body_accepts_bytes():
    assert parse_payment_required_v1(V1_BODY.encode()).amount == "0.01"


def test_v1_null_extra_and_description_tolerated():
    d = parse_payment_required_v1(json.dumps(_v1(extra=None, description=None)))
    assert d.extra == {}
    assert d.description == ""


# ---------------------------------------------------------------------------
# v2: base64 PaymentRequired in PAYMENT-REQUIRED
# ---------------------------------------------------------------------------


def test_v2_header_parses_all_fields():
    d = parse_payment_required_v2(V2_HEADER)
    assert d.x402_version == 2
    assert d.scheme == "exact"
    assert d.network == "eip155:84532"
    assert d.asset == USDC_BASE_SEPOLIA
    assert d.amount_atomic == "10000"
    assert d.amount == "0.01"
    assert d.currency == "USDC"
    assert d.pay_to == PAY_TO
    assert d.deadline_seconds == 300
    assert d.resource_url == URL
    assert d.description == "Weather report for the requested city"
    assert d.mime_type == "application/json"
    assert d.extra == {"name": "USDC", "version": "2"}


def test_v2_header_without_padding_parses():
    assert parse_payment_required_v2(V2_HEADER.rstrip("=")).amount == "0.01"


def test_v2_skips_unpriceable_entry_for_a_priceable_one():
    data = json.loads(V2_JSON)
    solana = {
        "scheme": "exact",
        "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        "asset": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "amount": "10000",
        "payTo": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
        "maxTimeoutSeconds": 300,
    }
    data["accepts"].insert(0, solana)
    data["accepts"].insert(0, {"scheme": "upto", "network": "eip155:84532"})
    d = parse_payment_required_v2(_b64(data))
    assert d.network == "eip155:84532"


def test_v2_entries_beyond_cap_are_ignored():
    data = json.loads(V2_JSON)
    good = data["accepts"][0]
    data["accepts"] = [{"scheme": "other"}] * MAX_ACCEPTS_ENTRIES + [good]
    with pytest.raises(X402PaymentError, match="No supported payment scheme"):
        parse_payment_required_v2(_b64(data))


# ---------------------------------------------------------------------------
# Atomic units
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("atomic", "expected"),
    [
        ("10000", "0.01"),
        ("1", "0.000001"),
        ("0", "0"),
        ("000", "0"),
        ("1000000", "1"),
        ("1500000", "1.5"),
        ("10000000", "10"),
        ("123456789", "123.456789"),
        ("9" * 78, "9" * 72 + "." + "9" * 6),
    ],
)
def test_atomic_to_decimal(atomic, expected):
    assert atomic_to_decimal(atomic, 6) == expected


def test_atomic_to_decimal_zero_decimals():
    assert atomic_to_decimal("0042", 0) == "42"


@pytest.mark.parametrize("bad", ["", "-1", "1.5", " 1", "1e3", "١٢"])
def test_atomic_to_decimal_rejects_non_digits(bad):
    with pytest.raises(X402PaymentError):
        atomic_to_decimal(bad, 6)


def test_atomic_amount_is_priced_in_usd_not_as_dollars():
    """A real "10000" (0.01 USDC) must not reach the policy as $10,000."""
    from presidio_x402.core import amount_to_usd

    for d in (parse_payment_required_v1(V1_BODY), parse_payment_required_v2(V2_HEADER)):
        assert amount_to_usd(d.amount, d.currency) == pytest.approx(0.01)


def test_legacy_header_keeps_decimal_dollar_meaning():
    d = X402Binding().parse_payment_required(LEGACY)
    assert d.amount == "0.01"
    assert d.amount_atomic == ""
    assert d.x402_version is None
    assert d.scheme == "exact"


def test_legacy_header_accepts_max_timeout_seconds():
    data = json.loads(LEGACY)
    entry = data["accepts"][0]
    del entry["requiredDeadlineSeconds"]
    entry["maxTimeoutSeconds"] = 60
    assert X402Binding().parse_payment_required(json.dumps(data)).deadline_seconds == 60


@pytest.mark.parametrize(
    "overrides",
    [
        {"asset": "0x0000000000000000000000000000000000000001"},  # not USDC
        {"network": "base", "asset": USDC_BASE_SEPOLIA},  # USDC of another chain
        {"network": "unknown-net"},  # unmappable network
    ],
)
def test_v1_unpriceable_asset_fails_closed(overrides):
    with pytest.raises(X402PaymentError, match="Cannot price"):
        parse_payment_required_v1(json.dumps(_v1(**overrides)))


def test_v2_unpriceable_asset_fails_closed():
    with pytest.raises(X402PaymentError, match="Cannot price"):
        parse_payment_required_v2(_b64(_v2(asset="0x" + "11" * 20)))


def test_mixed_case_usdc_contract_is_recognised():
    assert parse_payment_required_v2(
        _b64(_v2(asset=USDC_BASE_SEPOLIA.upper().replace("0X", "0x")))
    )


# ---------------------------------------------------------------------------
# Hostile input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "amount",
    [10000, 1.5, True, None, "", "-10000", "+10000", "0.01", " 10000", "1e4", "1" * 79, ["1"]],
)
def test_v1_bad_amount_fails_closed(amount):
    with pytest.raises(X402PaymentError):
        parse_payment_required_v1(json.dumps(_v1(maxAmountRequired=amount)))


@pytest.mark.parametrize("amount", [10000, "0.01", "", "-1", None])
def test_v2_bad_amount_fails_closed(amount):
    with pytest.raises(X402PaymentError):
        parse_payment_required_v2(_b64(_v2(amount=amount)))


@pytest.mark.parametrize("timeout", [0, -1, 86_401, 30.5, True, None, "abc", [300], {}])
def test_bad_max_timeout_fails_closed(timeout):
    with pytest.raises(X402PaymentError, match="maxTimeoutSeconds"):
        parse_payment_required_v1(json.dumps(_v1(maxTimeoutSeconds=timeout)))
    with pytest.raises(X402PaymentError, match="maxTimeoutSeconds"):
        parse_payment_required_v2(_b64(_v2(maxTimeoutSeconds=timeout)))


@pytest.mark.parametrize("field", ["network", "asset", "payTo", "maxTimeoutSeconds", "resource"])
def test_v1_missing_required_field_fails_closed(field):
    with pytest.raises(X402PaymentError):
        parse_payment_required_v1(json.dumps(_drop(_v1(), field)))


@pytest.mark.parametrize("field", ["network", "asset", "payTo", "maxTimeoutSeconds", "amount"])
def test_v2_missing_required_field_fails_closed(field):
    with pytest.raises(X402PaymentError):
        parse_payment_required_v2(_b64(_drop(_v2(), field)))


@pytest.mark.parametrize("value", [42, [], {}, True])
def test_wrong_typed_strings_fail_closed(value):
    for field in ("payTo", "network", "asset", "description", "resource"):
        with pytest.raises(X402PaymentError):
            parse_payment_required_v1(json.dumps(_v1(**{field: value})))


def test_v2_network_must_be_caip2():
    with pytest.raises(X402PaymentError, match="CAIP-2"):
        parse_payment_required_v2(_b64(_v2(network="base-sepolia")))


@pytest.mark.parametrize("extra", ["x", 1, ["a"], True])
def test_non_object_extra_fails_closed(extra):
    with pytest.raises(X402PaymentError, match="extra"):
        parse_payment_required_v1(json.dumps(_v1(extra=extra)))
    with pytest.raises(X402PaymentError, match="extra"):
        parse_payment_required_v2(_b64(_v2(extra=extra)))


@pytest.mark.parametrize(
    "resource", [None, "https://api.example.com/x", [], {"description": "no url"}, {"url": 5}]
)
def test_v2_bad_resource_fails_closed(resource):
    data = json.loads(V2_JSON)
    if resource is None:
        del data["resource"]
    else:
        data["resource"] = resource
    with pytest.raises(X402PaymentError):
        parse_payment_required_v2(_b64(data))


def test_overlong_description_fails_closed():
    with pytest.raises(X402PaymentError, match="too long"):
        parse_payment_required_v1(json.dumps(_v1(description="x" * 8_193)))
    data = json.loads(V2_JSON)
    data["resource"]["description"] = "x" * 8_193
    with pytest.raises(X402PaymentError, match="too long"):
        parse_payment_required_v2(_b64(data))


@pytest.mark.parametrize(
    "accepts", [None, [], "exact", {"scheme": "exact"}, ["exact", 42, None, []], 7]
)
def test_bad_accepts_fails_closed(accepts):
    v1 = json.loads(V1_BODY)
    v1["accepts"] = accepts
    with pytest.raises(X402PaymentError):
        parse_payment_required_v1(json.dumps(v1))
    v2 = json.loads(V2_JSON)
    v2["accepts"] = accepts
    with pytest.raises(X402PaymentError):
        parse_payment_required_v2(_b64(v2))


@pytest.mark.parametrize(
    "header",
    [
        "not base64!!",
        _b64(b"not json"),
        _b64(b"\xff\xfe\x00"),
        _b64([1, 2, 3]),
        _b64("string"),
        _b64({"x402Version": 1, "accepts": []}),
        _b64({"x402Version": True, "accepts": []}),
        _b64({"x402Version": "2", "accepts": []}),
        _b64(b"[" * 40_000),  # deep nesting under the size cap
        "",
    ],
)
def test_v2_hostile_header_fails_closed(header):
    with pytest.raises(X402PaymentError):
        parse_payment_required_v2(header)


def test_v2_oversized_header_fails_closed_before_decoding():
    with pytest.raises(X402PaymentError, match="exceeds maximum length"):
        parse_payment_required_v2("A" * (PAYMENT_HEADER_MAX_BYTES + 4))


def test_v1_oversized_body_fails_closed():
    with pytest.raises(X402PaymentError, match="exceeds maximum length"):
        parse_payment_required_v1(b" " * (PAYMENT_BODY_MAX_BYTES + 1))


@pytest.mark.parametrize(
    "body", [b"\xff\xfe", b"[" * 40_000, b"[]", b'{"x402Version": 2, "accepts": []}']
)
def test_v1_hostile_body_fails_closed(body):
    with pytest.raises(X402PaymentError):
        parse_payment_required_v1(body)


def test_error_messages_do_not_echo_values():
    secret = PII_EMAIL
    with pytest.raises(X402PaymentError) as excinfo:
        parse_payment_required_v1(json.dumps(_v1(payTo=[secret])))
    assert secret not in str(excinfo.value)


@pytest.mark.parametrize(
    ("mime", "expected"),
    [
        ("application/json", "application/json"),
        ("text/html; charset=utf-8", "text/html"),
        (PII_EMAIL, ""),
        ("not a mime type", ""),
        (None, ""),
    ],
)
def test_mime_type_is_grammar_checked(mime, expected):
    assert parse_payment_required_v1(json.dumps(_v1(mimeType=mime))).mime_type == expected


# ---------------------------------------------------------------------------
# Channel location and precedence
# ---------------------------------------------------------------------------


def test_offer_from_response_precedence():
    b = X402Binding()
    all_three = httpx.Headers({HEADER_PAYMENT_REQUIRED: V2_HEADER, HEADER_PAYMENT: LEGACY})
    offer = b.offer_from_response(402, all_three, V1_BODY.encode())
    assert offer.channel == "v2-header"
    assert offer.raw_bytes == V2_HEADER.encode()

    offer = b.offer_from_response(402, httpx.Headers({HEADER_PAYMENT: LEGACY}), V1_BODY.encode())
    assert offer.channel == "v1-body"
    assert offer.raw_bytes == V1_BODY.encode()

    offer = b.offer_from_response(402, httpx.Headers({HEADER_PAYMENT: LEGACY}), b"")
    assert offer.channel == "legacy-header"
    assert b.parse_payment_required(offer).amount == "0.01"


def test_offer_from_response_plain_dict_headers_case_insensitive():
    offer = X402Binding().offer_from_response(402, {"payment-required": V2_HEADER})
    assert offer is not None and offer.channel == "v2-header"


@pytest.mark.parametrize(
    "body",
    [
        b"<html>Payment Required</html>",
        b'{"error": "pay up"}',
        b'{"x402Version": 2, "accepts": []}',  # v2 lives in the header only
        b'{"x402Version": true, "accepts": []}',
        b"\xff\xfe",
        b"[" * 40_000,
        b" " * (PAYMENT_BODY_MAX_BYTES + 1),
    ],
)
def test_non_offer_body_is_not_an_offer(body):
    assert X402Binding().offer_from_response(402, httpx.Headers(), body) is None


def test_no_offer_on_non_402():
    headers = httpx.Headers({HEADER_PAYMENT_REQUIRED: V2_HEADER})
    assert X402Binding().offer_from_response(200, headers, V1_BODY.encode()) is None


def test_parse_dispatches_by_channel():
    b = X402Binding()
    assert b.parse_payment_required(X402Offer("v2-header", V2_HEADER, b"")).x402_version == 2
    assert b.parse_payment_required(X402Offer("v1-body", V1_BODY, b"")).x402_version == 1
    assert b.parse_payment_required(X402Offer("legacy-header", LEGACY, b"")).x402_version is None


def test_present_but_malformed_v2_header_fails_closed_not_falls_through():
    b = X402Binding()
    headers = httpx.Headers({HEADER_PAYMENT_REQUIRED: "garbage!!", HEADER_PAYMENT: LEGACY})
    offer = b.offer_from_response(402, headers, None)
    with pytest.raises(X402PaymentError):
        b.parse_payment_required(offer)


# ---------------------------------------------------------------------------
# Token header on the paid retry
# ---------------------------------------------------------------------------


def test_token_header_names():
    b = X402Binding()
    v2 = parse_payment_required_v2(V2_HEADER)
    v1 = parse_payment_required_v1(V1_BODY)
    legacy = b.parse_payment_required(LEGACY)
    assert b.token_headers_for("tok", v2) == {HEADER_PAYMENT_SIGNATURE: "tok"}
    assert b.token_headers_for("tok", v1) == {HEADER_PAYMENT: "tok"}
    assert b.token_headers_for("tok", legacy) == {HEADER_PAYMENT: "tok"}
    assert b.token_headers("tok") == {HEADER_PAYMENT: "tok"}  # protocol method unchanged
    assert HEADER_PAYMENT_SIGNATURE == "PAYMENT-SIGNATURE"
    assert HEADER_PAYMENT_REQUIRED == "PAYMENT-REQUIRED"


# ---------------------------------------------------------------------------
# Gateway: spec offers reach the screening pipeline
# ---------------------------------------------------------------------------


def _server(offer_kind: str, *, description: str | None = None, amount: str = "10000"):
    """A MockTransport handler answering 402 + offer until it sees a payment header."""
    seen: list[httpx.Request] = []
    v1 = _v1(maxAmountRequired=amount)
    v2 = _v2(amount=amount)
    if description is not None:
        v1["accepts"][0]["description"] = description
        v2["resource"]["description"] = description

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if HEADER_PAYMENT_SIGNATURE in request.headers or HEADER_PAYMENT in request.headers:
            return httpx.Response(200, text="paid")
        if offer_kind == "v1":
            return httpx.Response(402, json=v1)
        return httpx.Response(402, headers={HEADER_PAYMENT_REQUIRED: _b64(v2)}, json={})

    return handler, seen


def _client(handler, signed: list[PaymentDetails], **kwargs) -> HardenedX402Client:
    async def signer(details: PaymentDetails) -> PaymentResponse:
        signed.append(details)
        return PaymentResponse(token="signed-token", details=details)  # noqa: S106

    return HardenedX402Client(
        payment_signer=signer,
        audit_writer=NullAuditWriter(),
        httpx_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        **kwargs,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "token_header", "absent_header"),
    [
        ("v1", HEADER_PAYMENT, HEADER_PAYMENT_SIGNATURE),
        ("v2", HEADER_PAYMENT_SIGNATURE, HEADER_PAYMENT),
    ],
)
async def test_gateway_pays_spec_offer_with_version_header(kind, token_header, absent_header):
    handler, seen = _server(kind)
    signed: list[PaymentDetails] = []
    async with _client(handler, signed) as client:
        resp = await client.get(URL)
    assert resp.status_code == 200
    assert resp.extensions["presidio_x402_paid_usd"] == pytest.approx(0.01)
    assert len(signed) == 1
    assert signed[0].x402_version == (1 if kind == "v1" else 2)
    assert signed[0].amount_atomic == "10000"
    paid = seen[-1]
    assert paid.headers[token_header] == "signed-token"
    assert absent_header not in paid.headers


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["v1", "v2"])
async def test_gateway_blocks_pii_in_spec_offer_description(kind):
    handler, seen = _server(kind, description=f"Report for {PII_EMAIL}")
    signed: list[PaymentDetails] = []
    async with _client(handler, signed, pii_action="block") as client:
        with pytest.raises(PIIBlockedError):
            await client.get(URL)
    assert signed == []
    assert len(seen) == 1  # no paid retry was attempted


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["v1", "v2"])
async def test_gateway_redacts_pii_in_spec_offer_description(kind):
    handler, _ = _server(kind, description=f"Report for {PII_EMAIL}")
    signed: list[PaymentDetails] = []
    async with _client(handler, signed, pii_action="redact") as client:
        resp = await client.get(URL)
    assert resp.status_code == 200
    assert PII_EMAIL not in signed[0].description


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["v1", "v2"])
async def test_gateway_prices_atomic_amount_against_policy(kind):
    """2 USDC ("2000000" atomic) is over a $1 per-call cap; 0.01 USDC is under it."""
    handler, _ = _server(kind, amount="2000000")
    signed: list[PaymentDetails] = []
    async with _client(handler, signed, policy={"max_per_call_usd": 1.0}) as client:
        with pytest.raises(PolicyViolationError):
            await client.get(URL)
    assert signed == []


@pytest.mark.asyncio
async def test_gateway_unpriceable_spec_offer_fails_closed():
    v2 = _v2(asset="0x" + "11" * 20)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(402, headers={HEADER_PAYMENT_REQUIRED: _b64(v2)})

    signed: list[PaymentDetails] = []
    async with _client(handler, signed) as client:
        with pytest.raises(X402PaymentError, match="Cannot price"):
            await client.get(URL)
    assert signed == []


@pytest.mark.asyncio
async def test_gateway_v1_offer_hash_binds_body_bytes():
    from presidio_x402.decision_ref import offer_hash

    handler, _ = _server("v1")
    captured: dict[str, object] = {}
    signed: list[PaymentDetails] = []
    client = _client(handler, signed)
    original = client._pipeline.screen

    async def spy(details, **kwargs):
        captured.update(kwargs)
        return await original(details, **kwargs)

    client._pipeline.screen = spy  # type: ignore[method-assign]
    async with client:
        await client.get(URL)
    # The hash is over the 402 body bytes exactly as the server sent them.
    assert captured["raw_offer_hash"] == offer_hash(httpx.Response(402, json=_v1()).content)
