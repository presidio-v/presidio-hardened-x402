# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""x402 protocol binding — HTTP 402 payment offers (x402 v1 and v2).

This module owns every x402-specific assumption that used to live in the
gateway: the payment header names, the supported scheme, and the parsing of the
402 payment offer into the rail-agnostic
:class:`~presidio_x402._types.PaymentDetails`. The screening core never sees
any of these details (v0.5.0 binding-layer refactor; session-3 T2).

Offer channels, in precedence order (:meth:`X402Binding.offer_from_response`):

1. **x402 v2** — a base64-encoded ``PaymentRequired`` JSON object in the
   ``PAYMENT-REQUIRED`` response header (:func:`parse_payment_required_v2`).
2. **x402 v1** — the ``PaymentRequired`` JSON object as the body of the 402,
   with ``"x402Version": 1`` (:func:`parse_payment_required_v1`).
3. **Legacy, non-spec** — bare JSON in an ``X-PAYMENT`` *response* header, the
   only channel this library read before 0.16 (:func:`parse_402_header`). It is
   kept unchanged for existing deployments, including its decimal-dollar
   reading of ``maxAmountRequired``. No reference x402 server sends it.

Amounts in the two spec channels are atomic units of ``asset``; they are
converted to a decimal USDC amount only when ``asset`` is a known USDC contract
on the offer's network (:data:`USDC_CONTRACTS`), and refused otherwise.

The paid retry carries the signer's token in ``PAYMENT-SIGNATURE`` for a v2
offer and in ``X-PAYMENT`` for a v1 or legacy offer
(:meth:`X402Binding.token_headers_for`). Building the ``PaymentPayload`` itself
(base64 JSON, including ``accepted`` for v2) is the signer's job.

Parsing hardening notes (F-04 2026-06-03, F1 2026-06-07) are preserved verbatim
from the pre-refactor gateway implementation — the bytes and error behaviour
are unchanged.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import logging
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Literal

from .._types import PaymentDetails, SettlementReceipt
from ..exceptions import X402PaymentError

logger = logging.getLogger("presidio_x402.bindings.x402")

#: x402 v1 request header for the signed payment, and the header the legacy
#: (non-spec) offer channel reads the offer from on the 402 response.
HEADER_PAYMENT = "X-PAYMENT"

#: x402 v2 response header carrying the base64-encoded ``PaymentRequired``.
HEADER_PAYMENT_REQUIRED = "PAYMENT-REQUIRED"

#: x402 v2 request header carrying the signer's base64-encoded ``PaymentPayload``.
HEADER_PAYMENT_SIGNATURE = "PAYMENT-SIGNATURE"

#: Where an offer was read from (see the module docstring for precedence).
OfferChannel = Literal["v2-header", "v1-body", "legacy-header"]

#: Headers a resource server may echo the settlement outcome back on, most
#: current first: ``PAYMENT-RESPONSE`` is the Coinbase x402 v2 spelling,
#: ``X-PAYMENT-RESPONSE`` the v1 one, and ``X-PAYMENT-RECEIPT`` the name this
#: library's own flow documentation has used since v0.1.0. All three carry the
#: same payload shape, so all three are accepted on the read path (Postel on the
#: receipt channel only — the *offer* channel stays strict).
SETTLEMENT_RECEIPT_HEADERS = ("PAYMENT-RESPONSE", "X-PAYMENT-RESPONSE", "X-PAYMENT-RECEIPT")

#: Max byte length of a settlement-receipt header before decoding. Same rationale
#: as :data:`PAYMENT_HEADER_MAX_BYTES`, an order of magnitude tighter: the
#: settle response is four short fields.
SETTLEMENT_RECEIPT_MAX_BYTES = 8_192

#: x402 rail network names → CAIP-2 chain ids. Deliberately small and explicit:
#: an unmapped network yields ``chain=None`` (the raw name is still recorded) so
#: the operator supplies the chain id rather than the library guessing one. A
#: wrong chain id would silently correlate a decision to a transaction on another
#: chain, which is worse than no chain id at all. Values already in CAIP-2 form
#: (x402 v2 uses them natively) pass through unchanged.
_CAIP2_BY_NETWORK = {
    "base": "eip155:8453",
    "base-mainnet": "eip155:8453",
    "base-sepolia": "eip155:84532",
    "ethereum": "eip155:1",
    "ethereum-mainnet": "eip155:1",
    "ethereum-sepolia": "eip155:11155111",
    "sepolia": "eip155:11155111",
    "polygon": "eip155:137",
    "polygon-mainnet": "eip155:137",
    "polygon-amoy": "eip155:80002",
    "avalanche": "eip155:43114",
    "avalanche-fuji": "eip155:43113",
    "iotex": "eip155:4689",
}

#: Circle's native USDC contract per CAIP-2 chain (lower-case). Used only to
#: resolve an offer that names an ``asset`` but no ``currency``: a known USDC
#: contract on the offer's own network reads as USDC, anything else is refused
#: rather than priced as a dollar stablecoin. Deliberately small; an operator
#: whose server uses another token sets ``currency`` explicitly.
USDC_CONTRACTS = {
    "eip155:8453": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",  # Base
    "eip155:84532": "0x036cbd53842c5426634e7929541ec2318f3dcf7e",  # Base Sepolia
    "eip155:1": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # Ethereum
    "eip155:11155111": "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238",  # Sepolia
    "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",  # Polygon
    "eip155:43114": "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e",  # Avalanche
}

# Supported x402 scheme (since v0.1.0).
SUPPORTED_SCHEME = "exact"

#: Bounds on ``requiredDeadlineSeconds``. The value comes from the server and
#: only reaches the replay fingerprint, but a non-integer must fail through the
#: sanitised error path instead of raising a raw ``ValueError``/``TypeError``/
#: ``OverflowError``, and an absurd value is refused rather than carried.
DEADLINE_MIN_SECONDS = 1
DEADLINE_MAX_SECONDS = 86_400
DEFAULT_DEADLINE_SECONDS = 300

#: Max length of string fields taken from an offer (an EVM address is 42
#: characters, a Solana one 44; a URL is capped generously).
_MAX_FIELD_CHARS = {"resource": 8_192, "url": 8_192, "description": 8_192, "reason": 8_192}
_DEFAULT_MAX_FIELD_CHARS = 256

# Max byte length of the raw X-PAYMENT header before JSON parsing. A malicious
# 402 server could otherwise force the client to allocate arbitrary memory in
# json.loads before any security control fires. 64 KiB is multiple orders of
# magnitude above any legitimate x402 accepts payload.
PAYMENT_HEADER_MAX_BYTES = 65_536

#: Max byte length of a 402 body considered as an x402 v1 offer. A larger body
#: is not parsed and is treated as "no offer" (the unpaid 402 is returned).
PAYMENT_BODY_MAX_BYTES = 65_536

#: Max ``accepts[]`` entries examined in a spec offer; later entries are ignored.
MAX_ACCEPTS_ENTRIES = 32

#: Decimals of Circle's native USDC on every chain in :data:`USDC_CONTRACTS`.
USDC_DECIMALS = 6

#: A uint256 has at most 78 decimal digits; an atomic amount longer than that
#: cannot be a token amount.
_MAX_ATOMIC_DIGITS = 78

#: ``type/subtype`` per RFC 6838 restricted-name grammar; parameters are dropped.
_MIME_NAME = r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}"
_MIME_RE = re.compile(f"{_MIME_NAME}/{_MIME_NAME}")

_LEGACY_LABEL = "X-PAYMENT entry"


@dataclass(frozen=True)
class X402Offer:
    """A payment offer as found on a 402 response, before parsing.

    Returned by :meth:`X402Binding.offer_from_response` and accepted by
    :meth:`X402Binding.parse_payment_required`.
    """

    channel: OfferChannel
    """Which channel the offer came from."""

    payload: str
    """The offer text: the base64 header value (v2), the body text (v1) or the
    bare JSON header value (legacy)."""

    raw_bytes: bytes
    """The transport bytes as received, for the decision-ref ``offer_hash``."""


def parse_402_header(header_value: str) -> PaymentDetails:
    """Parse the legacy ``X-PAYMENT`` *response* header of a 402 (non-spec).

    No x402 version puts the offer here: v1 sends it as the 402 body
    (:func:`parse_payment_required_v1`), v2 in ``PAYMENT-REQUIRED``
    (:func:`parse_payment_required_v2`). This channel is kept for deployments
    built against earlier releases of this library, with its original meaning:
    ``maxAmountRequired`` is a **decimal amount of the currency** (``"0.01"`` is
    one cent), not atomic units. ``requiredDeadlineSeconds`` is read, and the
    spec's ``maxTimeoutSeconds`` is accepted in its place.

    Expected JSON structure::

        {
          "accepts": [{
            "scheme": "exact",
            "network": "base-mainnet",
            "maxAmountRequired": "0.01",
            "resource": "https://...",
            "description": "...",
            "mimeType": "application/json",
            "payTo": "0x...",
            "asset": "0x...",
            "requiredDeadlineSeconds": 300,
            "extra": {}
          }]
        }

    ``currency`` (a ticker) is optional. Without it, ``asset`` must be a known USDC
    contract on ``network`` (:data:`USDC_CONTRACTS`); an offer with neither reads as
    USDC with a warning. Every field is type-checked, and a malformed value raises
    :class:`X402PaymentError` without echoing it.
    """
    if len(header_value.encode("utf-8")) > PAYMENT_HEADER_MAX_BYTES:
        raise X402PaymentError(
            f"X-PAYMENT header exceeds maximum length of {PAYMENT_HEADER_MAX_BYTES} bytes"
        )
    try:
        data = json.loads(header_value)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        # Also catch RecursionError: deeply nested JSON (small byte payload, under
        # the size cap above) makes json.loads recurse to the interpreter limit;
        # without this it would propagate uncaught and bypass the sanitised audit
        # path (F-04, 2026-06-03). Never embed the raw JSON (which may carry
        # wallet/PII fragments) in the message; the parse-error cause itself
        # carries only position info, so it is kept on __cause__ for debugging.
        raise X402PaymentError("Invalid X-PAYMENT header JSON") from exc

    # The top level must be a JSON object. A valid-but-non-object payload (a
    # bare array/number/string, e.g. a moderately nested list that parses before
    # the recursion limit) would otherwise reach data.get() and raise an uncaught
    # AttributeError outside the sanitised audit path (F-04, 2026-06-03).
    if not isinstance(data, dict):
        raise X402PaymentError("Invalid X-PAYMENT header JSON")

    accepts = data.get("accepts", [])
    if not accepts:
        raise X402PaymentError("X-PAYMENT header contains no 'accepts' entries")

    # Pick the first supported scheme. Each accepts[] entry must be a JSON object;
    # a hostile server can send a primitive (e.g. {"accepts": ["exact"]} or [42]),
    # and entry.get() on a non-dict would raise an uncaught AttributeError outside
    # the sanitised audit path (F1, 2026-06-07). Skip non-dict entries.
    chosen = None
    for entry in accepts:
        if isinstance(entry, dict) and entry.get("scheme") == SUPPORTED_SCHEME:
            chosen = entry
            break
    if chosen is None:
        schemes = [e.get("scheme") for e in accepts if isinstance(e, dict)]
        raise X402PaymentError(
            f"No supported payment scheme found. Server offered: {schemes}; "
            f"client supports: [{SUPPORTED_SCHEME!r}]"
        )

    # Every field is type-checked here: a value of the wrong JSON type would
    # otherwise raise a raw AttributeError/TypeError later (pay_to.lower(),
    # Decimal(amount)) outside the sanitised audit path. Error messages name the
    # field, never its value (it may carry wallet/PII fragments).
    extra = chosen.get("extra", {})
    if not isinstance(extra, dict):
        raise X402PaymentError("Invalid 'extra' in X-PAYMENT entry: must be an object")
    network = _required_str(chosen, "network")
    asset = _optional_str(chosen, "asset").strip()
    return PaymentDetails(
        resource_url=_required_str(chosen, "resource"),
        pay_to=_required_str(chosen, "payTo"),
        amount=_legacy_amount(chosen),
        currency=_resolve_currency(_optional_str(chosen, "currency").strip(), asset, network),
        network=network,
        deadline_seconds=_deadline_seconds(chosen),
        description=_optional_str(chosen, "description"),
        reason=_optional_str(chosen, "reason"),
        extra=extra,
        asset=asset,
        scheme=SUPPORTED_SCHEME,
    )


def parse_payment_required_v2(header_value: str) -> PaymentDetails:
    """Parse an x402 v2 ``PAYMENT-REQUIRED`` header (base64 ``PaymentRequired``).

    Decoded structure (reference SDK ``x402.schemas.payments.PaymentRequired``)::

        {
          "x402Version": 2,
          "resource": {"url": "https://...", "description": "...", "mimeType": "..."},
          "accepts": [{
            "scheme": "exact",
            "network": "eip155:84532",
            "asset": "0x036C...",
            "amount": "10000",
            "payTo": "0x...",
            "maxTimeoutSeconds": 300,
            "extra": {"name": "USDC", "version": "2"}
          }]
        }

    ``amount`` is in atomic units of ``asset``. ``resource.url`` becomes
    :attr:`PaymentDetails.resource_url` and ``resource.description``
    :attr:`PaymentDetails.description`, the fields PII screening reads.
    ``serviceName``, ``tags``, ``iconUrl``, ``error`` and ``extensions`` are not
    carried. Fails closed with :class:`X402PaymentError` on anything malformed.
    """
    if not isinstance(header_value, str):
        raise X402PaymentError("Invalid PAYMENT-REQUIRED header")
    encoded = header_value.strip().encode("ascii", errors="replace")
    if len(encoded) > PAYMENT_HEADER_MAX_BYTES:
        raise X402PaymentError(
            f"PAYMENT-REQUIRED header exceeds maximum length of {PAYMENT_HEADER_MAX_BYTES} bytes"
        )
    try:
        decoded = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), validate=True)
        text = decoded.decode("utf-8")
    except (binascii.Error, ValueError) as exc:
        raise X402PaymentError("Invalid PAYMENT-REQUIRED header: not base64 UTF-8") from exc
    data = _load_json_object(text, "PAYMENT-REQUIRED header")
    if not _version_is(data, 2):
        raise X402PaymentError("PAYMENT-REQUIRED header is not an x402 v2 offer")

    resource = data.get("resource")
    if not isinstance(resource, dict):
        raise X402PaymentError("Invalid 'resource' in x402 v2 offer: must be an object")
    where = "x402 v2 resource"
    resource_url = _required_str(resource, "url", where)
    description = _optional_str(resource, "description", where)
    mime_type = _mime_type(resource, where)
    return _choose_spec_entry(
        data,
        version=2,
        describe=lambda _entry: (resource_url, description, mime_type),
    )


def parse_payment_required_v1(body: str | bytes) -> PaymentDetails:
    """Parse an x402 v1 ``PaymentRequired`` object from the body of a 402.

    Structure (reference SDK ``x402.schemas.v1.PaymentRequiredV1``)::

        {
          "x402Version": 1,
          "error": "X-PAYMENT header is required",
          "accepts": [{
            "scheme": "exact",
            "network": "base-sepolia",
            "maxAmountRequired": "10000",
            "resource": "https://...",
            "description": "...",
            "mimeType": "application/json",
            "payTo": "0x...",
            "maxTimeoutSeconds": 300,
            "asset": "0x036C...",
            "extra": {"name": "USDC", "version": "2"}
          }]
        }

    ``maxAmountRequired`` is in atomic units of ``asset``. The chosen entry's
    ``resource``/``description`` become :attr:`PaymentDetails.resource_url` /
    :attr:`PaymentDetails.description`. Fails closed on anything malformed.
    """
    raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    if len(raw) > PAYMENT_BODY_MAX_BYTES:
        raise X402PaymentError(
            f"x402 v1 offer body exceeds maximum length of {PAYMENT_BODY_MAX_BYTES} bytes"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise X402PaymentError("Invalid x402 v1 offer body: not UTF-8") from exc
    data = _load_json_object(text, "x402 v1 offer body")
    if not _version_is(data, 1):
        raise X402PaymentError("402 body is not an x402 v1 offer")
    where = "x402 v1 payment requirement"
    return _choose_spec_entry(
        data,
        version=1,
        describe=lambda entry: (
            _required_str(entry, "resource", where),
            _optional_str(entry, "description", where),
            _mime_type(entry, where),
        ),
    )


def _load_json_object(text: str, what: str) -> dict:
    """``json.loads`` that only ever raises a sanitised :class:`X402PaymentError`."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise X402PaymentError(f"Invalid {what} JSON") from exc
    if not isinstance(data, dict):
        raise X402PaymentError(f"Invalid {what} JSON: not an object")
    return data


def _version_is(data: dict, version: int) -> bool:
    value = data.get("x402Version")
    return isinstance(value, int) and not isinstance(value, bool) and value == version


def _choose_spec_entry(data: dict, *, version: int, describe) -> PaymentDetails:  # noqa: ANN001
    """The first ``exact`` requirement that parses and prices, or a sanitised error.

    Unlike the legacy path, a malformed or unpriceable ``exact`` entry does not
    end the search: a server commonly lists one entry per network, and the first
    may be a token this library cannot price. If no entry qualifies, the error
    from the first ``exact`` entry is raised.
    """
    accepts = data.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        raise X402PaymentError(f"x402 v{version} offer contains no 'accepts' entries")
    first_error: X402PaymentError | None = None
    for entry in accepts[:MAX_ACCEPTS_ENTRIES]:
        if not isinstance(entry, dict) or entry.get("scheme") != SUPPORTED_SCHEME:
            continue
        try:
            resource_url, description, mime_type = describe(entry)
            return _spec_details(
                entry,
                version=version,
                resource_url=resource_url,
                description=description,
                mime_type=mime_type,
            )
        except X402PaymentError as exc:
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error
    schemes = [
        e["scheme"][:32]
        for e in accepts[:MAX_ACCEPTS_ENTRIES]
        if isinstance(e, dict) and isinstance(e.get("scheme"), str)
    ]
    raise X402PaymentError(
        f"No supported payment scheme found. Server offered: {schemes}; "
        f"client supports: [{SUPPORTED_SCHEME!r}]"
    )


def _spec_details(
    entry: dict, *, version: int, resource_url: str, description: str, mime_type: str
) -> PaymentDetails:
    """One spec ``PaymentRequirements`` entry → :class:`PaymentDetails`."""
    where = f"x402 v{version} payment requirement"
    network = _required_str(entry, "network", where).strip()
    if version >= 2:
        namespace, sep, reference = network.partition(":")
        if not (sep and _is_caip2(namespace, reference)):
            raise X402PaymentError(f"Invalid 'network' in {where}: must be a CAIP-2 chain id")
    asset = _required_str(entry, "asset", where).strip()
    pay_to = _required_str(entry, "payTo", where)
    atomic = _atomic_amount(entry, "maxAmountRequired" if version == 1 else "amount", where)
    deadline = _bounded_seconds(entry, "maxTimeoutSeconds", where)
    extra = entry.get("extra")
    if extra is None:
        extra = {}
    if not isinstance(extra, dict):
        raise X402PaymentError(f"Invalid 'extra' in {where}: must be an object")
    chain = caip2_for_network(network)
    if chain is None or USDC_CONTRACTS.get(chain) != asset.lower():
        raise X402PaymentError(
            f"Cannot price {where}: 'asset' is not a known USDC contract on its network"
        )
    return PaymentDetails(
        resource_url=resource_url,
        pay_to=pay_to,
        amount=atomic_to_decimal(atomic, USDC_DECIMALS),
        currency="USDC",
        network=network,
        deadline_seconds=deadline,
        description=description,
        reason=_optional_str(entry, "reason", where),
        extra=extra,
        asset=asset,
        x402_version=version,
        scheme=SUPPORTED_SCHEME,
        amount_atomic=atomic,
        mime_type=mime_type,
    )


def _atomic_amount(entry: dict, name: str, where: str) -> str:
    """An atomic token amount: a string of 1-78 ASCII digits, nothing else."""
    if name not in entry:
        raise X402PaymentError(f"Missing required field in {where}")
    raw = entry[name]
    if (
        not isinstance(raw, str)
        or not raw.isascii()
        or not raw.isdigit()
        or not 1 <= len(raw) <= _MAX_ATOMIC_DIGITS
    ):
        raise X402PaymentError(
            f"Invalid '{name}' in {where}: must be a string of digits (atomic units)"
        )
    return raw


def atomic_to_decimal(atomic: str, decimals: int) -> str:
    """Exact decimal string for an atomic amount: ``("10000", 6)`` → ``"0.01"``.

    String arithmetic, so no precision is lost for any uint256 value.
    """
    if not (atomic.isascii() and atomic.isdigit()) or decimals < 0:
        raise X402PaymentError("Invalid atomic amount")
    digits = atomic.lstrip("0") or "0"
    if decimals == 0:
        return digits
    padded = digits.rjust(decimals + 1, "0")
    whole, frac = padded[:-decimals], padded[-decimals:].rstrip("0")
    return f"{whole}.{frac}" if frac else whole


def _mime_type(entry: dict, where: str) -> str:
    """``mimeType`` reduced to ``type/subtype``; ``""`` if it does not fit the grammar.

    The value is not PII-screened, so only a token-grammar value is carried.
    """
    value = _optional_str(entry, "mimeType", where).split(";", 1)[0].strip()
    return value if _MIME_RE.fullmatch(value) else ""


def _resolve_currency(currency: str, asset: str, network: str) -> str:
    """The ticker the policy prices, checked against the token contract.

    - stated currency, no or unknown asset: the stated currency (the asset is
      still fingerprinted);
    - stated currency contradicting a known USDC contract: refused;
    - no currency, known USDC contract on this network: ``"USDC"``;
    - no currency, any other asset: refused, never priced as a dollar token;
    - no currency, no asset: ``"USDC"`` as before, with a warning.
    """
    chain = caip2_for_network(network)
    known_usdc = bool(asset) and chain is not None and USDC_CONTRACTS.get(chain) == asset.lower()
    if currency:
        if known_usdc and currency.upper() != "USDC":
            raise X402PaymentError(
                "X-PAYMENT entry 'currency' contradicts its 'asset' (a USDC contract)"
            )
        return currency
    if known_usdc:
        return "USDC"
    if asset:
        raise X402PaymentError(
            "X-PAYMENT entry names an 'asset' that is not a known USDC contract on its "
            "network and states no 'currency'; refusing to price it as USDC"
        )
    logger.warning(
        "X-PAYMENT entry states neither 'currency' nor 'asset'; assuming USDC. "
        "Servers should send 'asset' (x402 v1) or 'currency'."
    )
    return "USDC"


def _field_limit(name: str) -> int:
    return _MAX_FIELD_CHARS.get(name, _DEFAULT_MAX_FIELD_CHARS)


def _required_str(entry: dict, name: str, where: str = _LEGACY_LABEL) -> str:
    """A non-empty string field, or a sanitised :class:`X402PaymentError`."""
    if name not in entry:
        raise X402PaymentError(f"Missing required field in {where}")
    value = entry[name]
    if not isinstance(value, str) or not value.strip():
        raise X402PaymentError(f"Invalid '{name}' in {where}: must be a non-empty string")
    if len(value) > _field_limit(name):
        raise X402PaymentError(f"Invalid '{name}' in {where}: too long")
    return value


def _optional_str(entry: dict, name: str, where: str = _LEGACY_LABEL) -> str:
    """An optional string field (``""`` when absent or JSON ``null``)."""
    value = entry.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise X402PaymentError(f"Invalid '{name}' in {where}: must be a string")
    if len(value) > _field_limit(name):
        raise X402PaymentError(f"Invalid '{name}' in {where}: too long")
    return value


# Legacy X-PAYMENT header only: its maxAmountRequired is a decimal dollar amount
# (x402 v1/v2 amounts are atomic units, checked by _atomic_amount). Plain ASCII
# decimal, up to 30 integer and 18 fractional digits, no sign, exponent,
# whitespace, underscore or non-ASCII digit: Decimal() accepts all of those and
# would price "1e400" as infinity or hand "1_0" to the signer verbatim
# (2026-11-29 claims pass, C05).
_LEGACY_AMOUNT_RE = re.compile(r"[0-9]{1,30}(?:\.[0-9]{1,18})?")
_LEGACY_MAX_INT_DIGITS = 30


def _legacy_amount(entry: dict) -> str:
    """The legacy header's ``maxAmountRequired`` as a plain decimal-dollar string.

    Applies to the non-spec ``X-PAYMENT`` header only; spec offers carry atomic
    units and go through :func:`_atomic_amount` and :func:`atomic_to_decimal`. A
    string must match ``_LEGACY_AMOUNT_RE``. A JSON number is still accepted, as
    before: an int within 30 digits, or a finite float in its shortest decimal
    form without exponent (``0.1`` stays ``"0.1"``, ``1e-05`` becomes
    ``"0.00001"``). Booleans and non-finite numbers are refused; the error never
    echoes the value.
    """
    raw = entry.get("maxAmountRequired")
    if isinstance(raw, bool):
        raise X402PaymentError("Invalid 'maxAmountRequired' in X-PAYMENT entry: not a number")
    if isinstance(raw, int):
        # No math.isfinite on ints: it raises OverflowError above ~1e308.
        if raw < 0 or len(str(raw)) > _LEGACY_MAX_INT_DIGITS:
            raise X402PaymentError("Invalid 'maxAmountRequired' in X-PAYMENT entry: out of range")
        return str(raw)
    if isinstance(raw, float):
        if not math.isfinite(raw):
            raise X402PaymentError("Invalid 'maxAmountRequired' in X-PAYMENT entry: not finite")
        text = format(Decimal(repr(raw)), "f")
    else:
        text = _required_str(entry, "maxAmountRequired")
    if not _LEGACY_AMOUNT_RE.fullmatch(text):
        raise X402PaymentError(
            "Invalid 'maxAmountRequired' in X-PAYMENT entry: not a plain decimal amount"
        )
    return text


def _deadline_seconds(entry: dict) -> int:
    """Legacy-path deadline: ``requiredDeadlineSeconds``, else the spec's
    ``maxTimeoutSeconds``, else :data:`DEFAULT_DEADLINE_SECONDS`."""
    for name in ("requiredDeadlineSeconds", "maxTimeoutSeconds"):
        if name in entry:
            return _bounded_seconds(entry, name, _LEGACY_LABEL)
    return DEFAULT_DEADLINE_SECONDS


def _bounded_seconds(entry: dict, name: str, where: str) -> int:
    """A timeout/deadline field as a bounded int, or a sanitised error.

    Accepts a JSON integer or a string of ASCII digits (``int("300")`` was
    accepted before, so existing servers keep working). Refuses booleans,
    floats (no silent truncation of 300.9), ``null``, lists, objects, signs,
    whitespace and values outside [``DEADLINE_MIN_SECONDS``,
    ``DEADLINE_MAX_SECONDS``].
    """
    if name not in entry:
        raise X402PaymentError(f"Missing required field in {where}")
    raw = entry[name]
    if isinstance(raw, bool):
        value = None
    elif isinstance(raw, int):
        value = raw
    elif isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 6:
        value = int(raw)
    else:
        value = None
    if value is None or not DEADLINE_MIN_SECONDS <= value <= DEADLINE_MAX_SECONDS:
        raise X402PaymentError(
            f"Invalid '{name}' in {where}: must be an integer "
            f"between {DEADLINE_MIN_SECONDS} and {DEADLINE_MAX_SECONDS}"
        )
    return value


def caip2_for_network(network: str) -> str | None:
    """Map an x402 network identifier to a CAIP-2 chain id, or ``None``.

    Pass-through for values already in CAIP-2 form (``namespace:reference``,
    per CAIP-2's own grammar), table lookup for the rail's short names, and
    ``None`` for anything else — never a guess. ``None`` is a well-formed
    outcome: the caller records the raw network string and the operator
    supplies the chain id.
    """
    if not isinstance(network, str) or not network:
        return None
    candidate = network.strip()
    namespace, sep, reference = candidate.partition(":")
    if sep and _is_caip2(namespace, reference):
        return candidate
    return _CAIP2_BY_NETWORK.get(candidate.lower())


def _is_caip2(namespace: str, reference: str) -> bool:
    """CAIP-2 grammar: ``[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}``."""
    return (
        3 <= len(namespace) <= 8
        and all(c.isdigit() or c.islower() or c == "-" for c in namespace)
        and namespace.isascii()
        and 1 <= len(reference) <= 32
        and reference.isascii()
        and all(c.isalnum() or c in "-_" for c in reference)
    )


def _coerce_index(value: object) -> int | None:
    """A non-negative block height / log index, or ``None``.

    ``bool`` is excluded explicitly (it is an ``int`` subclass, and ``True`` is
    not a block number). A float is refused rather than truncated.
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def parse_settlement_receipt(raw: str | bytes) -> SettlementReceipt | None:
    """Parse an x402 settlement echo into rail-agnostic facts, or ``None``.

    The payload is the facilitator's settle response, base64-encoded (the x402
    convention) or bare JSON::

        {"success": true, "transaction": "0x…", "network": "base-sepolia", "payer": "0x…"}

    **Never raises and never affects the payment.** The paid response has already
    been received by the time this runs; a hostile or broken server must not be
    able to turn a successful payment into an exception, so every failure path
    returns ``None``. ``block_number``/``log_index`` are read only if the server
    volunteered them (most do not) — see :class:`~presidio_x402._types.SettlementReceipt`.
    """
    try:
        raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    except UnicodeEncodeError:
        return None
    if not raw_bytes or len(raw_bytes) > SETTLEMENT_RECEIPT_MAX_BYTES:
        return None

    data = _decode_receipt_payload(raw_bytes)
    if data is None:
        return None

    network = data.get("network")
    network = network.strip() if isinstance(network, str) else ""
    tx_hash = data.get("transaction")
    if not isinstance(tx_hash, str) or not tx_hash:
        tx_hash = data.get("txHash") if isinstance(data.get("txHash"), str) else None
    payer = data.get("payer") if isinstance(data.get("payer"), str) else None
    block_number = _coerce_index(data.get("blockNumber", data.get("block_number")))
    log_index = _coerce_index(data.get("logIndex", data.get("log_index")))

    if not network and not tx_hash:
        # Nothing correlatable was echoed — treat as "no receipt" rather than
        # manufacturing an empty one.
        return None

    return SettlementReceipt(
        network=network,
        chain=caip2_for_network(network),
        tx_hash=tx_hash or None,
        block_number=block_number,
        log_index=log_index,
        payer=payer,
        success=data.get("success") is True,
        observed_at=datetime.now(tz=UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        receipt_hash="sha256:" + hashlib.sha256(raw_bytes).hexdigest(),
    )


def _decode_receipt_payload(raw_bytes: bytes) -> dict | None:
    """Base64-then-JSON, falling back to bare JSON. ``None`` on anything else."""
    candidates: list[bytes] = []
    with contextlib.suppress(binascii.Error, ValueError):
        candidates.append(base64.b64decode(raw_bytes, validate=True))
    candidates.append(raw_bytes)
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, ValueError, RecursionError, UnicodeDecodeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


class X402Binding:
    """The reference :class:`~presidio_x402._types.PaymentProtocolBinding`.

    Reads the x402 payment offer of an HTTP 402 from the v2 ``PAYMENT-REQUIRED``
    header, the v1 JSON body, or the legacy ``X-PAYMENT`` response header (in
    that order, :meth:`offer_from_response`), and sends the signed token on the
    retried request in ``PAYMENT-SIGNATURE`` (v2) or ``X-PAYMENT`` (v1, legacy)
    (:meth:`token_headers_for`).

    The protocol methods :meth:`payment_offer` and :meth:`token_headers` keep
    their pre-0.16 meaning (legacy header in, ``X-PAYMENT`` out);
    :class:`~presidio_x402.gateway.HardenedX402Client` prefers the two
    version-aware methods when a binding has them.
    """

    name = "x402"
    payment_required_status = 402
    header_name = HEADER_PAYMENT

    def payment_offer(self, status_code: int, headers: dict[str, str]) -> str | None:
        """Return the legacy ``X-PAYMENT`` response-header offer, or ``None``.

        Header-only and legacy-only, as before 0.16. Use
        :meth:`offer_from_response` to read spec (v1 body, v2 header) offers.
        """
        if status_code != self.payment_required_status:
            return None
        # Header lookup is case-insensitive at the httpx layer; callers pass
        # the already-normalised mapping. A 402 without the header is treated
        # as "no offer" — the gateway returns the response unmodified.
        return headers.get(self.header_name)

    def offer_from_response(
        self, status_code: int, headers: object, body: bytes | None = None
    ) -> X402Offer | None:
        """Locate the payment offer of a 402, or ``None`` if there is none.

        Precedence: v2 ``PAYMENT-REQUIRED`` header, then a v1 JSON body
        (``"x402Version": 1``), then the legacy ``X-PAYMENT`` response header.
        Only the v1 body is inspected here (to tell an offer from an ordinary
        error page); a present header is returned as-is and validated by
        :meth:`parse_payment_required`, which fails closed. A body over
        :data:`PAYMENT_BODY_MAX_BYTES` is not considered.
        """
        if status_code != self.payment_required_status:
            return None
        v2 = _header_str(headers, HEADER_PAYMENT_REQUIRED)
        if v2:
            return X402Offer(
                "v2-header",
                v2,
                _raw_header_value(headers, HEADER_PAYMENT_REQUIRED) or v2.encode("utf-8"),
            )
        if body and len(body) <= PAYMENT_BODY_MAX_BYTES:
            body_bytes = bytes(body)
            try:
                text = body_bytes.decode("utf-8")
                data = json.loads(text)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                data = None
            if isinstance(data, dict) and _version_is(data, 1):
                return X402Offer("v1-body", text, body_bytes)
        elif body:
            logger.warning(
                "402 body exceeds %d bytes; not read as an x402 v1 offer", PAYMENT_BODY_MAX_BYTES
            )
        legacy = _header_str(headers, HEADER_PAYMENT)
        if legacy:
            return X402Offer(
                "legacy-header",
                legacy,
                _raw_header_value(headers, HEADER_PAYMENT) or legacy.encode("utf-8"),
            )
        return None

    def parse_payment_required(self, offer: X402Offer | str) -> PaymentDetails:
        """Parse the rail's payment offer into rail-agnostic details.

        An :class:`X402Offer` is parsed per its channel; a plain ``str`` is the
        legacy ``X-PAYMENT`` header JSON (the pre-0.16 contract). Raises
        :class:`~presidio_x402.exceptions.X402PaymentError` on any malformed
        offer (fail-closed; hardened per F-04/F1).
        """
        if isinstance(offer, X402Offer):
            if offer.channel == "v2-header":
                return parse_payment_required_v2(offer.payload)
            if offer.channel == "v1-body":
                return parse_payment_required_v1(offer.payload)
            return parse_402_header(offer.payload)
        return parse_402_header(offer)

    def token_headers(self, token: str) -> dict[str, str]:
        """Headers carrying the signed payment token on the retried request
        (``X-PAYMENT``; version-unaware, see :meth:`token_headers_for`)."""
        return {self.header_name: token}

    def token_headers_for(self, token: str, details: PaymentDetails) -> dict[str, str]:
        """The token header for the offer's x402 version: ``PAYMENT-SIGNATURE``
        for v2, ``X-PAYMENT`` for v1 and legacy offers."""
        if details.x402_version == 2:
            return {HEADER_PAYMENT_SIGNATURE: token}
        return {HEADER_PAYMENT: token}

    def settlement_receipt(self, headers: object) -> SettlementReceipt | None:
        """Settlement facts echoed on the paid response, or ``None``.

        Optional protocol extension (v0.10.0): the gateway probes for this method
        with ``getattr`` and skips capture when a binding does not implement it.
        Reads transport bytes via ``headers.raw`` when the client retained them,
        so :attr:`~presidio_x402._types.SettlementReceipt.receipt_hash` binds the
        parsed facts to the bytes actually received rather than to a re-encoding.
        """
        get = getattr(headers, "get", None)
        if get is None:
            return None
        for name in SETTLEMENT_RECEIPT_HEADERS:
            raw = _raw_header_value(headers, name)
            if raw is None:
                value = get(name)
                if not isinstance(value, str) or not value:
                    continue
                raw = value
            receipt = parse_settlement_receipt(raw)
            if receipt is not None:
                return receipt
            logger.debug("settlement receipt header %s present but unparseable", name)
        return None


def _header_str(headers: object, name: str) -> str | None:
    """A header value by case-insensitive name from httpx headers or a plain mapping."""
    get = getattr(headers, "get", None)
    if get is None:
        return None
    value = get(name)
    if value is None and isinstance(headers, dict):
        lowered = name.lower()
        value = next((v for k, v in headers.items() if str(k).lower() == lowered), None)
    return value if isinstance(value, str) and value else None


def _raw_header_value(headers: object, name: str) -> bytes | None:
    """One header's transport bytes, when the HTTP client retained them."""
    raw_pairs = getattr(headers, "raw", None)
    if not raw_pairs:
        return None
    target = name.lower().encode("ascii")
    for raw_name, raw_value in raw_pairs:
        if bytes(raw_name).lower() == target:
            return bytes(raw_value)
    return None
