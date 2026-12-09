# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""End-to-end transmission experiment on the reference x402 SDK (PyPI ``x402==2.30.0``).

Question: which of the synthetic personal identifiers in an x402 offer reach the
*facilitator*, under v1 and v2 delivery, with and without client-side screening?

Everything runs in-process; no socket is opened.

* Resource server, v2: the SDK's ``x402ResourceServer`` + exact/EVM server scheme behind
  the SDK's FastAPI ``payment_middleware``, served through ``httpx.ASGITransport``.
* Resource server, v1: the 2.30.0 Python SDK ships no v1 server ("V2 only (no
  server-side for V1)", ``x402/mechanisms/evm/exact/register.py``). :func:`build_v1_app`
  rebuilds one from the SDK's v1 schema models and ``HTTPFacilitatorClient``.
* Facilitator: the SDK's own ``x402Facilitator`` with ``register_exact_evm_facilitator``
  (v2 and v1 exact/EVM), reached over ``httpx.MockTransport`` so every request body is
  recorded. Its chain access goes to :class:`StubChain`, an in-memory EIP-3009 token
  (balance, used nonces, asset bytecode). The signature, recipient, amount, validity
  window and network are checked by the SDK code; see README for what the stub decides.
* Client: the SDK's ``x402Client`` + ``register_exact_evm_client`` + ``x402AsyncTransport``;
  EIP-3009 signing with a fixed, public throwaway key (offline).

Usage::

    .venv/bin/python -m experiments.transmission.run_transmission --pii-mode regex
    .venv/bin/python -m experiments.transmission.run_transmission --pii-mode nlp
    PYTHONPATH=../public-parsing/src .venv/bin/python -m \\
        experiments.transmission.run_transmission --pii-mode nlp --gateway-offer-parsing
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import dataclasses
import difflib
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, unquote_plus

import httpx

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"

# ---------------------------------------------------------------------------
# Scenario constants (all synthetic)
# ---------------------------------------------------------------------------

#: Synthetic personal data. 202-555-01xx is a reserved fictional number range;
#: example.com is reserved by RFC 2606. Name parts are matched as whole words.
PII: dict[str, str] = {
    "name": "Jane Doe",
    "first": "Jane",
    "last": "Doe",
    "email": "jane.doe@example.com",
    "dob": "1980-03-14",
    "phone": "202-555-0143",
    "phone_digits": "2025550143",
}
_WORD_KEYS = frozenset({"first", "last"})

RESOURCE_ORIGIN = "http://resource.test"
FACILITATOR_URL = "https://facilitator.test"

NEUTRAL_DESCRIPTION = "Laboratory results (JSON)"
#: The SDK's description is per *route* (``RouteConfig.description``), not per request.
PII_DESCRIPTION = "Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143"

_P1_REQUEST = "/api/records?patient=Jane%20Doe&email=jane.doe@example.com"

SCENARIOS: dict[str, dict[str, Any]] = {
    # Identifier only in the query string; neutral server-written description.
    "p1_url": {
        "versions": (1, 2),
        "route_v2": "GET /api/records",
        "path": "/api/records",
        "request": _P1_REQUEST,
        "description": NEUTRAL_DESCRIPTION,
        "bazaar": False,
        "v1_resource": "full_url",
    },
    # Same, v1 with resource = origin + path (no query), as legacy x402-express/next.
    "p1_url_v1path": {
        "versions": (1,),
        "route_v2": "GET /api/records",
        "path": "/api/records",
        "request": _P1_REQUEST,
        "description": NEUTRAL_DESCRIPTION,
        "bazaar": False,
        "v1_resource": "path_only",
    },
    # Query-string identifier plus a server-written description naming the patient.
    "p1_url_desc": {
        "versions": (1, 2),
        "route_v2": "GET /api/records",
        "path": "/api/records",
        "request": _P1_REQUEST,
        "description": PII_DESCRIPTION,
        "bazaar": False,
        "v1_resource": "full_url",
    },
    # v2 only: identifier in a path segment of a route declaring the Bazaar extension.
    "p2_path_bazaar": {
        "versions": (2,),
        "route_v2": "GET /api/patients/[name]",
        "path": "/api/patients/{name}",
        "request": "/api/patients/Jane%20Doe?email=jane.doe@example.com",
        "description": NEUTRAL_DESCRIPTION,
        "bazaar": True,
        "v1_resource": "full_url",
    },
}

ARMS = ("reference", "omit", "redact", "block", "presidio_gateway", "tamper_sig")
#: v2-only arms probing the ``extensions`` channel.
ARMS_V2_EXTRA = ("omit_all", "omit_all_builder_code", "oracle_redact")
#: Arms run with ``--gateway-offer-parsing`` (offer-parsing branch of presidio_x402).
GATEWAY_ARMS = ("reference", "gateway_echo", "gateway_omit", "gateway_redacted")

PAY_TO = "0x000000000000000000000000000000000000dEaD"
USDC_BASE_SEPOLIA = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
NETWORK_V2 = "eip155:84532"
NETWORK_V1 = "base-sepolia"
PRICE_ATOMIC = "10000"  # 0.01 USDC

#: Throwaway keys, derived from public labels so runs are reproducible. Anyone can
#: recompute them; they must never hold funds. Signing is offline.
KEY_LABEL = b"presidio-hardened-x402 transmission experiment throwaway key"
FACILITATOR_KEY_LABEL = b"presidio-hardened-x402 transmission experiment facilitator key"

#: Paper recommendation (array-r1 main.tex, sec:experiments:recommendation):
#: mode=nlp, all six entity types, min_score=0.5.
PAPER_ENTITIES = [
    "EMAIL_ADDRESS",
    "PERSON",
    "PHONE_NUMBER",
    "US_SSN",
    "CREDIT_CARD",
    "IBAN_CODE",
]
PAPER_MIN_SCORE = 0.5

#: Fields whose values change every run (fresh nonce, clock-based validity window,
#: signature over both, tx hash derived from the nonce). Normalised for diffs only.
VOLATILE_KEYS = frozenset({"nonce", "validAfter", "validBefore", "signature", "transaction"})

#: Headers whose values are base64 JSON in x402 (decoded regardless of length).
B64_HEADERS = frozenset(
    {
        "payment-required",
        "payment-signature",
        "payment-response",
        "x-payment",
        "x-payment-response",
    }
)


def _tldextract_offline() -> None:
    """presidio-analyzer's email recogniser calls ``tldextract.extract``, whose default
    extractor fetches the public suffix list over the network and falls back to the
    bundled snapshot. Swap it for a snapshot-only extractor: no network, no disk cache."""
    try:
        import tldextract.tldextract as tx
    except ImportError:
        return
    tx.TLD_EXTRACTOR = tx.TLDExtract(
        cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True
    )


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------


@dataclass
class Message:
    channel: str  # client->resource_server | resource_server->client | ->facilitator
    label: str
    raw: bytes
    json_body: Any = None


@dataclass
class RunLog:
    messages: list[Message] = field(default_factory=list)

    def add(self, channel: str, label: str, raw: bytes, json_body: Any = None) -> None:
        self.messages.append(Message(channel, label, raw, json_body))


def _serialize_request(req: httpx.Request) -> bytes:
    """HTTP/1.1 serialisation of an httpx request: request line, headers as httpx
    holds them (``headers.raw``, i.e. the bytes it would put on the wire), body."""
    head = [f"{req.method} {req.url.raw_path.decode('ascii')} HTTP/1.1".encode("ascii")]
    head += [k + b": " + v for k, v in req.headers.raw]
    return b"\r\n".join(head) + b"\r\n\r\n" + (req.content or b"")


def _serialize_response(resp: httpx.Response, body: bytes) -> bytes:
    head = [f"HTTP/1.1 {resp.status_code}".encode("ascii")]
    head += [k + b": " + v for k, v in resp.headers.raw]
    return b"\r\n".join(head) + b"\r\n\r\n" + body


class RecordingTransport(httpx.AsyncBaseTransport):
    """Records every client->resource-server request and its response."""

    def __init__(self, inner: httpx.AsyncBaseTransport, log: RunLog) -> None:
        self._inner = inner
        self._log = log
        self._n = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self._n += 1
        paid = any(
            h.lower() in (b"payment-signature", b"x-payment") for h, _ in request.headers.raw
        )
        label = f"#{self._n} {'paid retry' if paid else 'initial'}"
        self._log.add("client->resource_server", label, _serialize_request(request))
        resp = await self._inner.handle_async_request(request)
        body = await resp.aread()
        self._log.add(
            "resource_server->client",
            f"#{self._n} {resp.status_code}",
            _serialize_response(resp, body),
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            content=body,
            extensions=resp.extensions,
        )


# ---------------------------------------------------------------------------
# Facilitator: SDK x402Facilitator on an in-memory chain stub
# ---------------------------------------------------------------------------


def _account(label: bytes):
    from eth_account import Account
    from eth_utils import keccak

    return Account.from_key(keccak(label))


class _RevertError(Exception):
    """Stands in for an on-chain revert of the stub token."""


class StubChain:
    """In-memory chain for the SDK's ``FacilitatorEvmSigner`` protocol.

    One EIP-3009 token (Base Sepolia USDC address) with a balance for the payer and a
    used-nonce set. The SDK decides validity; the stub answers chain reads:
    ``get_code`` (asset is a contract, payer is an EOA), ``read_contract``
    (``transferWithAuthorization`` simulation: correct token, unused nonce,
    sufficient balance), ``write_contract`` (applies the transfer) and
    ``wait_for_transaction_receipt`` (status 1, ``logs=None``; the SDK then skips its
    Transfer-event check). Every call is logged by function name.
    """

    def __init__(self, payer: str, facilitator_address: str) -> None:
        self.calls: list[str] = []
        self.used_nonces: set[str] = set()
        self.balances = {payer.lower(): 10**12}
        self._address = facilitator_address

    def get_addresses(self) -> list[str]:
        return [self._address]

    def get_chain_id(self) -> int:
        return 84532

    def get_code(self, address: str) -> bytes:
        self.calls.append("get_code")
        return b"\x60\x80\x60\x40" if address.lower() == USDC_BASE_SEPOLIA.lower() else b""

    def get_balance(self, address: str, token_address: str) -> int:
        self.calls.append("get_balance")
        return self.balances.get(address.lower(), 0)

    @staticmethod
    def _nonce_key(nonce: Any) -> str:
        return bytes(nonce).hex() if isinstance(nonce, bytes | bytearray) else str(nonce)

    def _check_transfer(self, address: str, args: tuple) -> tuple[str, int, str]:
        from_addr, _to, value, _va, _vb, nonce = args[:6]
        if address.lower() != USDC_BASE_SEPOLIA.lower():
            raise _RevertError("unknown token")
        key = self._nonce_key(nonce)
        if key in self.used_nonces:
            raise _RevertError("FiatTokenV2: authorization is used or canceled")
        if self.balances.get(str(from_addr).lower(), 0) < int(value):
            raise _RevertError("ERC20: transfer amount exceeds balance")
        return str(from_addr).lower(), int(value), key

    def read_contract(self, address: str, abi: Any, function_name: str, *args: Any) -> Any:
        self.calls.append(f"read_contract:{function_name}")
        if function_name == "transferWithAuthorization":
            self._check_transfer(address, args)
            return None
        if function_name == "balanceOf":
            return self.balances.get(str(args[0]).lower(), 0)
        if function_name == "authorizationState":
            return self._nonce_key(args[1]) in self.used_nonces
        if function_name == "name":
            return "USDC"
        if function_name == "version":
            return "2"
        raise NotImplementedError(function_name)

    def write_contract(
        self, address: str, abi: Any, function_name: str, *args: Any, data_suffix=None
    ) -> str:
        from eth_utils import keccak

        self.calls.append(f"write_contract:{function_name}")
        if function_name != "transferWithAuthorization":
            raise NotImplementedError(function_name)
        payer, value, key = self._check_transfer(address, args)
        self.used_nonces.add(key)
        self.balances[payer] -= value
        return "0x" + keccak(text=key).hex()

    def wait_for_transaction_receipt(self, tx_hash: str):
        from x402.mechanisms.evm.types import TransactionReceipt

        self.calls.append("wait_for_transaction_receipt")
        return TransactionReceipt(status=1, block_number=1, tx_hash=tx_hash, logs=None)

    def send_transaction(self, to: str, data: bytes) -> str:
        raise NotImplementedError("send_transaction (smart-wallet deploy) not modelled")

    def verify_typed_data(self, address, domain, types, primary_type, message, signature):
        raise NotImplementedError("verify_typed_data (EIP-1271/Permit2) not modelled")


class FacilitatorHarness:
    """SDK ``x402Facilitator`` behind ``httpx.MockTransport``; records request bytes."""

    def __init__(self, log: RunLog, payer: str) -> None:
        from x402 import x402Facilitator
        from x402.mechanisms.evm.asset_cache import reset_asset_contract_cache
        from x402.mechanisms.evm.exact.register import register_exact_evm_facilitator

        # The SDK caches "asset is a contract" process-wide; reset it so every run makes
        # the same chain reads regardless of what ran before in the process.
        reset_asset_contract_cache()
        self.log = log
        self.chain = StubChain(payer, _account(FACILITATOR_KEY_LABEL).address)
        self.facilitator = x402Facilitator()
        register_exact_evm_facilitator(self.facilitator, self.chain, networks=NETWORK_V2)
        self.results: list[dict[str, Any]] = []

    def _record(self, request: httpx.Request, raw: bytes) -> Any:
        body = json.loads(raw) if raw else None
        self.log.add(
            "resource_server->facilitator",
            f"{request.method} {request.url.path}",
            _serialize_request(request),
            body,
        )
        return body

    def sync_handler(self, request: httpx.Request) -> httpx.Response:
        self._record(request, request.read())
        if request.url.path.endswith("/supported"):
            supported = self.facilitator.get_supported()
            return httpx.Response(200, json=supported.model_dump(by_alias=True, exclude_none=True))
        return httpx.Response(404, json={"error": "not found"})

    async def async_handler(self, request: httpx.Request) -> httpx.Response:
        from x402.schemas import PaymentPayload, PaymentRequirements
        from x402.schemas.v1 import PaymentPayloadV1, PaymentRequirementsV1

        body = self._record(request, await request.aread())
        path = request.url.path
        op = path.rsplit("/", 1)[-1]
        if op not in ("verify", "settle"):
            return httpx.Response(404, json={"error": "not found"})
        try:
            if body.get("x402Version") == 1:
                payload = PaymentPayloadV1.model_validate(body["paymentPayload"])
                reqs = PaymentRequirementsV1.model_validate(body["paymentRequirements"])
            else:
                payload = PaymentPayload.model_validate(body["paymentPayload"])
                reqs = PaymentRequirements.model_validate(body["paymentRequirements"])
            fn = self.facilitator.verify if op == "verify" else self.facilitator.settle
            result = (await fn(payload, reqs)).model_dump(by_alias=True, exclude_none=True)
        except Exception as exc:  # SDK raised (e.g. scheme not found): report as 400
            self.results.append({"op": op, "exception": type(exc).__name__})
            return httpx.Response(400, json={"error": type(exc).__name__})
        self.results.append(
            {
                "op": op,
                **{
                    k: result.get(k)
                    for k in ("isValid", "invalidReason", "success", "errorReason")
                    if k in result
                },
            }
        )
        return httpx.Response(200, json=result)

    def client(self):
        """The SDK's HTTPFacilitatorClient with both of its HTTP clients on the mock.

        ``get_supported`` builds its own ``httpx.Client`` (``_get_sync_client``) and
        ignores ``FacilitatorConfig.http_client``; overriding that one factory is the
        only change. verify/settle use the configured async client unchanged.
        """
        from x402.http import FacilitatorConfig, HTTPFacilitatorClient

        sync_transport = httpx.MockTransport(self.sync_handler)
        async_transport = httpx.MockTransport(self.async_handler)

        class _MockedFacilitatorClient(HTTPFacilitatorClient):
            def _get_sync_client(self) -> httpx.Client:
                return httpx.Client(transport=sync_transport)

        return _MockedFacilitatorClient(
            FacilitatorConfig(
                url=FACILITATOR_URL, http_client=httpx.AsyncClient(transport=async_transport)
            )
        )


# ---------------------------------------------------------------------------
# Resource servers
# ---------------------------------------------------------------------------


def _records_json() -> dict[str, Any]:
    return {"records": [{"test": "HbA1c", "value": "5.4%"}]}


def build_v2_app(scenario: dict[str, Any], fac: FacilitatorHarness):
    """v2 resource server: SDK x402ResourceServer + SDK FastAPI payment_middleware."""
    from fastapi import FastAPI
    from x402 import x402ResourceServer
    from x402.http.middleware.fastapi import payment_middleware
    from x402.mechanisms.evm.exact.register import register_exact_evm_server

    server = x402ResourceServer(fac.client())
    register_exact_evm_server(server, NETWORK_V2)
    route: dict[str, Any] = {
        "accepts": {
            "scheme": "exact",
            "payTo": PAY_TO,
            "price": "$0.01",
            "network": NETWORK_V2,
        },
        "description": scenario["description"],
        "mimeType": "application/json",
    }
    if scenario["bazaar"]:
        from x402.extensions.bazaar import declare_discovery_extension

        route["extensions"] = declare_discovery_extension(
            input={"email": "user@example.org"},
            input_schema={"properties": {"email": {"type": "string"}}},
            path_params_schema={
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
        )
    mw = payment_middleware({scenario["route_v2"]: route}, server)
    app = FastAPI()
    app.middleware("http")(mw)

    async def endpoint() -> dict[str, Any]:
        return _records_json()

    app.get(scenario["path"])(endpoint)
    return app


def build_v1_app(scenario: dict[str, Any], fac: FacilitatorHarness):
    """Minimal v1 resource server from SDK primitives.

    Mirrors the legacy v1 flow: 402 with a JSON ``PaymentRequiredV1`` body; the paid
    retry carries ``X-PAYMENT`` (base64 ``PaymentPayloadV1``); the server posts the
    client payload with *its own* ``PaymentRequirementsV1`` (which carries
    ``resource`` and ``description``) to /verify and /settle via the SDK's
    ``HTTPFacilitatorClient``, and returns ``X-PAYMENT-RESPONSE``. ``resource`` is the
    full request URL (legacy Python FastAPI/Flask, Hono) or origin + path (legacy
    Express, Next), per ``scenario["v1_resource"]``.
    """
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse
    from x402.http.utils import decode_payment_signature_header, encode_payment_response_header
    from x402.schemas.v1 import PaymentPayloadV1, PaymentRequiredV1, PaymentRequirementsV1

    facilitator = fac.client()
    app = FastAPI()

    async def endpoint(request):  # plain Starlette route: receives the Request
        if scenario["v1_resource"] == "path_only":
            resource = f"{request.url.scheme}://{request.url.netloc}{request.url.path}"
        else:
            resource = str(request.url)
        reqs = PaymentRequirementsV1(
            scheme="exact",
            network=NETWORK_V1,
            max_amount_required=PRICE_ATOMIC,
            resource=resource,
            description=scenario["description"],
            mime_type="application/json",
            pay_to=PAY_TO,
            max_timeout_seconds=300,
            asset=USDC_BASE_SEPOLIA,
            extra={"name": "USDC", "version": "2"},
        )
        header = request.headers.get("x-payment")
        if not header:
            body = PaymentRequiredV1(error="X-PAYMENT header is required", accepts=[reqs])
            return JSONResponse(body.model_dump(by_alias=True, exclude_none=True), status_code=402)
        payload = decode_payment_signature_header(header)
        if not isinstance(payload, PaymentPayloadV1):
            return JSONResponse({"error": "v1 payload required"}, status_code=402)
        verified = await facilitator.verify(payload, reqs)
        if not verified.is_valid:
            return JSONResponse({"error": verified.invalid_reason}, status_code=402)
        settled = await facilitator.settle(payload, reqs)
        if not settled.success:
            return JSONResponse({"error": settled.error_reason}, status_code=402)
        return JSONResponse(
            _records_json(),
            headers={"X-PAYMENT-RESPONSE": encode_payment_response_header(settled)},
        )

    app.router.add_route(scenario["path"], endpoint, methods=["GET"])
    return app


# ---------------------------------------------------------------------------
# PII filter (paper configuration)
# ---------------------------------------------------------------------------


def make_pii_filter(pii_mode: str):
    """Return (PIIFilter, entities_used). ``nlp`` = paper configuration; ``regex`` =
    same entity list, PERSON unsupported."""
    from presidio_x402.pii_filter import _REGEX_ENTITY_NAMES, PIIFilter

    if pii_mode == "nlp":
        _tldextract_offline()
        filt = PIIFilter(mode="nlp", entities=PAPER_ENTITIES, min_score=PAPER_MIN_SCORE)
        return filt, list(PAPER_ENTITIES)
    if pii_mode != "regex":
        raise ValueError("pii_mode must be 'regex' or 'nlp'")
    filt = PIIFilter(mode="regex", entities=PAPER_ENTITIES, min_score=PAPER_MIN_SCORE)
    return filt, [e for e in PAPER_ENTITIES if e in _REGEX_ENTITY_NAMES]


# ---------------------------------------------------------------------------
# Clients (arms)
# ---------------------------------------------------------------------------


def _oracle_scrub(obj: Any) -> Any:
    """Replace every synthetic PII value, plain or percent-encoded, with <REDACTED>."""
    if isinstance(obj, str):
        for key, value in PII.items():
            if key in _WORD_KEYS:
                continue
            for form in {value, quote(value), quote(value, safe="@")}:
                obj = obj.replace(form, "<REDACTED>")
        return obj
    if isinstance(obj, dict):
        return {k: _oracle_scrub(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_oracle_scrub(v) for v in obj]
    return obj


def build_reference_client(arm: str, pii_filter, notes: dict[str, Any]):
    """x402Client for the SDK-client arms.

    Payload-changing arms use ``on_after_payment_creation``. Its return value is
    ignored by the SDK (``client_base.py`` ``yield ("after", hook, result_context)``)
    and no hook replaces the payload, so the hook mutates ``context.payment_payload``
    in place; that object is the one the SDK returns and encodes into the retry
    header (after ``_enrich_payment_payload_with_extensions_async``, which re-merges
    the server's extensions when any ClientExtension is registered: arm
    ``omit_all_builder_code``). ``block`` uses ``on_before_payment_creation``
    returning ``AbortResult`` (SDK-supported abort).
    """
    from x402 import x402Client
    from x402.mechanisms.evm.exact.register import register_exact_evm_client
    from x402.schemas.hooks import AbortResult
    from x402.schemas.v1 import PaymentPayloadV1

    client = x402Client()
    register_exact_evm_client(client, _account(KEY_LABEL))

    def omit_all_hook(ctx) -> None:
        payload = ctx.payment_payload
        notes["hook"] = {
            "resource_was_present": payload.resource is not None,
            "extensions_were_present": sorted(payload.extensions or {}),
        }
        payload.resource = None
        payload.extensions = None

    if arm == "omit":

        def omit_hook(ctx) -> None:
            payload = ctx.payment_payload
            if isinstance(payload, PaymentPayloadV1):
                notes["hook"] = "v1 PaymentPayloadV1 has no resource field; nothing to omit"
                return
            notes["hook"] = f"resource set to None (was present: {payload.resource is not None})"
            payload.resource = None

        client.on_after_payment_creation(omit_hook)

    elif arm == "redact":

        def redact_hook(ctx) -> None:
            payload = ctx.payment_payload
            if isinstance(payload, PaymentPayloadV1):
                notes["hook"] = "v1 PaymentPayloadV1 has no resource field; nothing to redact"
                return
            if payload.resource is None:
                notes["hook"] = "no resource in payload"
                return
            found: list[str] = []
            url, ents = pii_filter.scan_and_redact(payload.resource.url)
            found += [e.entity_type for e in ents]
            desc = payload.resource.description
            if desc:
                desc, ents = pii_filter.scan_and_redact(desc)
                found += [e.entity_type for e in ents]
            payload.resource = payload.resource.model_copy(
                update={"url": url, "description": desc}
            )
            notes["hook"] = {"entities_detected": sorted(found)}

        client.on_after_payment_creation(redact_hook)

    elif arm == "omit_all":
        client.on_after_payment_creation(omit_all_hook)

    elif arm == "omit_all_builder_code":
        from x402.extensions.builder_code import BuilderCodeClientExtension

        client.register_extension(BuilderCodeClientExtension("bc_probe"))
        client.on_after_payment_creation(omit_all_hook)

    elif arm == "oracle_redact":

        def oracle_hook(ctx) -> None:
            payload = ctx.payment_payload
            if payload.resource is not None:
                payload.resource = payload.resource.model_copy(
                    update={
                        "url": _oracle_scrub(payload.resource.url),
                        "description": _oracle_scrub(payload.resource.description),
                    }
                )
            if payload.extensions:
                payload.extensions = _oracle_scrub(payload.extensions)
            notes["hook"] = "known synthetic values replaced in resource and extensions"

        client.on_after_payment_creation(oracle_hook)

    elif arm == "tamper_sig":

        def tamper_hook(ctx) -> None:
            inner = ctx.payment_payload.payload
            sig = inner["signature"]
            # Flip one nibble of r: still a well-formed 65-byte signature.
            inner["signature"] = sig[:10] + ("0" if sig[10] != "0" else "1") + sig[11:]
            notes["hook"] = "one hex digit of the EIP-3009 signature changed (negative control)"

        client.on_after_payment_creation(tamper_hook)

    elif arm == "block":

        def block_hook(ctx):
            pr = ctx.payment_required
            sel = ctx.selected_requirements
            fields: list[str] = []
            if getattr(pr, "resource", None) is not None:  # v2 ResourceInfo
                fields += [pr.resource.url, pr.resource.description or ""]
            for name in ("resource", "description"):  # v1 requirements copy
                value = getattr(sel, name, None)
                if isinstance(value, str):
                    fields.append(value)
            found: list[str] = []
            for value in fields:
                _, ents = pii_filter.scan_and_redact(value)
                found += [e.entity_type for e in ents]
            notes["hook"] = {"entities_detected": sorted(found)}
            if found:
                return AbortResult(reason="pii_detected_in_offer")
            return None

        client.on_before_payment_creation(block_hook)

    return client


async def _run_reference_arm(arm, app, log, pii_filter, request_url, notes) -> dict[str, Any]:
    from x402.http.clients.httpx import x402AsyncTransport

    client = build_reference_client(arm, pii_filter, notes)
    inner = RecordingTransport(httpx.ASGITransport(app=app), log)
    async with httpx.AsyncClient(transport=x402AsyncTransport(client, inner)) as http:
        try:
            resp = await http.get(request_url)
        except Exception as exc:
            return {
                "payment_completed": False,
                "final_status": None,
                "exception": f"{type(exc).__name__}: {exc}",
            }
    return {
        "payment_completed": resp.status_code == 200,
        "final_status": resp.status_code,
        "exception": None,
    }


def _last_offer(log: RunLog) -> dict[str, Any]:
    """The decoded x402 offer of the last 402 the client received (v2 header / v1 body)."""
    for m in reversed(log.messages):
        if m.channel == "resource_server->client" and m.label.endswith("402"):
            head, body = m.raw.split(b"\r\n\r\n", 1)
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b": ")
                if name.lower() == b"payment-required":
                    return json.loads(base64.b64decode(value))
            return json.loads(body)
    raise RuntimeError("no 402 offer recorded")


def make_gateway_signer(mode: str, log: RunLog, calls: list[dict[str, Any]]):
    """PaymentSigner for the offer-parsing gateway that builds the payload with the SDK.

    ``details`` is what the gateway passes after screening (``pii_action="redact"``).
    The payload is built by ``x402Client.create_payment_payload`` from a
    ``PaymentRequired`` reconstructed from ``details``. v2 ``resource``/``extensions``:

    * ``echo``: the server's originals, taken from the 402 the gateway received
      (what the SDK reference client sends);
    * ``omit``: neither;
    * ``redacted``: ``ResourceInfo`` built from the gateway's (redacted)
      ``resource_url`` / ``description`` / ``mime_type``; no extensions (the gateway
      does not carry them).

    v1 payloads carry no metadata, so the three modes coincide for v1.
    """
    from x402 import x402Client
    from x402.http.utils import encode_payment_signature_header
    from x402.mechanisms.evm.exact.register import register_exact_evm_client
    from x402.schemas import PaymentRequired, PaymentRequirements, ResourceInfo
    from x402.schemas.v1 import PaymentRequiredV1, PaymentRequirementsV1

    from presidio_x402._types import PaymentResponse

    client = x402Client()
    register_exact_evm_client(client, _account(KEY_LABEL))

    async def signer(details):
        calls.append(
            {
                "x402_version": details.x402_version,
                "resource_url": details.resource_url,
                "description": details.description,
            }
        )
        if details.x402_version == 2:
            offer = _last_offer(log)
            if mode == "echo":
                resource = offer.get("resource")
                extensions = offer.get("extensions")
            elif mode == "omit":
                resource, extensions = None, None
            else:
                resource = {
                    "url": details.resource_url,
                    "description": details.description or None,
                    "mimeType": details.mime_type or None,
                }
                extensions = None
            pr = PaymentRequired(
                x402_version=2,
                resource=ResourceInfo.model_validate(resource) if resource else None,
                accepts=[
                    PaymentRequirements(
                        scheme=details.scheme,
                        network=details.network,
                        asset=details.asset,
                        amount=details.amount_atomic,
                        pay_to=details.pay_to,
                        max_timeout_seconds=details.deadline_seconds,
                        extra=dict(details.extra),
                    )
                ],
                extensions=extensions,
            )
        else:
            pr = PaymentRequiredV1(
                accepts=[
                    PaymentRequirementsV1(
                        scheme=details.scheme,
                        network=details.network,
                        max_amount_required=details.amount_atomic,
                        resource=details.resource_url,
                        description=details.description,
                        mime_type=details.mime_type,
                        pay_to=details.pay_to,
                        max_timeout_seconds=details.deadline_seconds,
                        asset=details.asset,
                        extra=dict(details.extra),
                    )
                ]
            )
        payload = await client.create_payment_payload(pr)
        return PaymentResponse(token=encode_payment_signature_header(payload), details=details)

    return signer


def _gateway_has_offer_parsing() -> bool:
    from presidio_x402._types import PaymentDetails

    return "x402_version" in {f.name for f in dataclasses.fields(PaymentDetails)}


async def _run_presidio_gateway(arm, app, log, pii_mode, entities, request_url, notes):
    from presidio_x402 import HardenedX402Client
    from presidio_x402._types import PaymentResponse

    calls: list[dict[str, Any]] = []
    if arm == "presidio_gateway":

        async def signer(details):  # never sends a real token
            calls.append({"resource_url": details.resource_url})
            return PaymentResponse(token="unused", details=details)  # noqa: S106  # nosec B106 - placeholder

    else:
        signer = make_gateway_signer(arm.removeprefix("gateway_"), log, calls)

    http = httpx.AsyncClient(transport=RecordingTransport(httpx.ASGITransport(app=app), log))
    client = HardenedX402Client(
        payment_signer=signer,
        pii_mode=pii_mode,
        pii_entities=entities,
        pii_action="redact",
        httpx_client=http,
    )
    try:
        resp = await client.get(request_url)
        result = {
            "payment_completed": resp.status_code == 200,
            "final_status": resp.status_code,
            "exception": None,
        }
    except Exception as exc:
        result = {
            "payment_completed": False,
            "final_status": None,
            "exception": f"{type(exc).__name__}: {exc}",
        }
    finally:
        await client.aclose()
    notes["gateway"] = {"signer_invocations": len(calls), "details_passed_to_signer": calls}
    return result


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

_B64_TOKEN = re.compile(rb"[A-Za-z0-9+/_-]{24,}={0,2}")
_JSON_U = re.compile(r"\\u([0-9a-fA-F]{4})")


def _b64_decode(tok: bytes) -> str | None:
    tok = tok.strip()
    for alt in (None, b"-_"):
        try:
            dec = base64.b64decode(tok + b"=" * (-len(tok) % 4), altchars=alt)
            return dec.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    return None


def _b64_views(raw: bytes) -> list[str]:
    """Base64 decodings: every x402 header by name (any length), then any long token."""
    out: list[str] = []
    head = raw.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower().decode("latin-1") in B64_HEADERS:
            text = _b64_decode(value)
            if text is not None:
                out.append(text)
    for m in _B64_TOKEN.finditer(raw):
        text = _b64_decode(m.group(0))
        if text and text.isprintable() and ("{" in text or "http" in text):
            out.append(text)
    return out


def _unescape_json(text: str) -> str:
    return _JSON_U.sub(lambda m: chr(int(m.group(1), 16)), text)


def _views(raw: bytes) -> dict[str, list[str]]:
    text = raw.decode("utf-8", "replace")
    pct = [unquote(text), unquote_plus(text)]
    b64 = _b64_views(raw)
    b64_dec = [_unescape_json(t) for t in b64]
    return {
        "raw": [text],
        "pct": pct,
        "pct2": [unquote(t) for t in pct],
        "json": [_unescape_json(text)],
        "b64": b64_dec,
        "b64+pct": [unquote(t) for t in b64_dec] + [unquote(unquote_plus(t)) for t in b64_dec],
        "digits": [re.sub(r"\D", "", t) for t in [text, *pct, *b64_dec]],
    }


def find_pii(raw: bytes) -> dict[str, list[str]]:
    """For each synthetic value, the views of *raw* in which it appears.

    ``raw`` exact case-sensitive substring; all other views are case-folded:
    ``pct`` percent-decoded (unquote / unquote_plus), ``pct2`` decoded twice,
    ``json`` after ``\\uXXXX`` unescaping, ``b64`` inside a base64-decoded x402 header
    or token, ``b64+pct`` both, ``digits`` (phone_digits only) after deleting every
    non-digit. Name parts (``first``, ``last``) match as whole words.
    """
    views = _views(raw)
    found: dict[str, list[str]] = {}
    for key, value in PII.items():
        if key in _WORD_KEYS:
            exact = re.compile(rf"\b{re.escape(value)}\b")
            folded = re.compile(rf"\b{re.escape(value.casefold())}\b")

            def is_exact(t: str, pat=exact) -> bool:
                return bool(pat.search(t))

            def hit(t: str, pat=folded) -> bool:
                return bool(pat.search(t.casefold()))
        else:

            def is_exact(t: str, needle=value) -> bool:
                return needle in t

            folded_value = value.casefold()

            def hit(t: str, needle=folded_value) -> bool:
                return needle in t.casefold()

        hits: list[str] = []
        for name, texts in views.items():
            if name == "digits" and key != "phone_digits":
                continue
            if name == "raw":
                if any(is_exact(t) for t in texts):
                    hits.append("raw")
                elif any(hit(t) for t in texts):
                    hits.append("ci")
            elif any(hit(t) for t in texts):
                hits.append(name)
        if hits:
            found[key] = hits
    return found


def _normalise(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("<volatile>" if k in VOLATILE_KEYS else _normalise(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalise(v) for v in obj]
    return obj


def _pretty(obj: Any) -> list[str]:
    return json.dumps(_normalise(obj), indent=2, sort_keys=True).splitlines(keepends=False)


def facilitator_diff(ref: list[Message], other: list[Message], arm: str) -> dict[str, str]:
    """Unified diff (normalised JSON) of facilitator bodies, per endpoint, vs reference."""
    out: dict[str, str] = {}
    for endpoint in ("/verify", "/settle"):
        a = next((m for m in ref if m.label.endswith(endpoint)), None)
        b = next((m for m in other if m.label.endswith(endpoint)), None)
        a_lines = _pretty(a.json_body) if a else ["<no request>"]
        b_lines = _pretty(b.json_body) if b else ["<no request>"]
        diff = difflib.unified_diff(
            a_lines, b_lines, f"reference{endpoint}", f"{arm}{endpoint}", lineterm=""
        )
        out[endpoint] = "\n".join(diff)
    return out


_RAW_VOLATILE = [
    (re.compile(r"(?im)^((?:" + "|".join(B64_HEADERS) + r"): ).*$"), r"\1<b64>"),
    (re.compile(r"0x[0-9a-fA-F]{64,}"), "0x<hex>"),
    (re.compile(r'"\d{10}"'), '"<ts>"'),
]


_META_ENVIRONMENT = (
    "presidio_x402_source",
    "presidio_x402_src_dirname",
    "spacy_model_en_core_web_lg_installed",
)


def normalise_results(results: dict[str, Any]) -> dict[str, Any]:
    """Results with run-to-run volatile content masked (for the reproducibility test)."""
    out = json.loads(json.dumps(results))
    # Provenance of the machine, not of the result: where presidio_x402 was loaded from,
    # the checkout's folder name, and whether the spaCy model is installed (regex arms
    # never load it).
    for key in _META_ENVIRONMENT:
        out.get("meta", {}).pop(key, None)
    for run in out["runs"]:
        for m in run["messages"]:
            for pat, rep in _RAW_VOLATILE:
                m["raw"] = pat.sub(rep, m["raw"])
    return out


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


async def run_one(scenario_name: str, version: int, arm: str, pii) -> dict[str, Any]:
    pii_filter, entities, pii_mode = pii
    scenario = SCENARIOS[scenario_name]
    log = RunLog()
    fac = FacilitatorHarness(log, _account(KEY_LABEL).address)
    app = (build_v2_app if version == 2 else build_v1_app)(scenario, fac)
    request_url = RESOURCE_ORIGIN + scenario["request"]
    notes: dict[str, Any] = {}
    if arm == "presidio_gateway" or arm.startswith("gateway_"):
        outcome = await _run_presidio_gateway(
            arm, app, log, pii_mode, entities, request_url, notes
        )
    else:
        outcome = await _run_reference_arm(arm, app, log, pii_filter, request_url, notes)
    notes["facilitator"] = fac.results
    notes["chain_calls"] = fac.chain.calls
    return {
        "scenario": scenario_name,
        "version": version,
        "arm": arm,
        **outcome,
        "notes": notes,
        "_log": log,
    }


def _message_record(m: Message) -> dict[str, Any]:
    return {
        "channel": m.channel,
        "label": m.label,
        "byte_length": len(m.raw),
        "pii_found": find_pii(m.raw),
        "raw": m.raw.decode("utf-8", "replace"),
    }


async def run_experiment(
    pii_mode: str,
    *,
    gateway_offer_parsing: bool = False,
    scenarios: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    import importlib.util
    from importlib.metadata import version as pkg_version

    import presidio_x402

    if gateway_offer_parsing and not _gateway_has_offer_parsing():
        raise SystemExit(
            "--gateway-offer-parsing needs the offer-parsing presidio_x402 on PYTHONPATH"
        )
    pii_filter, entities = make_pii_filter(pii_mode)
    pii = (pii_filter, entities, pii_mode)
    runs: list[dict[str, Any]] = []
    for name in scenarios or tuple(SCENARIOS):
        for version in SCENARIOS[name]["versions"]:
            if gateway_offer_parsing:
                arms: tuple[str, ...] = GATEWAY_ARMS
            else:
                arms = ARMS + (ARMS_V2_EXTRA if version == 2 else ())
            for arm in arms:
                runs.append(await run_one(name, version, arm, pii))

    def fac(r):
        return [m for m in r["_log"].messages if m.channel == "resource_server->facilitator"]

    for run in runs:
        ref = next(
            r
            for r in runs
            if r["scenario"] == run["scenario"]
            and r["version"] == run["version"]
            and r["arm"] == "reference"
        )
        run["facilitator_diff_vs_reference"] = (
            {} if run["arm"] == "reference" else facilitator_diff(fac(ref), fac(run), run["arm"])
        )

    pkg_root = Path(presidio_x402.__file__).resolve().parent.parent
    meta = {
        "sdk": f"x402=={pkg_version('x402')}",
        "presidio_x402_source": (
            "offer-parsing branch (public-parsing/src)"
            if _gateway_has_offer_parsing()
            else "this checkout (src/)"
        ),
        "presidio_x402_src_dirname": pkg_root.parent.name + "/" + pkg_root.name,
        "gateway_offer_parsing_mode": gateway_offer_parsing,
        "pii_mode": pii_mode,
        "pii_entities_requested": PAPER_ENTITIES,
        "pii_entities_effective": entities,
        "pii_min_score": PAPER_MIN_SCORE,
        "spacy_model_en_core_web_lg_installed": importlib.util.find_spec("en_core_web_lg")
        is not None,
        "tldextract": "snapshot-only (suffix_list_urls=(), no cache) in nlp mode",
        "synthetic_pii": PII,
        "descriptions": {"neutral": NEUTRAL_DESCRIPTION, "pii": PII_DESCRIPTION},
        "throwaway_key": "keccak256(KEY_LABEL), fixed and public; never funded",
        "payer_address": _account(KEY_LABEL).address,
        "facilitator": "SDK x402Facilitator + register_exact_evm_facilitator on StubChain",
        "volatile_keys_normalised_in_diffs": sorted(VOLATILE_KEYS),
        "transport": "in-process (httpx.ASGITransport / httpx.MockTransport); no sockets",
    }
    out_runs = []
    for run in runs:
        log: RunLog = run.pop("_log")
        run["messages"] = [_message_record(m) for m in log.messages]
        bodies = {
            m.label: m.raw.split(b"\r\n\r\n", 1)[1]
            for m in log.messages
            if m.channel == "resource_server->facilitator" and m.label.startswith("POST")
        }
        run["verify_settle_bodies_identical"] = (
            bodies["POST /verify"] == bodies["POST /settle"]
            if {"POST /verify", "POST /settle"} <= bodies.keys()
            else None
        )
        out_runs.append(run)
    return {"meta": meta, "runs": out_runs}


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

_CHANNEL_ABBR = {
    "client->resource_server": "C->RS",
    "resource_server->client": "RS->C",
    "resource_server->facilitator": "RS->F",
}


def _cell(found: dict[str, list[str]], key: str) -> str:
    return "/".join(found[key]) if key in found else "-"


def _union(run: dict[str, Any], channel: str, label_prefix: str = "") -> list[str]:
    keys: set[str] = set()
    for m in run["messages"]:
        if m["channel"] == channel and m["label"].startswith(label_prefix):
            keys |= set(m["pii_found"])
    return [k for k in PII if k in keys]


def _verify_result(run: dict[str, Any]) -> str:
    out = []
    for r in run["notes"].get("facilitator", []):
        if "exception" in r:
            out.append(f"{r['op']}:{r['exception']}")
        elif r["op"] == "verify":
            out.append("verify:ok" if r.get("isValid") else f"verify:{r.get('invalidReason')}")
        else:
            out.append("settle:ok" if r.get("success") else f"settle:{r.get('errorReason')}")
    return ", ".join(out) or "(not called)"


def render_summary(results: dict[str, Any]) -> str:
    meta = results["meta"]
    runs = results["runs"]
    lines = [
        "# Transmission experiment: which synthetic PII reaches which peer",
        "",
        f"SDK `{meta['sdk']}`. presidio_x402: {meta['presidio_x402_source']}. "
        f"PII filter mode **{meta['pii_mode']}** (entities effective: "
        f"{', '.join(meta['pii_entities_effective'])}; min_score {meta['pii_min_score']}). "
        f"Facilitator: {meta['facilitator']}.",
        "",
        "Synthetic values: "
        + "; ".join(f"`{k}` = {v!r}" for k, v in meta["synthetic_pii"].items())
        + ". Neutral description: "
        + repr(meta["descriptions"]["neutral"])
        + "; PII description: "
        + repr(meta["descriptions"]["pii"])
        + ".",
        "",
        "## Headline: what the facilitator received",
        "",
        "`p1_url` is the URL-only case (neutral description): the leading result. "
        "`p1_url_desc` adds a description naming the patient. `p1_url_v1path` is v1 with "
        "`resource` = origin + path. `p2_path_bazaar` puts the name in a path segment of "
        "a Bazaar route. Facilitator outcome is from the SDK's own x402Facilitator.",
        "",
        "| scenario | v | arm | paid | facilitator outcome | PII in facilitator requests "
        "| PII in paid retry to RS |",
        "|---|---|---|---|---|---|---|",
    ]
    for run in runs:
        fac = ", ".join(_union(run, "resource_server->facilitator")) or "none"
        retry = ", ".join(_union(run, "client->resource_server", "#2")) or (
            "(no retry)"
            if not any(m["label"].startswith("#2") for m in run["messages"])
            else "none"
        )
        lines.append(
            f"| {run['scenario']} | {run['version']} | {run['arm']} | "
            f"{'yes' if run['payment_completed'] else 'no'} | {_verify_result(run)} | "
            f"{fac} | {retry} |"
        )
    lines += [
        "",
        "Every request to the resource server carries the query-string email (and the "
        "percent-encoded name) in its request line, in every arm that sends a request at "
        "all, including `block`: the first request precedes interception.",
        "",
        "Extensions: altering a server-advertised extension `info` field is rejected by "
        "the resource server (`validate_extensions` subset check, "
        "`extension_echo_mismatch`); dropping `extensions` passes.",
        "",
        "## Per-message detail",
        "",
        "Cell legend: `-` absent; otherwise the views in which the value appears: `raw` "
        "exact case-sensitive substring; case-folded views `ci` (raw), `pct` "
        "percent-decoded, `pct2` decoded twice, `json` after \\uXXXX unescaping, `b64` "
        "inside a base64-decoded x402 header or token, `b64+pct` both, `digits` "
        "non-digits deleted (phone_digits only). `first`/`last` match as whole words.",
        "",
    ]
    for scenario in dict.fromkeys(r["scenario"] for r in runs):
        head = " | ".join(PII)
        lines += [
            f"### Scenario `{scenario}`",
            "",
            f"| v | arm | paid | channel | message | bytes | {head} |",
            "|---|---|---|---|---|--:|" + "---|" * len(PII),
        ]
        for run in (r for r in runs if r["scenario"] == scenario):
            paid = "yes" if run["payment_completed"] else "no"
            for m in run["messages"]:
                cells = " | ".join(_cell(m["pii_found"], k) for k in PII)
                lines.append(
                    f"| {run['version']} | {run['arm']} | {paid} | "
                    f"{_CHANNEL_ABBR[m['channel']]} | {m['label']} | {m['byte_length']} | "
                    f"{cells} |"
                )
        lines.append("")
    lines += [
        "## Facilitator /verify body vs `reference` (normalised JSON, unified diff)",
        "",
        "Volatile fields (" + ", ".join(meta["volatile_keys_normalised_in_diffs"]) + ") are "
        "replaced by `<volatile>` before diffing. /settle body byte-identical to /verify "
        "body in every run that reached settlement: "
        + str(
            all(
                r["verify_settle_bodies_identical"]
                for r in runs
                if r["verify_settle_bodies_identical"] is not None
            )
        )
        + ".",
        "",
    ]
    for run in runs:
        if run["arm"] == "reference":
            continue
        diff = run["facilitator_diff_vs_reference"].get("/verify", "")
        title = f"`{run['scenario']}` v{run['version']} `{run['arm']}`"
        if not diff:
            lines.append(f"- {title}: identical to reference")
            continue
        if not any(m["label"] == "POST /verify" for m in run["messages"]):
            lines.append(f"- {title}: no /verify request reached the facilitator")
            continue
        lines += [f"- {title}:", "", "```diff", diff, "```", ""]
    lines += ["", "## Outcomes and arm notes", ""]
    for run in runs:
        notes = {k: v for k, v in run["notes"].items() if k != "chain_calls"}
        lines.append(
            f"- `{run['scenario']}` v{run['version']} `{run['arm']}`: "
            f"completed={run['payment_completed']}, final_status={run['final_status']}, "
            f"exception={run['exception']!r}, notes={json.dumps(notes, sort_keys=True)}, "
            f"chain_calls={sorted(set(run['notes'].get('chain_calls', [])))}"
        )
    lines.append("")
    return "\n".join(lines)


def output_names(pii_mode: str, gateway_offer_parsing: bool) -> tuple[str, str]:
    stem = "gateway_offer_parsing_" if gateway_offer_parsing else ""
    return (
        f"transmission_results_{stem}{pii_mode}.json",
        f"transmission_summary_{stem}{pii_mode}.md",
    )


def write_results(results: dict[str, Any], out_dir: Path = RESULTS_DIR) -> tuple[Path, Path]:
    meta = results["meta"]
    jname, mname = output_names(meta["pii_mode"], meta["gateway_offer_parsing_mode"])
    out_dir.mkdir(parents=True, exist_ok=True)
    jpath, mpath = out_dir / jname, out_dir / mname
    jpath.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    mpath.write_text(render_summary(results), encoding="utf-8")
    return jpath, mpath


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pii-mode", choices=("regex", "nlp"), required=True)
    parser.add_argument(
        "--gateway-offer-parsing",
        action="store_true",
        help="run the gateway arms against the offer-parsing presidio_x402 on PYTHONPATH",
    )
    parser.add_argument("--out-dir", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.ERROR)
    results = asyncio.run(
        run_experiment(args.pii_mode, gateway_offer_parsing=args.gateway_offer_parsing)
    )
    jpath, mpath = write_results(results, args.out_dir)
    print(f"wrote {jpath}\nwrote {mpath}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
