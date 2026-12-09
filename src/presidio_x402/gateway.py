# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""HardenedX402Client — async HTTP client with x402 payment support and Presidio security.

Implements the x402 payment flow directly over httpx, with all security controls
applied before payment signing and submission.

Since v0.5.0 the client is a thin composition of two rail-separated parts
(session-3 T2 binding-layer refactor):

- :class:`~presidio_x402.core.ScreeningPipeline` — the rail-agnostic screening
  core (PII → trusted-wallet → policy → replay → MPA, with audit + rollback);
- :class:`~presidio_x402.bindings.x402.X402Binding` — everything x402-specific
  (402 status, offer channels, accepts[] parsing, token header).

Behaviour is byte-identical to v0.4.0; all previous import paths keep working.

Payment flow (per x402 spec):
  1. Client sends HTTP request to a resource URL
  2. Server responds with 402 Payment Required and an offer: x402 v2 base64
     ``PAYMENT-REQUIRED`` header, x402 v1 JSON body, or (legacy, non-spec) a
     bare-JSON ``X-PAYMENT`` response header
  3. **[Security controls applied here]**:
       a. PIIFilter scans and redacts metadata fields
       b. PolicyEngine checks per-call and aggregate limits
       c. ReplayGuard checks for duplicate payment fingerprint
       d. AuditLog records the attempt
  4. PaymentSigner signs the (possibly redacted) payment details
  5. Client retries with the signed token in ``PAYMENT-SIGNATURE`` (v2) or
     ``X-PAYMENT`` (v1, legacy)
  6. Server responds with 200 + ``PAYMENT-RESPONSE`` / ``X-PAYMENT-RESPONSE``
  7. AuditLog records the outcome

Usage::

    from presidio_x402 import HardenedX402Client

    async def my_signer(details):
        # Your EVM/SVM signing logic
        ...

    client = HardenedX402Client(
        payment_signer=my_signer,
        policy={"max_per_call_usd": 0.10, "daily_limit_usd": 5.0},
        pii_action="redact",
        replay_ttl=300,
    )
    response = await client.get("https://api.example.com/resource")
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING, Any, Literal

import httpx

from .audit_log import AuditLog, NullAuditWriter
from .bindings.x402 import (
    HEADER_PAYMENT,
    PAYMENT_HEADER_MAX_BYTES,
    SUPPORTED_SCHEME,
    X402Binding,
    parse_402_header,
)
from .core import (
    SAFE_EXC_MESSAGE_MAX,
    PendingDecision,
    ScreeningPipeline,
    amount_to_usd,
    canonical_request_url,
    resource_origin,
    safe_exc_message,
)
from .exceptions import X402PaymentError
from .pii_filter import _REGEX_ENTITY_NAMES, PIIFilter
from .policy_engine import PolicyConfig, PolicyEngine, canonical_origin_key, url_match_key
from .replay_guard import ReplayGuard
from .wallet_pin import WalletPinStore

if TYPE_CHECKING:
    from collections.abc import Callable

    from ._types import (
        AuditWriter,
        PaymentDetails,
        PaymentProtocolBinding,
        PaymentResponse,
        PaymentSigner,
    )
    from .capability import VerifiedGrantChain
    from .capability_enforcer import CapabilityEnforcer
    from .decision_ref import DecisionRefEmitter
    from .gate import GateParents
    from .metrics import MetricsCollector
    from .mpa import MPAEngine
    from .screening_client import ScreeningClient
    from .treasury_binding import SettlementWriter

logger = logging.getLogger("presidio_x402.gateway")

# ---------------------------------------------------------------------------
# Back-compat aliases (pre-v0.5.0 module layout). New code should import from
# presidio_x402.bindings.x402 and presidio_x402.core instead. Kept so that the
# v0.4.0 import surface — including underscore names used in downstream test
# suites — survives the binding-layer refactor unchanged. Removal would be a
# breaking change (SEMVER.md); earliest at v1.0.0.
# ---------------------------------------------------------------------------
_HEADER_PAYMENT = HEADER_PAYMENT
_SUPPORTED_SCHEME = SUPPORTED_SCHEME
_PAYMENT_HEADER_MAX_BYTES = PAYMENT_HEADER_MAX_BYTES
_SAFE_EXC_MESSAGE_MAX = SAFE_EXC_MESSAGE_MAX
_parse_402_header = parse_402_header
_amount_to_usd = amount_to_usd
_safe_exc_message = safe_exc_message
_resource_origin = resource_origin


class TrustedWalletAllowlist(Mapping[str, frozenset[str]]):
    """``trusted_wallets`` with canonical origin keys and a canonicalising lookup.

    Keys are reduced once, at construction, by
    :func:`~presidio_x402.policy_engine.canonical_origin_key`; a lookup reduces
    the request origin with the same parser. Without this, a spelling the
    request side produces differently (explicit ``:443``, upper-case host,
    userinfo, a bare hostname key) misses the map and the origin is treated as
    unrestricted, which signs a substituted ``pay_to`` (N2 / C03).
    """

    def __init__(self, raw: Mapping[str, object]) -> None:
        if not isinstance(raw, Mapping):
            raise ValueError("trusted_wallets must be a mapping of origin to wallet addresses")
        entries: dict[str, frozenset[str]] = {}
        for index, (key, wallets) in enumerate(raw.items()):
            where = f"trusted_wallets key #{index}"
            origin = canonical_origin_key(key, where=where)
            if origin in entries:
                raise ValueError(f"{where} duplicates an earlier key after canonicalisation")
            entries[origin] = _wallet_set(wallets, where)
        self._entries = entries

    def __getitem__(self, origin: str) -> frozenset[str]:
        parts = url_match_key(origin)
        if parts is None:
            raise KeyError(origin)
        return self._entries[f"{parts[0]}://{parts[1]}"]

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)


def _wallet_set(wallets: object, where: str) -> frozenset[str]:
    """Allowlisted addresses, lower-cased; ``ValueError`` for anything but a collection of strings.

    A bare string is refused: iterating it would allowlist its characters.
    EVM addresses are case-insensitive (EIP-55 checksum casing is optional), so
    comparing verbatim would reject a valid variant and cause an avoidable
    payment outage (F-06 local audit, 2026-06-03); ``pay_to`` is lower-cased at
    comparison time to match.
    """
    if isinstance(wallets, (str, bytes)) or not isinstance(wallets, (set, frozenset, list, tuple)):
        raise ValueError(f"{where}: wallets must be a set, list or tuple of address strings")
    if not all(isinstance(w, str) and w.strip() for w in wallets):
        raise ValueError(f"{where}: every wallet must be a non-empty address string")
    return frozenset(w.strip().lower() for w in wallets)


def _decision_ref_collector(sink: list[str]) -> Callable[[Mapping[str, object]], None]:
    """A request-local callback that records the emitted ``decision_ref``.

    Deliberately a closure over a caller-owned list rather than state on the
    client: one :class:`HardenedX402Client` serves many concurrent requests, and
    a shared "last decision-ref" attribute would let request A's settlement
    receipt be signed against request B's decision.
    """

    def collect(envelope: Mapping[str, object]) -> None:
        ref = envelope.get("decision_ref")
        if isinstance(ref, str) and ref:
            sink.append(ref)

    return collect


def _raw_header_bytes(headers: httpx.Headers, header_name: str) -> bytes | None:
    """Return one header value as transport bytes when httpx retained them."""
    target = header_name.lower().encode("ascii")
    for name, value in headers.raw:
        if name.lower() == target:
            return bytes(value)
    return None


class HardenedX402Client:
    """Async HTTP client with x402 payment support and Presidio security hardening.

    A drop-in replacement for any async HTTP client that handles x402-protected
    endpoints. All security controls are applied before the payment is signed
    and submitted.

    Parameters
    ----------
    payment_signer:
        A :class:`~presidio_x402._types.PaymentSigner` protocol implementation.
        Responsible for signing the payment token (e.g., EIP-712 for EVM,
        Ed25519 for SVM). See README for example implementations.
    policy:
        A :class:`~presidio_x402.policy_engine.PolicyConfig`, a plain dict, or
        ``None`` (no policy enforcement).
    pii_mode:
        ``"regex"`` (default) — structural PII detection, zero-setup.
        ``"nlp"`` — full Presidio NER (requires ``[nlp]`` extra).
    pii_entities:
        List of Presidio entity types to detect and redact. ``None`` → all
        supported types for the chosen mode.
    pii_action:
        ``"redact"`` (default) — replace PII in metadata with ``<ENTITY_TYPE>``.
        ``"block"`` — raise :class:`~presidio_x402.exceptions.PIIBlockedError`.
        ``"warn"`` — log a warning but do not modify metadata.
    replay_ttl:
        TTL in seconds for duplicate payment detection. Default: 300.
    redis_url:
        If provided, use Redis for cross-process replay detection.
    audit_writer:
        An :class:`~presidio_x402._types.AuditWriter` for audit event output.
        Defaults to :class:`~presidio_x402.audit_log.NullAuditWriter` (no-op).
    agent_id:
        Optional agent identifier embedded in audit events.
    httpx_client:
        An existing ``httpx.AsyncClient`` to reuse. If ``None``, a new client
        is created with sensible defaults.
    mpa_engine:
        Optional :class:`~presidio_x402.mpa.MPAEngine` for multi-party
        authorization of high-value payments. When set, payments above
        ``mpa_engine.config.min_amount_usd`` require n-of-m approvals before
        signing. For crypto-mode approvers, pass countersignatures as
        ``mpa_signatures`` in the request kwargs.
    metrics_collector:
        Optional :class:`~presidio_x402.metrics.MetricsCollector` for Prometheus
        metrics export. Requires ``pip install presidio-hardened-x402[prometheus]``.
    trusted_wallets:
        Optional per-origin ``pay_to`` allowlist. Maps a resource origin
        (scheme + host[:port]) to the set of wallet addresses the client is
        willing to pay for resources under that origin. When a 402 response
        names a ``pay_to`` not in the allowlist for its origin, the payment is
        blocked before signing. ``None`` (default) disables the check; an
        origin absent from the map is unrestricted. Keys must be
        ``http(s)://host[:port]`` origins; they are canonicalised (lower-case
        scheme and host, IDNA host, default port dropped) and a key with no
        scheme, no host, userinfo, a path, a query or a fragment raises
        ``ValueError`` at construction. Example::

            trusted_wallets={
                "https://api.example.com": {"0xAbC...123"},
            }
    wallet_pinning:
        Opt-in trust-on-first-use pay-to pinning for origins ``trusted_wallets``
        does not cover. The first ``pay_to`` observed per (origin, network) is
        pinned; a later challenge naming a different address emits a
        ``WALLET_ROTATED`` audit event and, with ``"block"``, raises
        :class:`~presidio_x402.exceptions.WalletRotationError` before signing.
        ``"warn"`` records and proceeds. ``None`` (default) disables pinning
        entirely. Pins never advance on their own — accept a legitimate
        rotation with ``client.wallet_pins.pin(origin, network, pay_to)``. Pins
        live in memory, or in Redis when ``redis_url`` is set (shared with the
        replay guard), and never expire. See :mod:`presidio_x402.wallet_pin`.
    screening_client:
        Optional :class:`~presidio_x402.screening_client.ScreeningClient`.
        When combined with ``remote_screening=True``, payment-metadata PII
        scanning is offloaded to the remote Presidio screening service instead
        of running the local regex/NLP pipeline. The local ``PIIFilter`` is
        still used for defense-in-depth redaction of exception messages.
    remote_screening:
        Toggle for the remote PII path. ``False`` (default) runs the local
        :class:`PIIFilter`; ``True`` requires ``screening_client`` to be set
        and forwards payment metadata to the remote service.
    binding:
        The :class:`~presidio_x402._types.PaymentProtocolBinding` translating
        the payment rail's wire format. Defaults to
        :class:`~presidio_x402.bindings.x402.X402Binding` (HTTP 402; x402 v1 and
        v2 offers plus the legacy ``X-PAYMENT`` response header). Supply a
        custom binding to reuse the screening core on a different payment rail.
    decision_ref_emitter:
        Optional :class:`~presidio_x402.decision_ref.DecisionRefEmitter`. When
        set, one signed ``presidio-hardened-x402/payment-decision@1`` record is
        emitted per payment (after the signer succeeded, before the paid retry
        is sent), binding the per-control gate verdicts, hashed inputs, and the
        effective policy hash into a portable, offline-verifiable proof
        (Pillar II). ``None`` (default) disables emission entirely. No network
        I/O is performed on the emit path.
    require_decision_ref:
        When ``True`` (requires ``decision_ref_emitter``), a payment whose
        record cannot be written is refused: the commit is rolled back and the
        signed token is not sent. ``False`` (default) writes
        ``DECISION_REF_FAILED`` and pays.
    capability_chain:
        Optional verified :class:`~presidio_x402.capability.VerifiedGrantChain`.
        When the spending policy was projected from a capability chain, pass it so
        the emitted decision-ref links the chain's terminal ``grant_hash`` as a
        provenance parent (does nothing unless ``decision_ref_emitter`` is set).
    settlement_writer:
        Optional :class:`~presidio_x402.treasury_binding.SettlementWriter`. When
        set, the settlement facts the resource server echoes on the paid response
        (``PAYMENT-RESPONSE``/``X-PAYMENT-RESPONSE``/``X-PAYMENT-RECEIPT``) are
        parsed and written out, correlated with this payment's ``decision_ref``
        when a ``decision_ref_emitter`` is also configured. That record is the
        input to ``python -m presidio_x402.treasury_binding export``. ``None``
        (default) skips capture entirely. Capture is strictly observational: it
        runs *after* the paid response is in hand, performs no network I/O, and
        can never change the payment outcome.
    gate_parents:
        Optional :class:`~presidio_x402.gate.GateParents` from
        :func:`~presidio_x402.gate.load_gate_parents` (``[gate]`` extra): the
        verified, OPEN ikigov ``gate-certificate@1`` identities this client pays
        under. Every emitted decision-ref lists them in ``parents`` after any
        capability-grant parent, also on the config-sourced policy path, until
        the earliest certificate's ``not_after``. Requires
        ``decision_ref_emitter``; ``None`` (default) leaves records unchanged.
    """

    def __init__(
        self,
        payment_signer: PaymentSigner,
        *,
        policy: PolicyConfig | dict | None = None,
        pii_mode: Literal["regex", "nlp"] = "regex",
        pii_entities: list[str] | None = None,
        pii_action: Literal["redact", "block", "warn"] = "redact",
        replay_ttl: int = 300,
        redis_url: str | None = None,
        audit_writer: AuditWriter | None = None,
        agent_id: str | None = None,
        httpx_client: httpx.AsyncClient | None = None,
        mpa_engine: MPAEngine | None = None,
        metrics_collector: MetricsCollector | None = None,
        trusted_wallets: dict[str, set[str]] | None = None,
        wallet_pinning: Literal["warn", "block"] | None = None,
        screening_client: ScreeningClient | None = None,
        remote_screening: bool = False,
        binding: PaymentProtocolBinding | None = None,
        decision_ref_emitter: DecisionRefEmitter | None = None,
        capability_chain: VerifiedGrantChain | None = None,
        capability_enforcer: CapabilityEnforcer | None = None,
        settlement_writer: SettlementWriter | None = None,
        gate_parents: GateParents | None = None,
        require_decision_ref: bool = False,
    ) -> None:
        if remote_screening and screening_client is None:
            raise ValueError("remote_screening=True requires a screening_client instance")
        self._signer = payment_signer
        self._pii_filter = PIIFilter(mode=pii_mode, entities=pii_entities)
        if self._pii_filter.unsupported_entities and not remote_screening:
            # Local regex screening would silently skip these, so names would leave
            # the process unredacted. Fail closed at construction instead.
            unsupported = sorted(self._pii_filter.unsupported_entities)
            supported = ", ".join(sorted(_REGEX_ENTITY_NAMES))
            raise ValueError(
                f"pii_entities {unsupported} need pii_mode='nlp' (or remote_screening=True); "
                f"regex mode detects only {supported}"
            )
        self._pii_entities = pii_entities
        self._pii_action = pii_action
        self._screening_client = screening_client
        self._remote_screening = remote_screening
        self._policy = PolicyEngine(policy)
        self._replay = ReplayGuard(ttl=replay_ttl, redis_url=redis_url)
        self._audit = AuditLog(audit_writer or NullAuditWriter(), agent_id=agent_id)
        self._agent_id = agent_id
        self._httpx = httpx_client or httpx.AsyncClient(timeout=30.0)
        self._mpa = mpa_engine
        self._metrics = metrics_collector
        self._binding = binding or X402Binding()
        self._settlement_writer = settlement_writer
        # Canonicalised once here; construction fails on a key that could never
        # match a request instead of keeping it as a dead entry (N2 / C03).
        self._trusted_wallets: TrustedWalletAllowlist | None = (
            TrustedWalletAllowlist(trusted_wallets) if trusted_wallets is not None else None
        )
        if wallet_pinning is not None and wallet_pinning not in ("warn", "block"):
            raise ValueError("wallet_pinning must be 'warn', 'block' or None")
        self._wallet_pins: WalletPinStore | None = (
            WalletPinStore(redis_url=redis_url) if wallet_pinning is not None else None
        )
        # The rail-agnostic screening core shares the component instances above:
        # the client keeps direct references for back-compat introspection while
        # the pipeline owns the control-sequence logic.
        self._pipeline = ScreeningPipeline(
            pii_filter=self._pii_filter,
            policy=self._policy,
            replay=self._replay,
            audit=self._audit,
            pii_action=pii_action,
            pii_entities=pii_entities,
            mpa_engine=mpa_engine,
            metrics_collector=metrics_collector,
            trusted_wallets=self._trusted_wallets,
            wallet_pin_store=self._wallet_pins,
            wallet_pinning=wallet_pinning,
            screening_client=screening_client,
            remote_screening=remote_screening,
            decision_ref_emitter=decision_ref_emitter,
            capability_chain=capability_chain,
            capability_enforcer=capability_enforcer,
            agent_id=agent_id,
            gate_parents=gate_parents,
            require_decision_ref=require_decision_ref,
        )
        logger.info("Presidio hardening applied — HardenedX402Client initialized")

    # ------------------------------------------------------------------
    # Public HTTP methods
    # ------------------------------------------------------------------

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("DELETE", url, **kwargs)

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request(method, url, **kwargs)

    @property
    def wallet_pins(self) -> WalletPinStore | None:
        """The pay-to pin table when ``wallet_pinning`` is enabled, else ``None``."""
        return self._wallet_pins

    def update_policy(self, policy: PolicyConfig | dict | None) -> PolicyConfig:
        """Hot-reload the spending policy used by this running client."""
        return self._policy.update_config(policy)

    # ------------------------------------------------------------------
    # Internal: request + payment-required handling (rail via binding)
    # ------------------------------------------------------------------

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Send *method* request to *url*; handle payment-required responses
        with the screening pipeline and the configured rail binding."""
        # Extract MPA crypto-mode countersignatures if provided (not passed to httpx)
        mpa_signatures: dict[str, str] | None = kwargs.pop("mpa_signatures", None)
        # Per-request ceiling on the signed amount (not passed to httpx); used by
        # callers that authorise a specific spend, e.g. X402CapacityProvider.
        max_amount_usd: float | None = kwargs.pop("max_amount_usd", None)
        # Called with the signed USD amount after PAYMENT_SIGNED is written and
        # before the paid retry is sent (not passed to httpx).
        on_payment_signed: Callable[[float], None] | None = kwargs.pop("on_payment_signed", None)

        # Key every control on the URL the client actually requests: a relative
        # path on a base_url client resolves here, so it cannot reach the
        # pipeline with an empty origin (11-29 audit N1). build_request, not
        # resp.request.url: after a followed redirect the latter is the final
        # URL, which would key controls on wherever the redirect pointed.
        requested_url = str(self._httpx.build_request(method, url).url)

        resp = await self._httpx.request(method, url, **kwargs)

        if resp.status_code != self._binding.payment_required_status:
            return resp

        self._refuse_cross_origin_redirect(resp, requested_url)
        # Pay where the 402 came from: after a (same-origin, checked above)
        # redirect that is the final URL, and the paid retry follows no redirect.
        paid_url = resp.request.url if resp.history else url
        if resp.history:
            kwargs.pop("params", None)  # already part of the final URL

        offer = self._payment_offer(resp)
        if not offer:
            logger.warning(
                "%s response carries no payment offer; returning unpaid response",
                self._binding.payment_required_status,
            )
            return resp
        raw_offer_hash = self._raw_offer_hash(offer, resp)

        try:
            details = self._binding.parse_payment_required(offer)
        except X402PaymentError as exc:
            safe_url, _ = self._pii_filter.scan_and_redact(url)
            safe_msg, _ = self._pii_filter.scan_and_redact(safe_exc_message(exc))
            self._audit.emit(
                "PAYMENT_ERROR",
                resource_url=safe_url,
                outcome="blocked",
                error_message=safe_msg,
            )
            raise

        # Apply security controls; get (possibly modified) details + the replay
        # fingerprint back so a signing failure can roll the commit back.
        # The decision-ref of *this* payment is captured into a request-local
        # closure (never onto self) so concurrent requests through one client
        # cannot correlate a settlement receipt with each other's decision.
        decision_refs: list[str] = []
        secure_details, fingerprint, pending = await self._pipeline.screen(
            details,
            mpa_signatures=mpa_signatures,
            raw_offer_hash=raw_offer_hash,
            requested_url=requested_url,
            max_amount_usd=max_amount_usd,
            on_decision_ref=(
                _decision_ref_collector(decision_refs)
                if self._settlement_writer is not None
                else None
            ),
        )

        paid_usd = amount_to_usd(secure_details.amount, secure_details.currency)
        rollback_key = canonical_request_url(requested_url)
        payment_response = await self._sign(secure_details, paid_usd, rollback_key, fingerprint)
        self._record_decision(pending, paid_usd, rollback_key, fingerprint)
        self._record_signed(secure_details, paid_usd, rollback_key, fingerprint)
        if on_payment_signed is not None:
            # Tell the caller what was signed before the paid retry can fail, so
            # a capacity broker charges its SLO caps for a payment that may have
            # settled even if the response never arrives (2026-11-29 audit N4).
            try:
                on_payment_signed(paid_usd)
            except Exception:
                logger.exception("on_payment_signed callback failed (payment proceeds)")

        # Retry request with payment token (header channel per binding)
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.update(self._token_headers(payment_response.token, secure_details))
        kwargs["headers"] = headers
        # Never follow a redirect with the payment header attached: httpx strips
        # only Authorization on a cross-origin hop, so the token would travel to
        # wherever the paid server points. A redirect response is returned as is.
        kwargs["follow_redirects"] = False
        resp = await self._send_paid(method, paid_url, kwargs, secure_details, paid_usd)

        # Observational only, strictly after the paid response: capture the
        # settlement echo and correlate it with this payment's decision-ref.
        if self._settlement_writer is not None:
            self._record_settlement(
                resp, decision_refs[0] if decision_refs else None, secure_details
            )

        # Expose the amount actually signed, so a caller that authorised a spend
        # can record what was paid rather than what it allowed.
        resp.extensions["presidio_x402_paid_usd"] = paid_usd
        try:
            self._audit.emit(
                "PAYMENT_ALLOWED",
                resource_url=secure_details.resource_url,
                amount_usd=paid_usd,
                network=secure_details.network,
                outcome="allowed",
            )
        except Exception:
            # PAYMENT_SIGNED is already on record; losing the paid response to a
            # failing writer would hide a payment that was made.
            logger.exception("PAYMENT_ALLOWED audit write failed after payment")
        if self._metrics:
            self._metrics.record_payment_allowed(paid_usd)
        return resp

    def _raw_offer_hash(self, offer: object, resp: httpx.Response) -> str | None:
        """Hash of the bytes of whichever channel carried *offer* (spec offers keep
        theirs; the legacy header is read back raw), or None if none is available."""
        raw = getattr(offer, "raw_bytes", None)
        if not isinstance(raw, bytes):
            raw = _raw_header_bytes(resp.headers, self._binding.header_name)
        if raw is None:
            return None
        from .decision_ref import offer_hash

        return offer_hash(raw)

    def _payment_offer(self, resp: httpx.Response) -> object | None:
        """The binding's offer for *resp*: the version-aware
        ``offer_from_response`` (status, headers, body) when the binding has it,
        else the protocol's header-only ``payment_offer``."""
        locate = getattr(self._binding, "offer_from_response", None)
        if locate is not None:
            return locate(resp.status_code, resp.headers, resp.content)
        return self._binding.payment_offer(resp.status_code, resp.headers)  # type: ignore[arg-type]

    def _token_headers(self, token: str, details: PaymentDetails) -> dict[str, str]:
        """Token header(s) for the paid retry, version-aware when the binding is."""
        for_details = getattr(self._binding, "token_headers_for", None)
        if for_details is not None:
            return for_details(token, details)
        return self._binding.token_headers(token)

    async def _sign(
        self, details: PaymentDetails, paid_usd: float, rollback_key: str, fingerprint: str
    ) -> PaymentResponse:
        """Invoke the signer; on any failure, including cancellation, roll back once.

        The spend and replay slot were committed before signing. A payment that was
        not signed must release them (F-03), or a hostile server inducing signer
        failures drains the budget. The rollback runs in ``finally`` so a
        ``CancelledError`` while the signer is pending is covered too (2026-11-29
        audit N6); cancellation is re-raised unchanged.
        """
        signed = False
        try:
            response = await self._invoke_signer(details)
            signed = True
            return response
        except Exception as exc:
            safe_msg, _ = self._pii_filter.scan_and_redact(safe_exc_message(exc))
            # Best-effort: a failing writer must not replace the sanitised error with
            # one whose __context__ carries the signer's exception (F-07).
            self._emit_best_effort(details, paid_usd, "blocked", safe_msg)
            # Drop the cause (F-07, 2026-06-03): a wallet/signer SDK exception can
            # carry key material, mnemonics, or raw payloads in its message and
            # traceback. The truncated+redacted message is in the audit record.
            raise X402PaymentError("Payment signing failed") from None
        except BaseException:
            self._emit_best_effort(details, paid_usd, "blocked", "signing cancelled")
            raise
        finally:
            if not signed:
                self._pipeline.rollback(
                    resource_url=rollback_key, amount_usd=paid_usd, fingerprint=fingerprint
                )

    def _record_decision(
        self,
        pending: PendingDecision | None,
        paid_usd: float,
        rollback_key: str,
        fingerprint: str,
    ) -> None:
        """Write the payment-decision@1 record once the signer succeeded (C21).

        Written after signing so a record never vouches for a payment the signer
        refused, and before the token leaves so the settlement receipt can be
        correlated with it. Under ``require_decision_ref=True`` a failed write
        refuses the payment: the commit is rolled back and the token not sent.
        """
        if pending is None:
            return
        try:
            self._pipeline.emit_decision(pending)
        except BaseException:
            self._pipeline.rollback(
                resource_url=rollback_key, amount_usd=paid_usd, fingerprint=fingerprint
            )
            raise

    def _record_signed(
        self, details: PaymentDetails, paid_usd: float, rollback_key: str, fingerprint: str
    ) -> None:
        """Write ``PAYMENT_SIGNED`` before the token leaves the process (fail-closed).

        A signed authorization that the audit trail never saw is the gap of
        2026-11-01 #5: the paid retry could fail or stall and leave no record. If
        this write fails the token is not sent and the commit is rolled back.
        """
        try:
            self._audit.emit(
                "PAYMENT_SIGNED",
                resource_url=details.resource_url,
                amount_usd=paid_usd,
                network=details.network,
                outcome="signed",
            )
        except Exception:
            self._pipeline.rollback(
                resource_url=rollback_key, amount_usd=paid_usd, fingerprint=fingerprint
            )
            raise X402PaymentError("Audit record could not be written; payment not sent") from None

    async def _send_paid(
        self,
        method: str,
        url: object,
        kwargs: dict[str, Any],
        details: PaymentDetails,
        paid_usd: float,
    ) -> httpx.Response:
        """Send the paid retry; on any failure record it as unconfirmed and re-raise.

        No rollback: the token has left the process and the payment may have
        settled, so the spend stays charged and the fingerprint stays used.
        """
        try:
            return await self._httpx.request(method, url, **kwargs)  # type: ignore[arg-type]
        except BaseException as exc:
            safe_msg, _ = self._pii_filter.scan_and_redact(safe_exc_message(exc))
            message = safe_msg or type(exc).__name__
            self._emit_best_effort(details, paid_usd, "unconfirmed", message)
            raise

    def _emit_best_effort(
        self, details: PaymentDetails, paid_usd: float, outcome: str, message: str
    ) -> None:
        try:
            self._audit.emit(
                "PAYMENT_ERROR",
                resource_url=details.resource_url,
                amount_usd=paid_usd,
                network=details.network,
                outcome=outcome,
                error_message=message,
            )
        except Exception:
            logger.exception("PAYMENT_ERROR audit write failed")

    def _refuse_cross_origin_redirect(self, resp: httpx.Response, requested_url: str) -> None:
        """Refuse to pay when a followed redirect left the requested origin.

        With ``follow_redirects=True`` a 402 can come from another origin than
        the one the caller asked for (an open redirect on a trusted origin). The
        offer would then pass the origin binding for the redirect target only if
        controls were keyed on it; they are keyed on the requested URL, so the
        payment is refused here instead of being signed for an origin the caller
        never named.
        """
        if not resp.history:
            return
        expected = resource_origin(requested_url)
        hops = [*resp.history, resp]
        if all(resource_origin(str(r.request.url)) == expected for r in hops):
            return
        safe_url, _ = self._pii_filter.scan_and_redact(canonical_request_url(requested_url))
        self._audit.emit(
            "PAYMENT_ERROR",
            resource_url=safe_url,
            outcome="blocked",
            error_message="payment required after a redirect to another origin",
        )
        if self._metrics:
            self._metrics.record_payment_blocked("error", 0.0)
        raise X402PaymentError(
            "Payment required after a redirect to another origin; refusing to pay"
        )

    # ------------------------------------------------------------------
    # Context manager support
    # ------------------------------------------------------------------

    async def __aenter__(self) -> HardenedX402Client:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._httpx.aclose()

    def _record_settlement(
        self, resp: httpx.Response, decision_ref: str | None, signed: PaymentDetails
    ) -> None:
        """Parse the settlement echo and hand it to the configured writer.

        Best-effort by contract, exactly like decision-ref emission: the payment
        has already completed, so a malformed receipt, an exotic binding, or a
        writer that raises must never turn a successful payment into an
        exception. The failure is logged and the response is returned unchanged.

        Threat (2026-11-29 audit N3): the echo is the payee's assertion, and a
        record is the input to a signed decision-to-transaction join. An echo on
        a non-2xx paid response, without ``success`` true, or naming another
        chain than the signed offer's network is refused: not written, and
        recorded as a ``SETTLEMENT_REFUSED`` audit event instead.
        """
        try:
            capture = getattr(self._binding, "settlement_receipt", None)
            if capture is None:
                return
            receipt = capture(resp.headers)
            if receipt is None:
                return
            from .treasury_binding import settlement_echo_refusal, settlement_facts_record

            refusal = settlement_echo_refusal(resp.status_code, receipt, signed.network)
            if refusal is not None:
                self._refuse_settlement(signed, refusal)
                return
            self._settlement_writer.write(  # type: ignore[union-attr]
                settlement_facts_record(receipt, decision_ref=decision_ref)
            )
        except Exception:
            logger.exception("settlement receipt capture failed (payment outcome unaffected)")

    def _refuse_settlement(self, signed: PaymentDetails, refusal: str) -> None:
        """Audit a settlement echo that was not recorded (the payment stands)."""
        logger.warning("settlement echo refused, not recorded: %s", refusal)
        self._audit.emit(
            "SETTLEMENT_REFUSED",
            resource_url=signed.resource_url,
            network=signed.network,
            outcome="refused",
            error_message=refusal,
        )

    async def _invoke_signer(self, details: PaymentDetails) -> PaymentResponse:
        """Call the signer, supporting both callables and objects with a ``sign`` method."""
        if hasattr(self._signer, "sign"):
            return await self._signer.sign(details)
        # Treat signer as a direct async callable
        return await self._signer(details)  # type: ignore[operator]
