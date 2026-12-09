# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""ScreeningPipeline — the rail-agnostic screening core (v0.5.0, session-3 T2).

The patent-relevant four-control sequence (PII filter → trusted-wallet check →
policy engine → replay guard → MPA) extracted from the x402 gateway so that it
operates on :class:`~presidio_x402._types.PaymentDetails` alone and contains no
payment-protocol assumptions. Bindings (:mod:`presidio_x402.bindings`) translate
rail-specific wire formats into ``PaymentDetails``; the pipeline and its
security guarantees are reused unchanged across rails.

Behavioural contract: this module was extracted verbatim from
``gateway.HardenedX402Client`` — audit events, metric names, exception types,
rollback semantics, and redaction behaviour are byte-identical to v0.4.0. The
existing gateway test suite is the conformance proof.
"""

from __future__ import annotations

import logging
import math
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import TYPE_CHECKING, Literal

import httpx

from .exceptions import (
    MPADeniedError,
    MPATimeoutError,
    PIIBlockedError,
    PolicyViolationError,
    ReplayDetectedError,
    ScreeningError,
    WalletRotationError,
    X402PaymentError,
)
from .replay_guard import ReplayGuard, compute_fingerprint
from .telemetry import security_control_span, set_span_attribute

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from ._types import PaymentDetails
    from .audit_log import AuditLog
    from .capability import VerifiedGrantChain
    from .capability_enforcer import CapabilityEnforcer, StageTiming
    from .decision_ref import DecisionRefEmitter
    from .gate import GateParents
    from .metrics import MetricsCollector
    from .mpa import MPAEngine
    from .pii_filter import EntityResult, PIIFilter
    from .policy_engine import PolicyEngine
    from .screening_client import ScreeningClient
    from .wallet_pin import WalletPinStore

logger = logging.getLogger("presidio_x402.core")

# Max characters of an exception message retained in audit records. Exception
# text frequently carries fragments of the offending input (JSON snippets,
# signing-key material, wallet addresses) — truncation caps blast radius.
SAFE_EXC_MESSAGE_MAX = 80

_USD_PEGGED = frozenset({"USDC", "USDT", "DAI", "USDCE", "USDBC"})


def safe_exc_message(exc: BaseException, max_len: int = SAFE_EXC_MESSAGE_MAX) -> str:
    """Truncate an exception message before it can reach an audit record."""
    msg = str(exc)
    if len(msg) > max_len:
        msg = msg[:max_len] + "...[truncated]"
    return msg


def resource_origin(url: str) -> str:
    """Scheme + host[:port] of a resource URL (allowlist key)."""
    parsed = httpx.URL(url)
    return str(parsed.copy_with(path="", query=None, fragment=None)).rstrip("/")


def canonical_request_url(url: object) -> str:
    """The URL a client requested, canonicalised for use as a control key.

    Lower-case scheme and host, default port dropped, fragment removed (httpx
    normalisation). Security controls key on this value, never on the
    server-asserted offer ``resource``.
    """
    return str(httpx.URL(str(url)).copy_with(fragment=None))


def _audit_request_url(details: PaymentDetails, requested_url: str | None) -> str:
    """The URL an audit record names before the offer is bound: the requested URL
    in canonical form, the raw string if it does not parse, or the offer's
    ``resource`` for direct callers that pass no requested URL."""
    if requested_url is None:
        return details.resource_url
    try:
        return canonical_request_url(requested_url)
    except httpx.InvalidURL:
        return str(requested_url)


def amount_to_usd(amount: str, currency: str) -> float:
    """Convert a payment amount string to USD.

    Supports USD-pegged stablecoins only (USDC, USDT, DAI, USDCE, USDBC).
    Non-stablecoin currencies raise :class:`X402PaymentError` because without a
    price oracle the USD value cannot be determined, and silently understating it
    would allow policy limits to be bypassed.
    """
    # Messages never echo the amount or currency: both come from the paid server
    # and reach audit records (2026-11-29 claims pass, C05).
    try:
        value = Decimal(amount)
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise X402PaymentError("Invalid payment amount: not a numeric value") from exc
    if not value.is_finite() or value < 0:
        raise X402PaymentError(
            "Invalid payment amount: must be a finite non-negative number. "
            "Non-finite values (nan, inf, -inf) bypass comparison-based limit checks "
            "and are rejected to preserve policy enforcement integrity."
        )
    if currency.upper() not in _USD_PEGGED:
        raise X402PaymentError(
            "Unsupported currency for policy enforcement. "
            f"Supported stablecoins: {sorted(_USD_PEGGED)}. "
            "For non-stablecoin payments configure a custom price oracle."
        )
    usd = float(value)
    if not math.isfinite(usd):
        # Decimal("1e400") is finite, its float is not.
        raise X402PaymentError("Invalid payment amount: out of range")
    return usd


@dataclass(frozen=True)
class PendingDecision:
    """A payment-decision@1 record that :meth:`ScreeningPipeline.screen` deferred
    until the payment is signed; write it with :meth:`ScreeningPipeline.emit_decision`."""

    details: PaymentDetails
    controls: object
    raw_offer_hash: str | None
    on_decision_ref: Callable[[Mapping[str, object]], None] | None
    clean_url: str
    amount_usd: float
    policy_url: str


class _NullDecisionRecorder:
    """No-op recorder used when decision-ref emission is off (the default).

    Decision-ref bookkeeping used to be a ``ControlResults | None`` threaded
    through :meth:`ScreeningPipeline.apply`, guarded by ``is not None`` at each of
    six recording sites. Those guards were interleaved with the stage logic and
    accounted for roughly a fifth of the method's cyclomatic complexity while
    being the one concern in it that is not sequential.

    Substituting a null object costs five no-op method calls per payment on the
    default path — measured at 0.166 us, under 0.1% of a single policy check.

    Note the guards were not buying laziness. The recording sites carried
    deferred ``from .decision_ref import ...`` statements, but ``__init__``
    re-exports ``compute_decision_ref``/``verify_decision_ref``, so the module is
    already imported before any of this runs. Those statements were per-call
    import machinery for a module that was always loaded.
    """

    __slots__ = ()

    controls = None

    # `pass`, not `...`: these are the real implementation, not stubs. This
    # codebase reserves `...` for Protocol bodies (see _types.py) and uses `pass`
    # for runtime no-ops — NullAuditWriter.write() is the same null-object
    # pattern. Flagged on PR #114 by github-code-quality as ineffectual
    # statements, which is what a discarded Ellipsis constant literally is.
    def record_pii(self, entities: object, pii_action: str) -> None:
        pass

    def record_policy(self, config: object) -> None:
        pass

    def record_replay(self, fingerprint: str) -> None:
        pass

    def record_mpa(self, threshold: int) -> None:
        pass

    def record_trusted_wallet(self) -> None:
        pass


class _DecisionRecorder:
    """Collects per-control verdicts for a ``payment-decision@1`` record.

    Constructed only when an emitter is configured. The ``decision_ref`` helpers
    are resolved once here rather than re-imported at each recording site on
    every payment.
    """

    __slots__ = ("_fingerprint_hash", "_limit_hash", "_snapshot_hash", "controls")

    def __init__(self) -> None:
        from .decision_ref import (
            ControlResults,
            fingerprint_hash,
            policy_limit_hash,
            policy_snapshot_hash,
        )

        self.controls = ControlResults()
        self._snapshot_hash = policy_snapshot_hash
        self._limit_hash = policy_limit_hash
        self._fingerprint_hash = fingerprint_hash

    def record_pii(self, entities: object, pii_action: str) -> None:
        """Record the PII verdict. Only entity-type LABELS enter the record —
        the screened strings never do (PII-freedom by construction).

        Never ``PII_BLOCKED``: that raises before the success path reaches here.
        """
        labels = sorted({e.entity_type for e in entities})  # type: ignore[attr-defined]
        if not labels:
            self.controls.pii_verdict = "PII_NONE"
        elif pii_action == "redact":
            self.controls.pii_verdict = "PII_REDACTED"
            self.controls.pii_mutated = True
        elif pii_action == "warn":
            self.controls.pii_verdict = "PII_WARNED"
        self.controls.pii_entities = tuple(labels)

    def record_policy(self, config: object) -> None:
        self.controls.policy_verdict = "ALLOW"
        self.controls.policy_snapshot_hash = self._snapshot_hash(config)
        self.controls.policy_limit_hash = self._limit_hash(config)

    def record_replay(self, fingerprint: str) -> None:
        self.controls.replay_verdict = "FRESH"
        self.controls.replay_fingerprint_hash = self._fingerprint_hash(fingerprint)

    def record_mpa(self, threshold: int) -> None:
        self.controls.mpa_verdict = "APPROVED"
        self.controls.mpa_required = True
        self.controls.mpa_threshold = threshold

    def record_trusted_wallet(self) -> None:
        """Success-path verdict only — an UNTRUSTED ``pay_to`` raises above."""
        self.controls.trusted_wallet_verdict = "TRUSTED"


_NULL_DECISION_RECORDER = _NullDecisionRecorder()


class ScreeningPipeline:
    """Pre-execution screening: PII → wallet allowlist → wallet pin → policy → replay → MPA.

    Rail-agnostic. Construct with the security components (typically done by a
    binding client such as :class:`~presidio_x402.gateway.HardenedX402Client`)
    and call :meth:`apply` with the parsed :class:`PaymentDetails` immediately
    before the payment is signed. If signing subsequently fails, call
    :meth:`rollback` with the returned fingerprint.
    """

    def __init__(
        self,
        *,
        pii_filter: PIIFilter,
        policy: PolicyEngine,
        replay: ReplayGuard,
        audit: AuditLog,
        pii_action: Literal["redact", "block", "warn"] = "redact",
        pii_entities: list[str] | None = None,
        mpa_engine: MPAEngine | None = None,
        metrics_collector: MetricsCollector | None = None,
        trusted_wallets: Mapping[str, frozenset[str]] | None = None,
        screening_client: ScreeningClient | None = None,
        remote_screening: bool = False,
        decision_ref_emitter: DecisionRefEmitter | None = None,
        capability_chain: VerifiedGrantChain | None = None,
        capability_enforcer: CapabilityEnforcer | None = None,
        agent_id: str | None = None,
        gate_parents: GateParents | None = None,
        wallet_pin_store: WalletPinStore | None = None,
        wallet_pinning: Literal["warn", "block"] | None = None,
        require_decision_ref: bool = False,
    ) -> None:
        if require_decision_ref and decision_ref_emitter is None:
            raise ValueError("require_decision_ref=True requires a decision_ref_emitter")
        if remote_screening and screening_client is None:
            raise ValueError("remote_screening=True requires a screening_client instance")
        if wallet_pinning is not None and wallet_pinning not in ("warn", "block"):
            raise ValueError("wallet_pinning must be 'warn', 'block' or None")
        if wallet_pinning is not None and wallet_pin_store is None:
            raise ValueError("wallet_pinning requires a wallet_pin_store instance")
        if gate_parents is not None and decision_ref_emitter is None:
            # A gate the operator named but no record would ever carry is a
            # deployment defect, not a silent no-op (same posture as x402-mcp).
            raise ValueError(
                "gate_parents requires a decision_ref_emitter: without one no "
                "payment-decision@1 record would name the gate"
            )
        self._pii_filter = pii_filter
        self._pii_entities = pii_entities
        self._pii_action = pii_action
        self._policy = policy
        self._replay = replay
        self._audit = audit
        self._mpa = mpa_engine
        self._metrics = metrics_collector
        self._trusted_wallets = trusted_wallets
        self._screening_client = screening_client
        self._remote_screening = remote_screening
        # Decision-ref emission is strictly opt-in: when the emitter is None (the
        # default) NO decision-ref code path runs and apply() is byte-identical to
        # prior releases. See presidio_x402.decision_ref.
        self._decision_emitter = decision_ref_emitter
        # When set, a payment whose payment-decision@1 record cannot be written is
        # refused (and its spend refunded) instead of signed without a record.
        self._require_decision_ref = require_decision_ref
        self._capability_chain = capability_chain
        # Gate-certificate parents (issue #160): operator-configured, verified at
        # load time (presidio_x402.gate). Only read on the decision-ref path.
        self._gate_parents = gate_parents
        self._gate_expiry_logged = False
        self._gate_lock = threading.Lock()
        # Capability enforcement is strictly opt-in: when the enforcer is None (the
        # default) NO capability code path runs and apply() is byte-identical to
        # prior releases. It slots in as an explicit stage between the trusted-wallet
        # allowlist and the policy engine — see apply(). See
        # presidio_x402.capability_enforcer.
        self._capability_enforcer = capability_enforcer
        self._agent_id = agent_id
        # Pay-to pinning is strictly opt-in: with wallet_pinning None (the default)
        # no pin code path runs and apply() is byte-identical to prior releases.
        # See presidio_x402.wallet_pin.
        self._wallet_pins = wallet_pin_store if wallet_pinning is not None else None
        self._wallet_pinning = wallet_pinning

    def rollback(self, *, resource_url: str, amount_usd: float, fingerprint: str) -> None:
        """Reverse the spend + replay fingerprint speculatively committed in
        :meth:`apply`.

        The policy spend and replay fingerprint are recorded *before* the payment
        is signed (so the TOCTOU-critical check+record stays atomic under a
        single lock — a guarantee that cannot span the async signer ``await``).
        When the payment is subsequently denied (MPA) or fails to sign, this
        compensating rollback keeps the spend ledger consistent with payments
        that actually committed and frees the fingerprint for a legitimate retry
        (F-03, 2026-06-03).
        """
        self._policy.refund(resource_url=resource_url, amount_usd=amount_usd)
        self._release_fingerprint(fingerprint)

    def _release_fingerprint(self, fingerprint: str) -> None:
        """Release a replay slot; a store error is logged, never raised, so it cannot
        replace the exception (or the cancellation) that caused the rollback."""
        try:
            self._replay.release(fingerprint)
        except Exception:
            logger.exception("replay fingerprint release failed during rollback")

    def _enforce_request_cap(
        self, details: PaymentDetails, amount_usd: float, max_amount_usd: float | None
    ) -> None:
        """Reject an offer above the caller's per-request ceiling, before anything is recorded."""
        if max_amount_usd is None or amount_usd <= max_amount_usd:
            return
        safe_url, _ = self._pii_filter.scan_and_redact(details.resource_url)
        self._audit.emit(
            "POLICY_BLOCKED",
            resource_url=safe_url,
            amount_usd=amount_usd,
            network=details.network,
            outcome="blocked",
            policy_limit_usd=max_amount_usd,
        )
        if self._metrics:
            self._metrics.record_policy_violation("request_cap")
            self._metrics.record_payment_blocked("policy", amount_usd)
        raise PolicyViolationError(
            f"Offer of ${amount_usd:.6f} exceeds this request's cap of ${max_amount_usd:.6f}",
            amount_usd=amount_usd,
            limit_usd=max_amount_usd,
            reason="request_cap",
        )

    def _bind_offer(
        self, details: PaymentDetails, amount_usd: float, requested_url: str | None
    ) -> str:
        """Return the URL to key controls on: the canonical requested URL, or the offer's
        ``resource`` when the caller gave none. Raises when the offer names a different
        origin than the request."""
        if requested_url is None:
            return details.resource_url
        requested = httpx.URL(requested_url)
        if requested.scheme not in ("http", "https") or not requested.host:
            # A relative URL has an empty origin; two empty origins must never
            # compare equal and skip the per-origin controls (11-29 audit N1).
            safe_req, _ = self._pii_filter.scan_and_redact(str(requested_url))
            self._audit.emit(
                "PAYMENT_ERROR",
                resource_url=safe_req,
                amount_usd=amount_usd,
                network=details.network,
                outcome="blocked",
                error_message="requested URL is not an absolute http(s) URL",
            )
            if self._metrics:
                self._metrics.record_payment_blocked("error", amount_usd)
            raise X402PaymentError("Requested URL is not absolute; refusing to pay")
        if resource_origin(details.resource_url) != resource_origin(requested_url):
            safe_req, _ = self._pii_filter.scan_and_redact(canonical_request_url(requested_url))
            self._audit.emit(
                "PAYMENT_ERROR",
                resource_url=safe_req,
                amount_usd=amount_usd,
                network=details.network,
                outcome="blocked",
                error_message="offer resource origin differs from the requested origin",
            )
            if self._metrics:
                self._metrics.record_payment_blocked("error", amount_usd)
            raise X402PaymentError(
                "Payment offer names a different origin than the requested URL; refusing to pay"
            )
        return canonical_request_url(requested_url)

    async def _screen_pii(
        self, details: PaymentDetails, amount_usd: float
    ) -> tuple[PaymentDetails, str, list[EntityResult]]:
        """Run stage 1 — PII screening — and apply the configured action.

        Returns ``(details, clean_url, pii_entities)``.

        ``clean_url`` is returned separately and is **not** always
        ``details.resource_url``. Only ``pii_action="redact"`` rewrites *details*;
        under ``"warn"`` the caller keeps the original URL while every downstream
        audit emit must still use the redacted one. Deriving it from *details*
        would put raw PII into audit records under ``"warn"``.

        Raises :class:`PIIBlockedError` under ``pii_action="block"``, before any
        spend or replay fingerprint has been recorded.
        """
        with security_control_span(
            "pii_filter",
            amount_usd=amount_usd,
            network=details.network,
            pii_action=self._pii_action,
            remote_screening=self._remote_screening,
        ) as pii_span:
            if self._remote_screening and self._screening_client is not None:
                (
                    clean_url,
                    clean_desc,
                    clean_reason,
                    pii_entities,
                ) = await self._screening_client.scan_payment_fields(
                    details.resource_url,
                    details.description,
                    details.reason,
                    entities=self._pii_entities,
                )
                # Defense-in-depth (F-06, 2026-06-03): the remote screener is the
                # only scan of the three primary fields, so a mis-redacting, empty,
                # or silently degraded response would pass PII through unredacted.
                # Re-run the fast local regex filter over its output as a cheap
                # backstop. On a correct remote response the fields are already
                # masked, so this finds nothing; it only catches what the remote
                # missed, and feeds those entities into the block/redact decision.
                clean_url, url_ent = self._pii_filter.scan_and_redact(clean_url)
                clean_desc, desc_ent = self._pii_filter.scan_and_redact(clean_desc)
                clean_reason, reason_ent = self._pii_filter.scan_and_redact(clean_reason)
                pii_entities = list(pii_entities) + url_ent + desc_ent + reason_ent
            else:
                clean_url, clean_desc, clean_reason, pii_entities = (
                    self._pii_filter.scan_payment_fields(
                        details.resource_url, details.description, details.reason
                    )
                )

            # The remote screening API only covers the three primary string fields.
            # The `extra` dict is arbitrary server-controlled JSON and must be
            # scanned locally for defense-in-depth — this closes REQ-1 against
            # malicious 402 servers that smuggle PII through the extra channel.
            clean_extra, extra_entities = self._pii_filter.scan_dict(details.extra)
            if extra_entities:
                pii_entities = list(pii_entities) + list(extra_entities)

            set_span_attribute(pii_span, "presidio_x402.pii.entity_count", len(pii_entities))
            if pii_entities:
                entity_types = [e.entity_type for e in pii_entities]
                set_span_attribute(
                    pii_span,
                    "presidio_x402.pii.entity_types",
                    sorted(set(entity_types)),
                )
                if self._pii_action == "block":
                    set_span_attribute(pii_span, "presidio_x402.outcome", "blocked")
                    self._audit.emit(
                        "PII_BLOCKED",
                        resource_url=clean_url,
                        amount_usd=amount_usd,
                        network=details.network,
                        outcome="blocked",
                        pii_entities_found=entity_types,
                    )
                    if self._metrics:
                        self._metrics.record_pii_detection(entity_types, "block")
                        self._metrics.record_payment_blocked("pii", amount_usd)
                    raise PIIBlockedError(
                        f"PII detected in payment metadata: "
                        f"{', '.join(sorted(set(entity_types)))}",
                        entities=entity_types,
                    )
                elif self._pii_action == "redact":
                    self._audit.emit(
                        "PII_REDACTED",
                        resource_url=clean_url,
                        amount_usd=amount_usd,
                        network=details.network,
                        outcome="allowed",
                        pii_entities_found=entity_types,
                    )
                    if self._metrics:
                        self._metrics.record_pii_detection(entity_types, "redact")
                    # Replace metadata fields with redacted versions.
                    # resource_url is replaced AFTER replay-fingerprint computation
                    # earlier in this function so the original URL still drives
                    # deduplication; from this point on every downstream consumer
                    # (signer, MPA webhooks, audit log post-event) sees clean_url.
                    # The `extra` dict is also redacted in-place when PII is found
                    # in any of its string values (REQ-1 — closes F-A 2026-05-03).
                    details = replace(
                        details,
                        resource_url=clean_url,
                        description=clean_desc,
                        reason=clean_reason,
                        extra=clean_extra if extra_entities else details.extra,
                    )
                elif self._metrics:
                    # pii_action == "warn": log already happened in PIIFilter
                    self._metrics.record_pii_detection(entity_types, "warn")
            set_span_attribute(pii_span, "presidio_x402.outcome", "allowed")
            return details, clean_url, pii_entities

    async def apply(
        self,
        details: PaymentDetails,
        *,
        mpa_signatures: dict[str, str] | None = None,
        raw_offer_hash: str | None = None,
        on_decision_ref: Callable[[Mapping[str, object]], None] | None = None,
        stage_timings: StageTiming | None = None,
        presented_chain: list[dict[str, object]] | None = None,
        requested_url: str | None = None,
        max_amount_usd: float | None = None,
    ) -> tuple[PaymentDetails, str]:
        """Run every control, then write the payment-decision@1 record at once.

        :meth:`screen` followed by :meth:`emit_decision`, for callers that sign
        on their own. The record is written before the caller signs; a caller
        that can sign first should use :meth:`screen` and call
        :meth:`emit_decision` after its signer succeeded, as
        :class:`~presidio_x402.gateway.HardenedX402Client` does, so no record
        exists for a payment that was never signed. Arguments, return value and
        exceptions as for :meth:`screen`; a failing emission under
        ``require_decision_ref=True`` also rolls the commit back.
        """
        details, fingerprint, pending = await self.screen(
            details,
            mpa_signatures=mpa_signatures,
            raw_offer_hash=raw_offer_hash,
            on_decision_ref=on_decision_ref,
            presented_chain=presented_chain,
            requested_url=requested_url,
            max_amount_usd=max_amount_usd,
            stage_timings=stage_timings,
        )
        if pending is not None:
            try:
                self.emit_decision(pending, stage_timings=stage_timings)
            except BaseException:
                self.rollback(
                    resource_url=pending.policy_url,
                    amount_usd=pending.amount_usd,
                    fingerprint=fingerprint,
                )
                raise
        return details, fingerprint

    def emit_decision(
        self, pending: PendingDecision, *, stage_timings: StageTiming | None = None
    ) -> None:
        """Write the payment-decision@1 record that :meth:`screen` deferred.

        Call it after the signer succeeded and before the signed payment is
        sent. Best-effort by default; with ``require_decision_ref=True`` a failed
        emission raises :class:`X402PaymentError` and the caller must roll the
        commit back with :meth:`rollback` and not send the payment.
        """
        ev_t0 = time.perf_counter_ns() if stage_timings is not None else 0
        self._emit_decision_ref(
            pending.details,
            pending.controls,
            raw_offer_hash=pending.raw_offer_hash,
            on_decision_ref=pending.on_decision_ref,
            clean_url=pending.clean_url,
            amount_usd=pending.amount_usd,
        )
        if stage_timings is not None:
            stage_timings.evidence_write_ns = time.perf_counter_ns() - ev_t0

    async def screen(
        self,
        details: PaymentDetails,
        *,
        mpa_signatures: dict[str, str] | None = None,
        raw_offer_hash: str | None = None,
        on_decision_ref: Callable[[Mapping[str, object]], None] | None = None,
        stage_timings: StageTiming | None = None,
        presented_chain: list[dict[str, object]] | None = None,
        requested_url: str | None = None,
        max_amount_usd: float | None = None,
    ) -> tuple[PaymentDetails, str, PendingDecision | None]:
        """Apply PIIFilter → PolicyEngine → ReplayGuard → MPAEngine → AuditLog.

        Returns a ``(details, fingerprint, pending)`` tuple: the (possibly
        modified) :class:`~presidio_x402._types.PaymentDetails` with PII redacted
        from metadata fields if ``pii_action="redact"``, the replay fingerprint
        recorded for this payment so the caller can roll it back if signing
        fails, and the deferred payment-decision@1 record (``None`` when no
        ``decision_ref_emitter`` is configured). Nothing is written for it yet:
        pass it to :meth:`emit_decision` once the payment is signed.

        ``on_decision_ref``, when given, is called once with the emitted
        decision-ref envelope (nothing is called if emission is disabled or
        fails). It exists so a caller can correlate *this* payment's decision-ref
        with the settlement receipt it later observes, without the pipeline
        holding per-payment state that concurrent calls would race on — the
        caller's closure owns the value. Like the emitter itself it must not
        perform network I/O and must not raise; a raising callback is caught and
        logged with the emission.

        ``requested_url`` is the URL the client actually sent the request to.
        When given, an offer whose ``resource`` names a different origin is
        rejected before any control runs, and every control key (wallet
        allowlist and pin, capability prefix, per-endpoint ledger, quote
        reference, replay fingerprint) uses the canonical requested URL instead
        of the server-asserted offer field. :class:`HardenedX402Client` always
        passes it; direct callers that omit it keep the earlier behaviour.

        ``max_amount_usd`` is a per-request ceiling on the amount that may be
        signed; an offer above it raises :class:`PolicyViolationError`
        (reason ``"request_cap"``) before anything is recorded.

        Raises on policy violation, replay, PII block, or MPA denial/timeout.
        On MPA denial/timeout the spend + replay commit is rolled back before
        re-raising.
        """
        amount_usd = self._price(details, requested_url)

        self._enforce_request_cap(details, amount_usd, max_amount_usd)
        # Bind the offer to the request: a paid server controls its 402 offer,
        # including ``resource``. Keying controls on that field would let a server
        # at an allowlisted, pinned or budgeted origin name another origin (or a
        # variant path) and escape every control (2026-11-01 audit,
        # offer-resource-not-bound-to-requested-url).
        policy_url = self._bind_offer(details, amount_usd, requested_url)

        # Decision-ref emission is opt-in. When an emitter is configured we track
        # each control's verdict as it runs so a single payment-decision@1 record
        # can be signed on the success path. Otherwise this is the shared null
        # recorder: no allocation, and no per-site guards below.
        recorder = (
            _DecisionRecorder() if self._decision_emitter is not None else _NULL_DECISION_RECORDER
        )

        # Preserve the original resource_url for replay-guard fingerprinting.
        # In pii_action="redact" mode the URL gets rewritten with PII tokens
        # masked; using the redacted URL for fingerprinting would collide
        # distinct user-specific URLs (e.g. /user/alice@.../pay vs
        # /user/bob@.../pay both reduce to /user/<EMAIL_ADDRESS>/pay) and
        # produce false-positive ReplayDetectedError. Original URL is never
        # passed downstream to signer / MPA — only used for the local HMAC.
        original_resource_url = policy_url

        # 1. PII Filter (local regex/NLP or remote screening service). Per-stage
        # redaction timing is measured only when a StageTiming sink is provided
        # (E2 harness); when it is None no perf_counter call is made.
        red_t0 = time.perf_counter_ns() if stage_timings is not None else 0
        details, clean_url, pii_entities = await self._screen_pii_audited(details, amount_usd)
        if stage_timings is not None:
            stage_timings.redaction_ns = time.perf_counter_ns() - red_t0
        recorder.record_pii(pii_entities, self._pii_action)

        # 2. Trusted-wallet allowlist, then 2.1 pay-to pinning
        self._screen_wallet(original_resource_url, details, amount_usd, clean_url)

        # 2.5 Capability enforcement: side-effect free, so before anything is recorded.
        if self._capability_enforcer is not None:
            self._enforce_capability(
                details,
                amount_usd,
                original_resource_url,
                clean_url,
                pii_entities,
                presented_chain,
                stage_timings,
            )

        # 3. Policy Engine: records the spend.
        self._check_policy(policy_url, amount_usd, details, clean_url, recorder)

        # From here the spend is committed. Every exit that does not return it to
        # the caller refunds it exactly once, and releases the replay fingerprint
        # only if this call recorded it: releasing after a ReplayDetectedError would
        # free the *earlier* payment's fingerprint and let the next duplicate
        # through (2026-11-01 #6, 2026-11-29 core.apply.replay-rejection). A second
        # refund would be worse than none, because the ledger pops the latest entry
        # of that amount, which may belong to another payment.
        fingerprint = compute_fingerprint(
            resource_url=original_resource_url,  # ORIGINAL URL — see top of method
            pay_to=details.pay_to,
            amount=details.amount,
            currency=details.currency,
            deadline_seconds=details.deadline_seconds,
            network=details.network,
            asset=details.asset,
        )
        recorded = False
        try:
            # 4. Replay Guard
            self._check_replay(fingerprint, amount_usd, details, clean_url, recorder)
            recorded = True
            # 5. Multi-Party Authorization (if configured)
            await self._authorize_mpa(details, amount_usd, mpa_signatures, clean_url, recorder)
            recorder.record_trusted_wallet()
        except BaseException:
            self._policy.refund(resource_url=policy_url, amount_usd=amount_usd)
            if recorded:
                self._release_fingerprint(fingerprint)
            raise

        # The record is not written here: a record that says ALLOW for a payment
        # whose signer then failed would be evidence of a payment never made (C21).
        pending = None
        if self._decision_emitter is not None:
            pending = PendingDecision(
                details=details,
                controls=recorder.controls,
                raw_offer_hash=raw_offer_hash,
                on_decision_ref=on_decision_ref,
                clean_url=clean_url,
                amount_usd=amount_usd,
                policy_url=policy_url,
            )
        return details, fingerprint, pending

    def _price(self, details: PaymentDetails, requested_url: str | None) -> float:
        """USD value of the offer, or an audited refusal (C05: no silent block).

        This runs before the offer is bound to the request, so the record names
        the URL the client requested: the offer's ``resource`` is server-asserted
        and would let a paid server write any URL into the audit trail.
        """
        try:
            return amount_to_usd(details.amount, details.currency)
        except X402PaymentError as exc:
            safe_url, _ = self._pii_filter.scan_and_redact(
                _audit_request_url(details, requested_url)
            )
            self._audit.emit(
                "PAYMENT_ERROR",
                resource_url=safe_url,
                network=details.network,
                outcome="blocked",
                error_message=safe_exc_message(exc),
            )
            if self._metrics:
                self._metrics.record_payment_blocked("error", 0.0)
            raise

    async def _screen_pii_audited(
        self, details: PaymentDetails, amount_usd: float
    ) -> tuple[PaymentDetails, str, list[EntityResult]]:
        """Stage 1 with an audit record when the remote screener fails (C05)."""
        try:
            return await self._screen_pii(details, amount_usd)
        except ScreeningError as exc:
            safe_url, _ = self._pii_filter.scan_and_redact(details.resource_url)
            safe_msg, _ = self._pii_filter.scan_and_redact(safe_exc_message(exc))
            self._audit.emit(
                "PAYMENT_ERROR",
                resource_url=safe_url,
                amount_usd=amount_usd,
                network=details.network,
                outcome="blocked",
                error_message=safe_msg,
            )
            if self._metrics:
                self._metrics.record_payment_blocked("error", amount_usd)
            raise

    def _enforce_capability(
        self,
        details: PaymentDetails,
        amount_usd: float,
        original_resource_url: str,
        clean_url: str,
        pii_entities: list[EntityResult],
        presented_chain: list[dict[str, object]] | None,
        stage_timings: StageTiming | None,
    ) -> None:
        """Stage 2.5 — capability-grant@1 enforcement, before the stateful gates.

        Placed AFTER PII redaction + trusted-wallet and BEFORE the policy/replay
        gates on purpose: capability authorisation is a pure, side-effect-free
        predicate over (url, amount, time), so denying it here — before the
        stateful policy ledger records spend and before a replay fingerprint is
        committed — needs no compensating rollback. Uses the ORIGINAL
        (pre-redaction) URL so endpoint-prefix matching sees the real host/path.
        """
        from .capability import CapabilityError

        cap_entities = sorted({e.entity_type for e in pii_entities})
        if not cap_entities:
            cap_pii_verdict, cap_pii_mutated = "PII_NONE", False
        elif self._pii_action == "redact":
            cap_pii_verdict, cap_pii_mutated = "PII_REDACTED", True
        elif self._pii_action == "warn":
            cap_pii_verdict, cap_pii_mutated = "PII_WARNED", False
        else:
            cap_pii_verdict, cap_pii_mutated = "PII_NONE", False
        try:
            self._capability_enforcer.enforce(  # type: ignore[union-attr]
                details,
                amount_usd,
                resource_url=original_resource_url,
                presented_chain=presented_chain,
                timing=stage_timings,
                pii_verdict=cap_pii_verdict,
                pii_entities=cap_entities,
                pii_mutated=cap_pii_mutated,
            )
        except CapabilityError as exc:
            safe_msg, _ = self._pii_filter.scan_and_redact(safe_exc_message(exc))
            self._audit.emit(
                "CAPABILITY_BLOCKED",
                resource_url=clean_url,
                amount_usd=amount_usd,
                network=details.network,
                outcome="blocked",
                error_message=safe_msg,
            )
            if self._metrics:
                self._metrics.record_payment_blocked("capability", amount_usd)
            raise

    def _check_policy(
        self,
        policy_url: str,
        amount_usd: float,
        details: PaymentDetails,
        clean_url: str,
        recorder: _DecisionRecorder | _NullDecisionRecorder,
    ) -> None:
        """Stage 3 — spending policy; records the spend when it passes."""
        with security_control_span(
            "policy",
            amount_usd=amount_usd,
            network=details.network,
        ) as policy_span:
            try:
                self._policy.check_and_record(
                    resource_url=policy_url,
                    amount_usd=amount_usd,
                )
                set_span_attribute(policy_span, "presidio_x402.outcome", "allowed")
                recorder.record_policy(self._policy.config)
            except PolicyViolationError as exc:
                set_span_attribute(policy_span, "presidio_x402.outcome", "blocked")
                set_span_attribute(
                    policy_span,
                    "presidio_x402.policy.limit_usd",
                    exc.limit_usd if exc.limit_usd is not None else 0.0,
                )
                self._audit.emit(
                    "POLICY_BLOCKED",
                    resource_url=clean_url,
                    amount_usd=amount_usd,
                    network=details.network,
                    outcome="blocked",
                    policy_limit_usd=exc.limit_usd,
                )
                if self._metrics:
                    self._metrics.record_policy_violation(exc.reason)
                    self._metrics.record_payment_blocked("policy", amount_usd)
                raise

    def _check_replay(
        self,
        fingerprint: str,
        amount_usd: float,
        details: PaymentDetails,
        clean_url: str,
        recorder: _DecisionRecorder | _NullDecisionRecorder,
    ) -> None:
        """Stage 4 — replay guard; records the fingerprint when it is fresh."""
        with security_control_span(
            "replay",
            amount_usd=amount_usd,
            network=details.network,
        ) as replay_span:
            try:
                self._replay.check_and_record(fingerprint)
                set_span_attribute(replay_span, "presidio_x402.outcome", "allowed")
                recorder.record_replay(fingerprint)
            except ReplayDetectedError:
                set_span_attribute(replay_span, "presidio_x402.outcome", "blocked")
                set_span_attribute(
                    replay_span,
                    "presidio_x402.replay.fingerprint_prefix",
                    fingerprint[:16],
                )
                self._audit.emit(
                    "REPLAY_BLOCKED",
                    resource_url=clean_url,
                    amount_usd=amount_usd,
                    network=details.network,
                    outcome="blocked",
                    replay_fingerprint=fingerprint[:16],
                )
                if self._metrics:
                    self._metrics.record_replay_detection()
                    self._metrics.record_payment_blocked("replay", amount_usd)
                raise

    async def _authorize_mpa(
        self,
        details: PaymentDetails,
        amount_usd: float,
        mpa_signatures: dict[str, str] | None,
        clean_url: str,
        recorder: _DecisionRecorder | _NullDecisionRecorder,
    ) -> None:
        """Stage 5 — multi-party authorization. The caller refunds on any raise.

        A payment below ``min_amount_usd`` skips MPA; that is neither metered nor
        recorded as an approval, so a signed decision record never claims an
        approval that did not happen (2026-11-29 claims pass, C10).
        """
        if self._mpa is None:
            return
        with security_control_span(
            "mpa",
            amount_usd=amount_usd,
            network=details.network,
            mpa_threshold=self._mpa.config.threshold,
        ) as mpa_span:
            try:
                status = await self._mpa.request_approval(
                    details, amount_usd, provided_signatures=mpa_signatures
                )
            except (MPADeniedError, MPATimeoutError) as exc:
                outcome = "timeout" if isinstance(exc, MPATimeoutError) else "denied"
                set_span_attribute(mpa_span, "presidio_x402.outcome", outcome)
                safe_msg, _ = self._pii_filter.scan_and_redact(safe_exc_message(exc))
                self._audit.emit(
                    "MPA_BLOCKED",
                    resource_url=clean_url,
                    amount_usd=amount_usd,
                    network=details.network,
                    outcome="blocked",
                    error_message=safe_msg,
                )
                if self._metrics:
                    self._metrics.record_mpa_event(outcome)
                    self._metrics.record_payment_blocked(f"mpa_{outcome}", amount_usd)
                raise
            if status == "skipped":
                set_span_attribute(mpa_span, "presidio_x402.outcome", "skipped")
                return
            set_span_attribute(mpa_span, "presidio_x402.outcome", "approved")
            if self._metrics:
                self._metrics.record_mpa_event("approved")
            recorder.record_mpa(self._mpa.config.threshold)

    def _screen_wallet(
        self,
        original_resource_url: str,
        details: PaymentDetails,
        amount_usd: float,
        clean_url: str,
    ) -> None:
        """Stages 2 and 2.1 — static allowlist, then trust-on-first-use pinning.

        Both key off the ORIGINAL (pre-redaction) origin. PII redaction can
        rewrite the host (IP literals via IP_ADDRESS, digit-laden DNS labels via
        US_SSN/PHONE_NUMBER), which would shift the origin string out of the
        allowlist, miss the lookup, and silently skip the check entirely. The
        host is a security-control key, not PII — this mirrors the replay
        fingerprint, which also keys off the original URL (CWE-348 / F-02,
        2026-06-03). Neither stage has recorded state to roll back on failure:
        both run before the policy ledger and replay fingerprint commit.
        """
        if self._trusted_wallets is None and self._wallet_pins is None:
            return
        origin = resource_origin(original_resource_url)
        allowed = self._trusted_wallets.get(origin) if self._trusted_wallets else None
        if allowed is not None:
            if details.pay_to.lower() not in allowed:
                # The raw origin may contain a redactable host; keep it out of
                # the persisted audit message and surface only the redacted URL.
                self._audit.emit(
                    "WALLET_BLOCKED",
                    resource_url=clean_url,
                    amount_usd=amount_usd,
                    network=details.network,
                    outcome="blocked",
                    error_message=f"pay_to {details.pay_to!r} not in trusted wallet allowlist",
                )
                if self._metrics:
                    self._metrics.record_payment_blocked("wallet", amount_usd)
                raise X402PaymentError(
                    f"pay_to wallet {details.pay_to!r} not in trusted allowlist"
                )
            # An explicit allowlist entry is the stronger statement and may name
            # several wallets by design; pinning covers only the other origins.
            return
        if self._wallet_pins is not None:
            self._check_wallet_pin(origin, details, amount_usd, clean_url)

    def _check_wallet_pin(
        self, origin: str, details: PaymentDetails, amount_usd: float, clean_url: str
    ) -> None:
        """Stage 2.1 — pin ``pay_to`` on first sight, report every later divergence.

        Not part of the ``payment-decision@1`` control set: that schema's
        ``trusted_wallet`` verdict enum is fixed at ``TRUSTED``/``UNTRUSTED`` and
        a warn-mode rotation still signs. The audit log carries the verdict.
        """
        pinned = self._wallet_pins.observe(origin, details.network, details.pay_to)  # type: ignore[union-attr]
        observed = details.pay_to.lower()
        if pinned is None:
            self._audit.emit(
                "WALLET_PINNED",
                resource_url=clean_url,
                amount_usd=amount_usd,
                network=details.network,
                outcome="allowed",
            )
            return
        if pinned == observed:
            return
        blocking = self._wallet_pinning == "block"
        # Both addresses are already public on the wire and in the 402 challenge;
        # the audit record needs them to be actionable (which one to re-pin).
        message = f"pay_to rotated from pinned {pinned} to {observed}"
        self._audit.emit(
            "WALLET_ROTATED",
            resource_url=clean_url,
            amount_usd=amount_usd,
            network=details.network,
            outcome="blocked" if blocking else "allowed",
            error_message=message,
        )
        if not blocking:
            logger.warning(
                "Wallet rotation for %s on %s: %s (wallet_pinning=warn, payment proceeds)",
                origin,
                details.network,
                message,
            )
            return
        if self._metrics:
            self._metrics.record_payment_blocked("wallet_rotation", amount_usd)
        raise WalletRotationError(
            f"{message}; refusing to sign (wallet_pinning=block). Accept the new address "
            "with WalletPinStore.pin() if the rotation is legitimate.",
            pinned=pinned,
            observed=observed,
        )

    def _current_gate_parents(self) -> list[str]:
        """Gate identities for the next record while every certificate is in force.

        Once the earliest ``not_after`` has passed the record is still emitted,
        without the gate, so it never claims a lapsed gate; that is logged once.
        """
        gate = self._gate_parents
        if gate is None:
            return []
        parents = gate.current(datetime.now(UTC))
        if parents:
            return parents
        with self._gate_lock:
            first = not self._gate_expiry_logged
            self._gate_expiry_logged = True
        if first:
            logger.warning(
                "The configured gate certificate expired at %s; payment-decision records "
                "no longer name it as a parent. Load a new certificate and rebuild the client.",
                gate.not_after.isoformat() if gate.not_after else "?",
            )
        return parents

    def _emit_decision_ref(
        self,
        details: PaymentDetails,
        controls: object,
        *,
        raw_offer_hash: str | None = None,
        on_decision_ref: Callable[[Mapping[str, object]], None] | None = None,
        clean_url: str = "",
        amount_usd: float = 0.0,
    ) -> None:
        """Build and write one payment-decision@1 record (opt-in path only).

        Best-effort by default: an emitter/signing failure is logged and written
        as a ``DECISION_REF_FAILED`` audit event, and the payment goes ahead. With
        ``require_decision_ref=True`` the failure raises :class:`X402PaymentError`
        instead, and the caller refunds the spend (2026-11-29 claims pass, C21).
        """
        from .decision_ref import capability_parents, details_hash

        try:
            origin = resource_origin(details.resource_url)
            d_hash = details_hash(
                pay_to=details.pay_to,
                amount=details.amount,
                currency=details.currency,
                network=details.network,
            )
            envelope = self._decision_emitter.emit(  # type: ignore[union-attr]
                agent_id=self._agent_id or "",
                payment_signer=details.pay_to,
                network=details.network,
                binding="x402",
                offer_hash=raw_offer_hash,
                offer_hash_absent="not-retained",
                details_hash=d_hash,
                pay_to=details.pay_to,
                amount=details.amount,
                currency=details.currency,
                resource_origin=origin,
                controls=controls,  # type: ignore[arg-type]
                parents=capability_parents(self._capability_chain) + self._current_gate_parents(),
            )
            if on_decision_ref is not None:
                on_decision_ref(envelope)
        except Exception:
            if self._require_decision_ref:
                logger.exception("decision-ref emission failed; payment refused")
            else:
                logger.exception("decision-ref emission failed (payment outcome unaffected)")
            self._audit.emit(
                "DECISION_REF_FAILED",
                resource_url=clean_url,
                amount_usd=amount_usd,
                network=details.network,
                outcome="blocked" if self._require_decision_ref else "allowed",
                error_message="payment-decision@1 record could not be written",
            )
            if self._require_decision_ref:
                raise X402PaymentError(
                    "Payment-decision record could not be written; refusing to pay"
                ) from None
