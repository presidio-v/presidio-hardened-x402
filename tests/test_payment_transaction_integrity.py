"""Payment transaction integrity (0.17.0).

* 11-01 #6 / 11-29 ``core.apply.replay-rejection-no-spend-rollback``: refunds after
  every post-commit rejection, without releasing another payment's fingerprint.
* 11-29 N6 ``gateway.request.signer-cancellation-skips-rollback``.
* 11-01 #5 / 11-29 ``paid-retry-failure-leaves-no-audit-record``: ``PAYMENT_SIGNED``
  before the token leaves, fail-closed; an unconfirmed paid retry is audited.
* 11-29 N4 ``slo-broker-unrecorded-signed-payment-bypasses-slo-caps``.
* 11-29 N5 ``slo-trigger-no-freshness-replay-ordering``.
* Claims pass C05 (audited pricing refusals, amount grammar), C10 (MPA skip is not
  an approval) and C21 (``require_decision_ref``, record written after signing).
* Compliance report: signed but unconfirmed spend.

Most tests drive the legacy ``X-PAYMENT`` header; the refund and signer-rollback
exits are also driven through x402 v1 and v2 offers (fixtures in
``tests/fixtures/x402_spec/``).
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from presidio_x402 import HardenedX402Client
from presidio_x402._types import AuditEvent, PaymentDetails, PaymentResponse
from presidio_x402.arch_translucency_adapter import (
    DEFAULT_ARCH_SIGNER,
    ArchTranslucencyAdapter,
)
from presidio_x402.bindings.x402 import (
    HEADER_PAYMENT,
    HEADER_PAYMENT_REQUIRED,
    HEADER_PAYMENT_SIGNATURE,
    atomic_to_decimal,
    parse_402_header,
    parse_payment_required_v1,
)
from presidio_x402.core import amount_to_usd
from presidio_x402.decision_ref import DecisionRefEmitter
from presidio_x402.exceptions import MPADeniedError, ReplayDetectedError, X402PaymentError
from presidio_x402.mica import sha256_hex, sign_evidence
from presidio_x402.mpa import MPAApproverConfig, MPAConfig, MPAEngine
from presidio_x402.slo_broker import SLOPaymentBroker, X402CapacityProvider
from presidio_x402.slo_policy import SLOPaymentPolicy

from .test_arch_translucency_adapter import ARCH_PRIV, _ed25519_pub
from .test_gateway_decision_ref import _keypair

URL = "https://api.example.com/v1/data"
SPEC_FIXTURES = Path(__file__).parent / "fixtures" / "x402_spec"
V1_BODY = (SPEC_FIXTURES / "v1_payment_required_body.json").read_text().strip()
PAY_TO = "0x1111111111111111111111111111111111111111"


def _offer(amount: str = "0.01", currency: str = "USDC") -> str:
    return json.dumps(
        {
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "base-sepolia",
                    "maxAmountRequired": amount,
                    "resource": URL,
                    "payTo": PAY_TO,
                    "currency": currency,
                    "requiredDeadlineSeconds": 300,
                }
            ]
        }
    )


class _Audit:
    def __init__(self, fail_on: str | None = None) -> None:
        self.events: list[AuditEvent] = []
        self.fail_on = fail_on

    def write(self, event: AuditEvent) -> None:
        if event.event_type == self.fail_on:
            raise OSError("audit sink down")
        self.events.append(event)

    def types(self) -> list[str]:
        return [e.event_type for e in self.events]


class _Server:
    """402 until X-PAYMENT is sent; then *paid* (a response or an exception)."""

    def __init__(self, paid: httpx.Response | Exception | None = None, offer: str | None = None):
        self.paid = paid if paid is not None else httpx.Response(200, text="ok")
        self.offer = offer or _offer()
        self.paid_requests = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if "X-PAYMENT" not in request.headers:
            return httpx.Response(402, headers={"X-PAYMENT": self.offer})
        self.paid_requests += 1
        if isinstance(self.paid, Exception):
            raise self.paid
        return self.paid


async def _sign(details: PaymentDetails) -> PaymentResponse:
    return PaymentResponse(token="tok", details=details)  # noqa: S106 - test stub


def _client(server, audit: _Audit | None = None, **kw) -> HardenedX402Client:
    return HardenedX402Client(
        payment_signer=kw.pop("payment_signer", _sign),
        audit_writer=audit or _Audit(),
        policy=kw.pop("policy", {"daily_limit_usd": 1.0}),
        httpx_client=httpx.AsyncClient(transport=httpx.MockTransport(server)),
        **kw,
    )


def _spent(client: HardenedX402Client) -> float:
    return client._policy._global_ledger.total()


# ---------------------------------------------------------------------------
# Refund after post-commit rejections (11-01 #6)
# ---------------------------------------------------------------------------


OTHER = "https://api.example.com/v1/other"


async def _prior_payment(client: HardenedX402Client) -> None:
    """A paid, same-amount entry on another URL: a double refund would remove it."""
    other_offer = _offer().replace(URL, OTHER)
    client._httpx = httpx.AsyncClient(transport=httpx.MockTransport(_Server(offer=other_offer)))
    await client.get(OTHER)
    assert _spent(client) == pytest.approx(0.01)


@pytest.mark.asyncio
async def test_rejections_refund_exactly_once() -> None:
    """Review of PR 2: an empty ledger cannot tell one refund from two."""
    for fail_on in ("PAYMENT_SIGNED",):
        audit = _Audit()
        client = _client(_Server(), audit)
        await _prior_payment(client)
        audit.fail_on = fail_on
        client._httpx = httpx.AsyncClient(transport=httpx.MockTransport(_Server()))
        with pytest.raises(X402PaymentError):
            await client.get(URL)
        assert _spent(client) == pytest.approx(0.01)
        await client.aclose()


@pytest.mark.asyncio
async def test_signer_failure_refunds_exactly_once() -> None:
    async def failing(details: PaymentDetails) -> PaymentResponse:
        raise RuntimeError("SECRETKEY in the message")

    client = _client(_Server(), payment_signer=_sign)
    await _prior_payment(client)
    client._signer = failing
    client._httpx = httpx.AsyncClient(transport=httpx.MockTransport(_Server()))
    with pytest.raises(X402PaymentError) as exc_info:
        await client.get(URL)
    assert _spent(client) == pytest.approx(0.01)
    assert exc_info.value.__cause__ is None
    await client.aclose()


@pytest.mark.asyncio
async def test_signer_exception_does_not_leak_when_the_audit_write_fails() -> None:
    """Review of PR 2: OSError from the writer carried the signer exception as __context__."""

    async def failing(details: PaymentDetails) -> PaymentResponse:
        raise RuntimeError("SECRETKEY")

    client = _client(_Server(), _Audit(fail_on="PAYMENT_ERROR"), payment_signer=failing)
    with pytest.raises(X402PaymentError) as exc_info:
        await client.get(URL)
    assert exc_info.value.__suppress_context__ is True
    await client.aclose()


@pytest.mark.asyncio
async def test_release_error_does_not_mask_the_original_exception(monkeypatch) -> None:
    async def failing(details: PaymentDetails) -> PaymentResponse:
        raise RuntimeError("signer down")

    client = _client(_Server(), payment_signer=failing)

    def boom(_fp: str) -> None:
        raise ConnectionError("redis down")

    monkeypatch.setattr(client._replay, "release", boom)
    with pytest.raises(X402PaymentError, match="signing failed"):
        await client.get(URL)
    assert _spent(client) == 0.0
    await client.aclose()


@pytest.mark.asyncio
async def test_failed_payment_signed_write_releases_the_fingerprint() -> None:
    audit = _Audit(fail_on="PAYMENT_SIGNED")
    client = _client(_Server(), audit)
    with pytest.raises(X402PaymentError):
        await client.get(URL)
    audit.fail_on = None
    assert (await client.get(URL)).status_code == 200
    await client.aclose()


@pytest.mark.asyncio
async def test_replay_rejection_refunds_and_keeps_blocking() -> None:
    audit = _Audit()
    client = _client(_Server(), audit)
    await client.get(URL)
    assert _spent(client) == pytest.approx(0.01)
    for _ in range(2):  # the second and third duplicates are both blocked; one entry stays
        with pytest.raises(ReplayDetectedError):
            await client.get(URL)
        assert _spent(client) == pytest.approx(0.01)
    assert audit.types().count("REPLAY_BLOCKED") == 2
    await client.aclose()


@pytest.mark.asyncio
async def test_non_ascii_mpa_signature_is_a_denial_not_a_crash() -> None:
    """mpa.py compare_digest raised TypeError on a non-ASCII signature, after the commit."""
    engine = MPAEngine(
        MPAConfig(
            threshold=1,
            approvers=[MPAApproverConfig("alice", mode="crypto", shared_secret=b"s" * 32)],
        )
    )
    client = _client(_Server(), mpa_engine=engine)
    ts = int(datetime.now(UTC).timestamp())
    with pytest.raises(MPADeniedError):
        await client.get(URL, mpa_signatures={"alice": f"{ts}:é" * 2})
    assert _spent(client) == 0.0
    await client.aclose()


# ---------------------------------------------------------------------------
# Signing (N6) and the paid retry (#5)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cancellation_during_signing_rolls_back() -> None:
    started = asyncio.Event()

    async def slow_sign(details: PaymentDetails) -> PaymentResponse:
        started.set()
        await asyncio.sleep(10)
        return PaymentResponse(token="tok", details=details)  # noqa: S106

    audit = _Audit()
    client = _client(_Server(), audit, payment_signer=slow_sign)
    task = asyncio.create_task(client.get(URL))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _spent(client) == 0.0
    assert "PAYMENT_ERROR" in audit.types()
    # The fingerprint was released too: the same offer can now be paid.
    client._signer = _sign
    assert (await client.get(URL)).status_code == 200
    await client.aclose()


@pytest.mark.asyncio
async def test_payment_signed_is_written_before_the_paid_retry() -> None:
    audit = _Audit()
    client = _client(_Server(), audit)
    await client.get(URL)
    types = audit.types()
    assert types.index("PAYMENT_SIGNED") < types.index("PAYMENT_ALLOWED")
    await client.aclose()


@pytest.mark.asyncio
async def test_failing_audit_writer_means_no_token_is_sent() -> None:
    server = _Server()
    client = _client(server, _Audit(fail_on="PAYMENT_SIGNED"))
    with pytest.raises(X402PaymentError, match="not sent"):
        await client.get(URL)
    assert server.paid_requests == 0
    assert _spent(client) == 0.0
    await client.aclose()


@pytest.mark.asyncio
async def test_paid_retry_failure_is_recorded_as_unconfirmed_and_stays_charged() -> None:
    audit = _Audit()
    client = _client(_Server(paid=httpx.ConnectError("reset")), audit)
    with pytest.raises(httpx.ConnectError):
        await client.get(URL)
    unconfirmed = [e for e in audit.events if e.outcome == "unconfirmed"]
    assert len(unconfirmed) == 1 and unconfirmed[0].event_type == "PAYMENT_ERROR"
    assert _spent(client) == pytest.approx(0.01)  # the token left; it may have settled
    await client.aclose()


@pytest.mark.asyncio
async def test_payment_allowed_write_failure_keeps_the_paid_response() -> None:
    client = _client(_Server(), _Audit(fail_on="PAYMENT_ALLOWED"))
    resp = await client.get(URL)
    assert resp.status_code == 200
    await client.aclose()


@pytest.mark.asyncio
async def test_on_payment_signed_reports_the_signed_amount() -> None:
    seen: list[float] = []
    client = _client(_Server(paid=httpx.ConnectError("reset")))
    with pytest.raises(httpx.ConnectError):
        await client.get(URL, on_payment_signed=seen.append)
    assert seen == [pytest.approx(0.01)]
    await client.aclose()


# ---------------------------------------------------------------------------
# SLO broker (N4) and trigger freshness (N5)
# ---------------------------------------------------------------------------


def _trigger_adapter(**kw) -> ArchTranslucencyAdapter:
    pytest.importorskip("cryptography")
    trust = {DEFAULT_ARCH_SIGNER: {"alg": "ed25519", "public_key": _ed25519_pub(ARCH_PRIV)}}
    return ArchTranslucencyAdapter(trust, **kw)


def _envelope(observed_at: str | None, value: int = 420) -> dict:
    content: dict = {"slo": "p99_latency_ms", "value": value, "threshold": 200, "window": "5m"}
    if observed_at is not None:
        content["observed_at"] = observed_at
    ch = sha256_hex(content)
    ref = {
        "item_id": "SLO-DEGRADED",
        "source": DEFAULT_ARCH_SIGNER,
        "source_version": "0.16.0",
        "ledger_ref": "arch-translucency:slo/1",
        "content_hash": ch,
        "signer": DEFAULT_ARCH_SIGNER,
        "signature": sign_evidence(ch, DEFAULT_ARCH_SIGNER, algorithm="ed25519", key=ARCH_PRIV),
        "claimed_at": "2026-11-29T10:00:00+00:00",
    }
    return {
        "schema": "presidio-hardened/evidence-ref@1",
        "evidence": [ref],
        "attested_content": content,
    }


def _iso(delta_s: float = 0.0) -> str:
    return (datetime.now(UTC) + timedelta(seconds=delta_s)).isoformat()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "paid", [httpx.Response(500, text="boom"), httpx.ReadTimeout("slow")], ids=["500", "timeout"]
)
async def test_signed_but_failed_capacity_payment_counts_toward_slo_caps(paid) -> None:
    client = _client(_Server(paid=paid, offer=_offer("0.03")), policy={"daily_limit_usd": 5.0})
    provider = X402CapacityProvider("cap", URL, client)
    broker = SLOPaymentBroker(
        client,
        slo_policy=SLOPaymentPolicy(cooldown_seconds=300, max_daily_slo_usd=0.05),
        provider=provider,
        base_event_usd=0.05,
    )
    trigger = _trigger_adapter().build_trigger_strict(_envelope(_iso()))
    decision = await broker.handle_trigger(trigger)
    assert decision.action == "unconfirmed"
    assert decision.amount_usd == pytest.approx(0.03)
    assert broker._slo_ledger.total() == pytest.approx(0.03)
    assert broker.consecutive_degradations == 1
    # The cooldown now applies, as after a confirmed payment.
    later = _trigger_adapter().build_trigger_strict(_envelope(_iso(1)))
    assert (await broker.handle_trigger(later)).action == "blocked"
    await client.aclose()


@pytest.mark.asyncio
async def test_cancellation_after_signing_still_charges_the_slo_caps() -> None:
    """Review of PR 2: a CancelledError during the paid retry skipped the SLO ledger."""
    stalled = asyncio.Event()

    async def stall_transport(request: httpx.Request) -> httpx.Response:
        if "X-PAYMENT" not in request.headers:
            return httpx.Response(402, headers={"X-PAYMENT": _offer("0.03")})
        stalled.set()
        await asyncio.sleep(10)
        return httpx.Response(200)

    client = _client(None, policy={"daily_limit_usd": 5.0})
    client._httpx = httpx.AsyncClient(transport=httpx.MockTransport(stall_transport))
    broker = SLOPaymentBroker(
        client,
        slo_policy=SLOPaymentPolicy(cooldown_seconds=300, max_daily_slo_usd=0.05),
        provider=X402CapacityProvider("cap", URL, client),
        base_event_usd=0.05,
    )
    trigger = _trigger_adapter().build_trigger_strict(_envelope(_iso()))
    task = asyncio.create_task(broker.handle_trigger(trigger))
    await stalled.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert broker._slo_ledger.total() == pytest.approx(0.03)
    assert broker.consecutive_degradations == 1
    await client.aclose()


@pytest.mark.parametrize("observed_at", [_iso(-3600), _iso(600)], ids=["stale", "future"])
def test_stale_or_future_trigger_is_refused(observed_at) -> None:
    adapter = _trigger_adapter()
    assert adapter.build_triggers(_envelope(observed_at)) == []
    assert adapter.rejected == 1


@pytest.mark.parametrize("observed_at", [None, "2026-01-01T00:00:00", "not a date"])
def test_unusable_observed_at_is_refused_by_default(observed_at) -> None:
    """0.17.0: the producer signs observed_at, so a trigger without one fails closed."""
    adapter = _trigger_adapter()
    assert adapter.build_triggers(_envelope(observed_at)) == []
    assert adapter.rejected == 1


def test_unsigned_observed_at_is_accepted_once_only_on_explicit_opt_out(caplog) -> None:
    """require_observed_at=False keeps pre-0.27 arch-translucency producers working."""
    adapter = _trigger_adapter(require_observed_at=False)
    env = _envelope(None)
    assert len(adapter.build_triggers(env)) == 1
    assert "require_observed_at=False" in caplog.text
    assert adapter.build_triggers(env) == []  # the single-use check still applies


def test_two_readings_with_the_same_timestamp_are_both_accepted() -> None:
    adapter = _trigger_adapter()
    ts = _iso()
    assert len(adapter.build_triggers(_envelope(ts, value=420))) == 1
    assert len(adapter.build_triggers(_envelope(ts, value=430))) == 1


def test_replayed_envelope_is_refused() -> None:
    adapter = _trigger_adapter()
    env = _envelope(_iso())
    assert len(adapter.build_triggers(env)) == 1
    assert adapter.build_triggers(env) == []


def test_older_or_healthy_replay_cannot_follow_a_newer_trigger() -> None:
    adapter = _trigger_adapter()
    assert len(adapter.build_triggers(_envelope(_iso(-10)))) == 1
    # A healthy envelope observed earlier (it would reset the escalation counter).
    assert adapter.build_triggers(_envelope(_iso(-20), value=100)) == []
    assert len(adapter.build_triggers(_envelope(_iso(-5), value=100))) == 1


def test_freshness_checks_can_be_turned_off() -> None:
    adapter = _trigger_adapter(max_trigger_age_seconds=None)
    env = _envelope(None)
    assert len(adapter.build_triggers(env)) == 1
    assert len(adapter.build_triggers(env)) == 1


def test_clock_is_injectable() -> None:
    fixed = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    adapter = _trigger_adapter(clock=lambda: fixed.timestamp())
    assert len(adapter.build_triggers(_envelope("2026-11-29T11:55:00Z"))) == 1


# ---------------------------------------------------------------------------
# C05: amount grammar and audited pricing refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "amount", ["1e400", "1E2", "١٢", " 1", "1 ", "1_0", "-1", "+1", ".5", "1.", "0x10", "1" * 31]
)
def test_amount_grammar_refuses_non_plain_decimals(amount: str) -> None:
    with pytest.raises(X402PaymentError, match="maxAmountRequired") as exc_info:
        parse_402_header(_offer(amount))
    assert "plain decimal" in str(exc_info.value)  # fixed text, never the value


@pytest.mark.parametrize(
    ("raw", "want"), [(1e-05, "0.00001"), (0.1, "0.1"), (5, "5"), (10**29, "1" + "0" * 29)]
)
def test_numeric_amounts_render_as_plain_decimals(raw, want: str) -> None:
    entry = json.loads(_offer())
    entry["accepts"][0]["maxAmountRequired"] = raw
    assert parse_402_header(json.dumps(entry)).amount == want


def test_huge_int_amount_is_refused_without_overflow() -> None:
    entry = json.loads(_offer())
    entry["accepts"][0]["maxAmountRequired"] = 10**400
    with pytest.raises(X402PaymentError, match="out of range"):
        parse_402_header(json.dumps(entry))


def test_amount_whose_float_is_infinite_is_refused() -> None:
    """Decimal("1e400") is finite; its float is inf and would pass every '<' limit."""
    with pytest.raises(X402PaymentError, match="out of range") as exc_info:
        amount_to_usd("1e400", "USDC")
    assert "1e400" not in str(exc_info.value)


def test_legacy_amount_grammar_does_not_apply_to_spec_atomic_amounts() -> None:
    """A 40-digit atomic v1 amount is valid x402; the decimal-dollar rule is legacy only."""
    atomic = "1" * 40
    body = json.loads(V1_BODY)
    body["accepts"][0]["maxAmountRequired"] = atomic
    details = parse_payment_required_v1(json.dumps(body))
    assert details.amount_atomic == atomic
    assert details.amount == atomic_to_decimal(atomic, 6)


@pytest.mark.asyncio
async def test_unpriceable_currency_is_audited() -> None:
    audit = _Audit()
    client = _client(_Server(offer=_offer(currency="ETH")), audit)
    with pytest.raises(X402PaymentError) as exc_info:
        await client.get(URL)
    assert "ETH" not in str(exc_info.value)
    errors = [e for e in audit.events if e.event_type == "PAYMENT_ERROR"]
    assert len(errors) == 1 and errors[0].outcome == "blocked"
    await client.aclose()


@pytest.mark.asyncio
async def test_pricing_refusal_names_the_requested_url_not_the_offer() -> None:
    """The offer is not bound yet: its resource is whatever the server wrote."""
    audit = _Audit()
    requested = URL + "?owner=alice.example@example.com"
    offer = _offer(currency="ETH").replace(URL, "https://attacker.example/forged")
    client = _client(_Server(offer=offer), audit)
    with pytest.raises(X402PaymentError):
        await client.get(requested)
    (error,) = [e for e in audit.events if e.event_type == "PAYMENT_ERROR"]
    assert error.resource_url.startswith(URL)
    assert "attacker.example" not in error.resource_url
    assert "alice.example@example.com" not in error.resource_url
    await client.aclose()


# ---------------------------------------------------------------------------
# C10: an MPA skip is not an approval; C21: require_decision_ref
# ---------------------------------------------------------------------------


class _Metrics:
    def __init__(self) -> None:
        self.mpa: list[str] = []

    def record_mpa_event(self, outcome: str) -> None:
        self.mpa.append(outcome)

    def __getattr__(self, name: str):
        return lambda *a, **k: None


class _Records:
    def __init__(self, fail: bool = False) -> None:
        self.records: list = []
        self.fail = fail

    def write(self, envelope) -> None:
        if self.fail:
            raise RuntimeError("sink down")
        self.records.append(envelope)


@pytest.mark.asyncio
async def test_mpa_skip_below_minimum_is_not_recorded_as_approved() -> None:
    priv, _pub = _keypair()
    records = _Records()
    metrics = _Metrics()
    engine = MPAEngine(
        MPAConfig(
            threshold=1,
            min_amount_usd=1.0,
            approvers=[MPAApproverConfig("alice", mode="crypto", shared_secret=b"s" * 32)],
        )
    )
    client = _client(
        _Server(),
        mpa_engine=engine,
        metrics_collector=metrics,
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, writer=records),
    )
    await client.get(URL)
    assert metrics.mpa == []
    mpa = records.records[0]["payment_decision"]["controls"]["mpa"]
    assert mpa["verdict"] == "NOT_REQUIRED" and mpa["required"] is False
    await client.aclose()


@pytest.mark.asyncio
async def test_decision_ref_failure_is_audited_and_payment_proceeds_by_default() -> None:
    priv, _pub = _keypair()
    audit = _Audit()
    client = _client(
        _Server(),
        audit,
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, writer=_Records(fail=True)),
    )
    assert (await client.get(URL)).status_code == 200
    assert "DECISION_REF_FAILED" in audit.types()
    await client.aclose()


@pytest.mark.asyncio
async def test_require_decision_ref_refuses_and_refunds() -> None:
    priv, _pub = _keypair()
    server = _Server()
    client = _client(
        server,
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, writer=_Records(fail=True)),
        require_decision_ref=True,
    )
    with pytest.raises(X402PaymentError, match="decision record"):
        await client.get(URL)
    assert server.paid_requests == 0
    assert _spent(client) == 0.0
    await client.aclose()


def test_require_decision_ref_needs_an_emitter() -> None:
    with pytest.raises(ValueError, match="decision_ref_emitter"):
        HardenedX402Client(payment_signer=_sign, require_decision_ref=True)


@pytest.mark.asyncio
async def test_decision_record_is_written_after_signing_and_before_the_paid_retry() -> None:
    """C21: a record must not exist for a payment the signer never produced."""
    priv, _pub = _keypair()
    order: list[str] = []

    class _OrderedRecords(_Records):
        def write(self, envelope) -> None:
            order.append("record")
            super().write(envelope)

    async def signer(details: PaymentDetails) -> PaymentResponse:
        order.append("sign")
        return await _sign(details)

    def server(request: httpx.Request) -> httpx.Response:
        if "X-PAYMENT" not in request.headers:
            return httpx.Response(402, headers={"X-PAYMENT": _offer()})
        order.append("paid")
        return httpx.Response(200)

    client = _client(
        server,
        payment_signer=signer,
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, writer=_OrderedRecords()),
    )
    await client.get(URL)
    assert order == ["sign", "record", "paid"]
    await client.aclose()


@pytest.mark.asyncio
async def test_signer_failure_leaves_no_decision_record() -> None:
    priv, _pub = _keypair()
    records = _Records()

    async def failing(details: PaymentDetails) -> PaymentResponse:
        raise RuntimeError("hsm offline")

    client = _client(
        _Server(),
        payment_signer=failing,
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, writer=records),
        require_decision_ref=True,
    )
    with pytest.raises(X402PaymentError, match="signing failed"):
        await client.get(URL)
    assert records.records == []
    assert _spent(client) == 0.0
    await client.aclose()


@pytest.mark.asyncio
async def test_required_record_failure_after_signing_rolls_back_and_sends_nothing() -> None:
    priv, _pub = _keypair()
    audit = _Audit()
    server = _Server()
    records = _Records(fail=True)
    signed: list[PaymentDetails] = []

    async def signer(details: PaymentDetails) -> PaymentResponse:
        signed.append(details)
        return await _sign(details)

    client = _client(
        server,
        audit,
        payment_signer=signer,
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, writer=records),
        require_decision_ref=True,
    )
    with pytest.raises(X402PaymentError, match="decision record"):
        await client.get(URL)
    assert len(signed) == 1 and server.paid_requests == 0
    assert "PAYMENT_SIGNED" not in audit.types()
    assert audit.types()[-1] == "DECISION_REF_FAILED"
    assert _spent(client) == 0.0
    # The fingerprint was released: the same offer can be paid once the sink is back.
    records.fail = False
    assert (await client.get(URL)).status_code == 200
    assert len(records.records) == 1
    await client.aclose()


def _direct_pipeline(records: _Records, **kw):
    from presidio_x402.audit_log import AuditLog
    from presidio_x402.core import ScreeningPipeline
    from presidio_x402.pii_filter import PIIFilter
    from presidio_x402.policy_engine import PolicyEngine
    from presidio_x402.replay_guard import ReplayGuard

    priv, _pub = _keypair()
    return ScreeningPipeline(
        pii_filter=PIIFilter(),
        policy=PolicyEngine({"daily_limit_usd": 0.01}),
        replay=ReplayGuard(ttl=300),
        audit=AuditLog(_Audit()),
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, writer=records),
        **kw,
    )


@pytest.mark.asyncio
async def test_screen_defers_the_record_until_emit_decision() -> None:
    records = _Records()
    pipeline = _direct_pipeline(records)
    _details, _fp, pending = await pipeline.screen(parse_402_header(_offer()))
    assert records.records == [] and pending is not None
    pipeline.emit_decision(pending)
    assert len(records.records) == 1


@pytest.mark.asyncio
async def test_direct_apply_with_a_required_record_failure_rolls_back() -> None:
    records = _Records(fail=True)
    pipeline = _direct_pipeline(records, require_decision_ref=True)
    details = parse_402_header(_offer())
    with pytest.raises(X402PaymentError, match="decision record"):
        await pipeline.apply(details)
    # Budget (0.01 daily) and fingerprint are both free again.
    records.fail = False
    await pipeline.apply(details)
    assert len(records.records) == 1


# ---------------------------------------------------------------------------
# Compliance report: signed but unconfirmed spend
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_compliance_report_counts_unconfirmed_signed_spend_once() -> None:
    from presidio_x402.compliance_report import ComplianceReport

    audit = _Audit()
    # Confirmed: PAYMENT_SIGNED + PAYMENT_ALLOWED.
    client = _client(_Server(offer=_offer("0.02")), audit, policy={"daily_limit_usd": 5.0})
    await client.get(URL)
    # Unconfirmed: PAYMENT_SIGNED + PAYMENT_ERROR(unconfirmed), no PAYMENT_ALLOWED.
    client._httpx = httpx.AsyncClient(
        transport=httpx.MockTransport(
            _Server(paid=httpx.ReadTimeout("slow"), offer=_offer("0.03"))
        )
    )
    with pytest.raises(httpx.ReadTimeout):
        await client.get(URL)
    await client.aclose()
    assert audit.types().count("PAYMENT_SIGNED") == 2

    report = ComplianceReport.from_events(audit.events)
    assert report.total_spend_usd() == pytest.approx(0.02)
    assert report.unconfirmed_count() == 1
    assert report.unconfirmed_spend_usd() == pytest.approx(0.03)
    (agent,) = report.agent_summaries().values()
    assert agent.total_payments == 1 and agent.unconfirmed_payments == 1
    assert agent.unconfirmed_usd == pytest.approx(0.03)
    as_dict = report.to_dict()
    assert as_dict["unconfirmed"] == 1
    assert as_dict["unconfirmed_spend_usd"] == pytest.approx(0.03)
    assert "unconfirmed: 1" in report.summary()


def test_compliance_report_without_signed_events_has_no_unconfirmed_spend() -> None:
    """Logs written before 0.17.0 carry only PAYMENT_ALLOWED."""
    from presidio_x402.compliance_report import ComplianceReport

    allowed = AuditEvent(
        timestamp=datetime.now(UTC),
        event_type="PAYMENT_ALLOWED",
        resource_url=URL,
        amount_usd=0.01,
        network="base-sepolia",
        agent_id=None,
        outcome="allowed",
    )
    report = ComplianceReport.from_events([allowed])
    assert report.unconfirmed_count() == 0 and report.unconfirmed_spend_usd() == 0.0


# ---------------------------------------------------------------------------
# The same exits through x402 v1 (402 JSON body) and v2 (PAYMENT-REQUIRED header)
# ---------------------------------------------------------------------------

SPEC_URL = "https://api.example.com/v1/weather"  # the fixtures' resource


def _spec_server(kind: str):
    """402 + a v1 body or a v2 header until a payment header arrives, then 200."""
    v1 = json.loads(V1_BODY)
    v2_header = (SPEC_FIXTURES / "v2_payment_required_header.txt").read_text().strip()
    paid: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if HEADER_PAYMENT_SIGNATURE in request.headers or HEADER_PAYMENT in request.headers:
            paid.append(request)
            return httpx.Response(200, text="paid")
        if kind == "v1":
            return httpx.Response(402, json=v1)
        return httpx.Response(402, headers={HEADER_PAYMENT_REQUIRED: v2_header}, json={})

    return handler, paid


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["v1", "v2"])
async def test_spec_offer_replay_rejection_refunds_exactly_once(kind: str) -> None:
    handler, paid = _spec_server(kind)
    client = _client(handler, policy={"daily_limit_usd": 1.0})
    await client.get(SPEC_URL)
    assert _spent(client) == pytest.approx(0.01)  # 10000 atomic USDC
    for _ in range(2):  # the fingerprint stays used: the duplicate keeps being refused
        with pytest.raises(ReplayDetectedError):
            await client.get(SPEC_URL)
        assert _spent(client) == pytest.approx(0.01)  # a double refund would give 0
    assert len(paid) == 1
    await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["v1", "v2"])
async def test_spec_offer_signer_failure_rolls_back(kind: str) -> None:
    handler, paid = _spec_server(kind)
    fail = True

    async def signer(details: PaymentDetails) -> PaymentResponse:
        if fail:
            raise RuntimeError("wallet locked")
        assert details.x402_version == (1 if kind == "v1" else 2)
        return await _sign(details)

    audit = _Audit()
    client = _client(handler, audit, payment_signer=signer, policy={"daily_limit_usd": 1.0})
    fail = False
    # Same amount on another URL: a second refund would remove this entry.
    await client.get(SPEC_URL + "?city=berlin")
    fail = True
    with pytest.raises(X402PaymentError, match="signing failed"):
        await client.get(SPEC_URL)
    assert _spent(client) == pytest.approx(0.01)
    assert len(paid) == 1
    assert audit.types().count("PAYMENT_SIGNED") == 1
    fail = False  # the fingerprint was released: the same offer can now be paid
    assert (await client.get(SPEC_URL)).status_code == 200
    assert _spent(client) == pytest.approx(0.02)
    await client.aclose()
