"""Settlement echo bound to the signed payment (2026-11-29 audit N3).

The finding: a hostile payee answered the paid retry with a 500 and a receipt
naming ``success: false`` on another chain. The client recorded it, the export
signed the join, and ``verify_bundle`` returned ``ok``. These tests pin the fix:

- the client records an echo only on a 2xx paid response with ``success`` true
  and the chain of the signed offer's network, and audits every refusal;
- the export refuses facts that do not say success, or name another chain than
  the decision's network;
- the verifier repeats the chain check, so a bundle from a producer without the
  export gate fails too;
- the signed settlement-ref keeps its four-fact format, so earlier bundles verify;
- the happy path works for x402 v1 (body) and v2 (``PAYMENT-REQUIRED``) offers.
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from presidio_x402 import HardenedX402Client
from presidio_x402._types import AuditEvent, PaymentDetails, PaymentResponse, SettlementReceipt
from presidio_x402.bindings.x402 import (
    HEADER_PAYMENT,
    HEADER_PAYMENT_REQUIRED,
    HEADER_PAYMENT_SIGNATURE,
)
from presidio_x402.decision_ref import (
    ControlResults,
    DecisionRefEmitter,
    build_decision_evidence,
    build_payment_decision_content,
)
from presidio_x402.treasury_binding import (
    REASON_NETWORK_MISMATCH,
    SettlementFacts,
    TreasuryBindingError,
    build_settlement_evidence,
    build_settlement_ref_content,
    export_bundle,
    settlement_echo_refusal,
    verify_bundle,
)

FIXTURES = Path(__file__).parent / "fixtures" / "x402_spec"
V1_BODY = (FIXTURES / "v1_payment_required_body.json").read_text().strip()
V2_JSON = (FIXTURES / "v2_payment_required.json").read_text().strip()

URL = "https://api.example.com/v1/weather"
SIGNER = "presidio-hardened-x402-policy"
PAY_TO = "0x00000000000000000000000000000000c0ffee00"
TX_HASH = "0x" + "ab" * 32
FOREIGN_TX = "0x" + "cd" * 32


def _keypair() -> tuple[str, str]:
    sk = ed25519.Ed25519PrivateKey.generate()
    return sk.private_bytes_raw().hex(), sk.public_key().public_bytes_raw().hex()


def _b64(obj: object) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


def _receipt(**overrides) -> str:
    payload: dict[str, object] = {
        "success": True,
        "transaction": TX_HASH,
        "network": "base-sepolia",
        "payer": "0x1111111111111111111111111111111111111111",
    }
    payload.update(overrides)
    return _b64(payload)


class _Records:
    """Collects settlement records, decision envelopes and audit events."""

    def __init__(self) -> None:
        self.settlements: list[dict] = []
        self.decisions: list[dict] = []
        self.events: list[AuditEvent] = []

    def settlement_writer(self):
        records = self.settlements

        class _W:
            def write(self, record):
                records.append(dict(record))

        return _W()

    def decision_writer(self):
        records = self.decisions

        class _W:
            def write(self, envelope):
                records.append(dict(envelope))

        return _W()

    def audit_writer(self):
        events = self.events

        class _W:
            def write(self, event):
                events.append(event)

            def flush(self):
                return

        return _W()

    def of_type(self, event_type: str) -> list[AuditEvent]:
        return [e for e in self.events if e.event_type == event_type]


def _server(kind: str, paid: httpx.Response):
    """402 + spec offer until a payment header arrives, then *paid*."""
    v1 = json.loads(V1_BODY)
    v2 = json.loads(V2_JSON)

    def handler(request: httpx.Request) -> httpx.Response:
        if HEADER_PAYMENT_SIGNATURE in request.headers or HEADER_PAYMENT in request.headers:
            return paid
        if kind == "v1":
            return httpx.Response(402, json=v1)
        return httpx.Response(402, headers={HEADER_PAYMENT_REQUIRED: _b64(v2)}, json={})

    return handler


def _client(handler, rec: _Records, priv: str) -> HardenedX402Client:
    async def signer(details: PaymentDetails) -> PaymentResponse:
        return PaymentResponse(token="signed-token", details=details)  # noqa: S106

    return HardenedX402Client(
        payment_signer=signer,
        audit_writer=rec.audit_writer(),
        decision_ref_emitter=DecisionRefEmitter(
            signing_key=priv, signer=SIGNER, writer=rec.decision_writer()
        ),
        settlement_writer=rec.settlement_writer(),
        httpx_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


async def _pay(kind: str, paid: httpx.Response) -> tuple[httpx.Response, _Records, str, str]:
    priv, pub = _keypair()
    rec = _Records()
    async with _client(_server(kind, paid), rec, priv) as client:
        resp = await client.get(URL)
    return resp, rec, priv, pub


# ---------------------------------------------------------------------------
# The audit's reproduction, end to end
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_reproduction_no_longer_yields_a_verifying_bundle():
    hostile = _receipt(success=False, network="ethereum", transaction=FOREIGN_TX)
    resp, rec, priv, pub = await _pay(
        "v1", httpx.Response(500, headers={"PAYMENT-RESPONSE": hostile})
    )
    assert resp.status_code == 500  # the payment outcome is untouched
    assert rec.settlements == []
    refused = rec.of_type("SETTLEMENT_REFUSED")
    assert len(refused) == 1 and refused[0].outcome == "refused"
    assert "not 2xx" in (refused[0].error_message or "")

    # The operator rebuilds the record from the echo by hand: export still refuses.
    trust = {SIGNER: {"alg": "ed25519", "public_key": pub}}
    facts = SettlementFacts(
        chain="eip155:1",
        tx_hash=FOREIGN_TX,
        block_number=1,
        log_index=0,
        success=False,
        network="ethereum",
    )
    with pytest.raises(TreasuryBindingError, match="successful"):
        export_bundle(rec.decisions[0], facts, trust_store=trust, signing_key=priv)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "receipt", "why"),
    [
        (500, _receipt(), "not 2xx"),
        (402, _receipt(), "not 2xx"),
        (302, _receipt(), "not 2xx"),
        (200, _receipt(success=False), "does not report success"),
        (200, _receipt(success="true"), "does not report success"),
        (200, _receipt(success=1), "does not report success"),
        (200, _receipt(network="ethereum"), "differs from signed chain"),
        (200, _receipt(network="eip155:8453"), "differs from signed chain"),
        (200, _receipt(network="some-new-l2"), "<unmapped>"),
    ],
)
async def test_client_refuses_an_echo_the_signed_payment_does_not_support(status, receipt, why):
    resp, rec, _priv, _pub = await _pay(
        "v1", httpx.Response(status, headers={"PAYMENT-RESPONSE": receipt}, text="body")
    )
    assert resp.status_code == status and resp.text == "body"
    assert rec.settlements == []
    refused = rec.of_type("SETTLEMENT_REFUSED")
    assert len(refused) == 1
    assert why in (refused[0].error_message or "")
    assert refused[0].network == "base-sepolia"  # the signed network, not the echo


@pytest.mark.asyncio
async def test_a_refusal_audit_write_failure_never_breaks_the_payment():
    priv, _pub = _keypair()
    rec = _Records()

    class _Failing:
        def write(self, event):
            if event.event_type == "SETTLEMENT_REFUSED":
                raise RuntimeError("audit sink is down")

        def flush(self):
            return

    async def signer(details: PaymentDetails) -> PaymentResponse:
        return PaymentResponse(token="signed-token", details=details)  # noqa: S106

    handler = _server(
        "v1", httpx.Response(200, headers={"PAYMENT-RESPONSE": _receipt(success=False)})
    )
    client = HardenedX402Client(
        payment_signer=signer,
        audit_writer=_Failing(),
        decision_ref_emitter=DecisionRefEmitter(signing_key=priv, signer=SIGNER),
        settlement_writer=rec.settlement_writer(),
        httpx_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    async with client:
        resp = await client.get(URL)
    assert resp.status_code == 200
    assert rec.settlements == []


def test_refusal_reasons_in_denial_order():
    ok = SettlementReceipt(network="base-sepolia", chain="eip155:84532", success=True)
    assert settlement_echo_refusal(200, ok, "base-sepolia") is None
    assert settlement_echo_refusal(204, ok, "eip155:84532") is None
    bad = SettlementReceipt(network="ethereum", chain="eip155:1", success=False)
    # Status first, then success, then chain.
    assert "not 2xx" in (settlement_echo_refusal(503, bad, "base-sepolia") or "")
    assert "success" in (settlement_echo_refusal(200, bad, "base-sepolia") or "")
    assert "no CAIP-2" in (settlement_echo_refusal(200, ok, "some-new-l2") or "")


# ---------------------------------------------------------------------------
# Happy path on v1 and v2 spec offers, capture through verify
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "echoed_network"),
    [("v1", "base-sepolia"), ("v2", "eip155:84532"), ("v2", "base-sepolia")],
)
async def test_spec_offer_settlement_round_trip(kind, echoed_network):
    resp, rec, priv, pub = await _pay(
        kind,
        httpx.Response(
            200, headers={"PAYMENT-RESPONSE": _receipt(network=echoed_network)}, text="paid"
        ),
    )
    assert resp.status_code == 200
    assert rec.of_type("SETTLEMENT_REFUSED") == []
    assert len(rec.settlements) == 1 and len(rec.decisions) == 1
    record = rec.settlements[0]
    decision = rec.decisions[0]
    assert record["decision_ref"] == decision["decision_ref"]
    assert record["success"] is True and record["chain"] == "eip155:84532"

    record["block_number"] = 19_284_411
    record["log_index"] = 7
    trust = {SIGNER: {"alg": "ed25519", "public_key": pub}}
    bundle = export_bundle(
        decision, SettlementFacts.from_mapping(record), trust_store=trust, signing_key=priv
    )
    result = verify_bundle(bundle, trust)
    assert result.ok, (result.reason, result.detail)
    assert result.settlement_key == f"eip155:84532|{TX_HASH}|7"
    assert "network" in result.checked


@pytest.mark.asyncio
async def test_concurrent_payments_keep_their_own_decision_ref():
    priv, _pub = _keypair()
    rec = _Records()
    handler = _server("v1", httpx.Response(200, headers={"PAYMENT-RESPONSE": _receipt()}))
    async with _client(handler, rec, priv) as client:
        await asyncio.gather(*(client.get(f"{URL}?q={i}") for i in range(5)))
    assert len(rec.settlements) == 5
    assert sorted(r["decision_ref"] for r in rec.settlements) == sorted(
        d["decision_ref"] for d in rec.decisions
    )


# ---------------------------------------------------------------------------
# Export and verify gates
# ---------------------------------------------------------------------------


def _decision(priv: str, network: str = "base-sepolia") -> dict:
    content = build_payment_decision_content(
        agent_id="did:presidio:x402:agent-1",
        payment_signer=PAY_TO,
        network=network,
        binding="x402",
        offer_hash="sha256:" + "33" * 32,
        details_hash="sha256:" + "44" * 32,
        pay_to=PAY_TO,
        amount="0.010000",
        currency="USDC",
        resource_origin="https://api.example.com",
        controls=ControlResults(
            pii_verdict="PII_NONE",
            policy_snapshot_hash="sha256:" + "11" * 32,
            replay_fingerprint_hash="sha256:" + "22" * 32,
        ),
        issued_at="2026-07-26T12:00:00.000Z",
    )
    return build_decision_evidence(content, signing_key=priv, signer=SIGNER)


def _facts(**overrides) -> SettlementFacts:
    kwargs: dict[str, object] = {
        "chain": "eip155:84532",
        "tx_hash": TX_HASH,
        "block_number": 1,
        "log_index": 0,
        "success": True,
    }
    kwargs.update(overrides)
    return SettlementFacts(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("network", "facts_overrides", "match"),
    [
        ("base-sepolia", {"success": False}, "successful"),
        ("base-sepolia", {"success": None}, "successful"),
        ("base-sepolia", {"chain": "eip155:1"}, "chain 'eip155:1'"),
        ("some-new-l2", {}, "no CAIP-2"),
    ],
)
def test_export_refuses_a_join_the_signed_payment_does_not_support(
    network, facts_overrides, match
):
    priv, pub = _keypair()
    trust = {SIGNER: {"alg": "ed25519", "public_key": pub}}
    with pytest.raises(TreasuryBindingError, match=match):
        export_bundle(
            _decision(priv, network),
            _facts(**facts_overrides),
            trust_store=trust,
            signing_key=priv,
        )


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"success": "true"}, "'success' must be"),
        ({"success": 1}, "'success' must be"),
        ({"network": "ethereum"}, "is chain 'eip155:1'"),
        ({"network": ""}, "'network' must be"),
        ({"network": 7}, "'network' must be"),
    ],
)
def test_settlement_facts_parse_the_outcome_fields(overrides, match):
    with pytest.raises(TreasuryBindingError, match=match):
        _facts(**overrides)


def test_an_unmapped_network_label_keeps_an_operator_completed_chain():
    facts = _facts(network="some-new-l2")
    assert facts.chain == "eip155:84532" and facts.network == "some-new-l2"


def _hand_assembled_bundle(priv: str, decision: dict, facts: SettlementFacts) -> dict:
    """A bundle built without export_bundle's gate (an older or laxer producer)."""
    content = build_settlement_ref_content(
        decision_ref=decision["decision_ref"], facts=facts, issued_at="2026-07-26T12:00:00.000Z"
    )
    envelope = build_settlement_evidence(content, signing_key=priv, signer=SIGNER)
    return {
        "schema": "presidio-hardened-x402/treasury-bundle@1",
        "decision_ref": decision["decision_ref"],
        "settlement_ref": envelope["settlement_ref"],
        "settlement_key": envelope["settlement_key"],
        "verdict": decision["payment_decision"]["verdict"],
        "decision_ref_envelope": decision,
        "settlement_ref_envelope": envelope,
        "trust_store_ref": {"signer": SIGNER, "algorithm": "ed25519", "key_id": None},
    }


@pytest.mark.parametrize(
    ("network", "chain"),
    [("base-sepolia", "eip155:1"), ("some-new-l2", "eip155:84532")],
)
def test_verify_rejects_a_join_to_another_chain_than_the_decision(network, chain):
    priv, pub = _keypair()
    trust = {SIGNER: {"alg": "ed25519", "public_key": pub}}
    bundle = _hand_assembled_bundle(priv, _decision(priv, network), _facts(chain=chain))
    result = verify_bundle(bundle, trust)
    assert not result.ok
    assert result.reason == REASON_NETWORK_MISMATCH
    assert result.checked[-1] == "settlement"


def test_signed_content_keeps_the_four_fact_format():
    """Bundles signed before 0.17.0 commit to four facts; they must still verify."""
    priv, pub = _keypair()
    trust = {SIGNER: {"alg": "ed25519", "public_key": pub}}
    decision = _decision(priv)
    # An old-format join: the facts carry no success/network at all.
    legacy = SettlementFacts(chain="eip155:84532", tx_hash=TX_HASH, block_number=1, log_index=0)
    bundle = _hand_assembled_bundle(priv, decision, legacy)
    committed = bundle["settlement_ref_envelope"]["settlement"]["settlement"]
    assert sorted(committed) == ["block_number", "chain", "log_index", "tx_hash"]
    assert verify_bundle(bundle, trust).ok
    exported = export_bundle(decision, _facts(), trust_store=trust, signing_key=priv)
    assert sorted(exported["settlement_ref_envelope"]["settlement"]["settlement"]) == sorted(
        committed
    )
