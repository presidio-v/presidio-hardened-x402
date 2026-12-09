# Quickstart: Coinbase CDP wallet + presidio-hardened-x402

Embed the screening pipeline in front of a CDP-managed wallet so every x402 micropayment is PII-screened, policy-limited, replay-protected, and audited **before** the CDP signer is invoked.

## Install

```bash
pip install "presidio-hardened-x402>=0.5,<0.6" cdp-sdk
```

## Wire the CDP signer

The library never touches your keys — it calls your `PaymentSigner` with already-screened `PaymentDetails`. Adapt the token construction to the x402 facilitator you use; the screening behaviour is identical regardless.

```python
from presidio_x402 import HardenedX402Client, FileAuditWriter
from presidio_x402._types import PaymentDetails, PaymentResponse

# --- your CDP wallet setup (see CDP docs for auth) ---
from cdp import CdpClient  # CDP SDK

cdp = CdpClient()  # reads CDP_API_KEY_ID / CDP_API_KEY_SECRET / CDP_WALLET_SECRET
account = await cdp.evm.get_or_create_account(name="agent-payments")

async def cdp_signer(details: PaymentDetails) -> PaymentResponse:
    """Sign the (already screened/redacted) payment with the CDP account.

    `details` has passed all four controls: PII is redacted, the spend is
    within policy, the fingerprint is fresh. The client does not build the
    x402 PaymentPayload; this function does.
    """
    signature = await account.sign_typed_data(
        # EIP-3009 transferWithAuthorization typed data for the `exact` scheme,
        # built from details.pay_to, details.amount_atomic (atomic units, not
        # details.amount), details.asset, details.network,
        # details.deadline_seconds and details.extra (token name/version)
        ...
    )
    # The token is the header value: base64 JSON of the x402 PaymentPayload.
    # v2 (details.x402_version == 2): {"x402Version": 2, "accepted": {...the
    # requirement being paid...}, "payload": {"signature": ..., "authorization": ...}}
    # v1: {"x402Version": 1, "scheme": ..., "network": ..., "payload": {...}}
    token = build_payment_payload(details, signature)  # your helper
    return PaymentResponse(token=token, details=details)

client = HardenedX402Client(
    payment_signer=cdp_signer,
    policy={"max_per_call_usd": 0.10, "daily_limit_usd": 5.0},
    pii_action="redact",
    trusted_wallets={"https://api.example.com": {"0xKnownVendorWallet..."}},
    audit_writer=FileAuditWriter("audit/payments.jsonl"),
    agent_id="agent-payments",
)

response = await client.get("https://api.example.com/paid-resource")
```

## What the embed gives you

The 402 → screen → sign → retry loop is handled: the offer is read from an x402 v2 `PAYMENT-REQUIRED` header or an x402 v1 body, and your token is sent back in `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1). Building the payload is the signer's part. A payment that fails any control raises (`PIIBlockedError`, `PolicyViolationError`, `ReplayDetectedError`, `X402PaymentError`) before `cdp_signer` runs — fail-closed, with the attempt in the audit log. A CDP outage mid-signing rolls back the budget and replay slot automatically.

## Production checklist

- Set `PRESIDIO_X402_CHAIN_KEY` and `PRESIDIO_X402_FINGERPRINT_KEY` (32-byte hex) — required for cross-restart audit-chain integrity and cross-replica replay detection.
- Pin `>=0.5,<0.6` and run `python -m presidio_x402.conformance` in your CI (see [SEMVER.md](../../SEMVER.md)).
- Use `trusted_wallets` for every origin you pay regularly — it defeats pay-to substitution by a compromised server.
