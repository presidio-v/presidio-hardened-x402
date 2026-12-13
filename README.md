# presidio-hardened-x402

[![PyPI version](https://img.shields.io/pypi/v/presidio-hardened-x402.svg)](https://pypi.org/project/presidio-hardened-x402/)
[![Python](https://img.shields.io/pypi/pyversions/presidio-hardened-x402.svg)](https://pypi.org/project/presidio-hardened-x402/)
[![GitHub release](https://img.shields.io/github/v/release/presidio-v/presidio-hardened-x402.svg)](https://github.com/presidio-v/presidio-hardened-x402/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/presidio-v/presidio-hardened-x402/actions/workflows/ci.yml/badge.svg)](https://github.com/presidio-v/presidio-hardened-x402/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/presidio-v/presidio-hardened-x402/badge)](https://securityscorecards.dev/viewer/?uri=github.com/presidio-v/presidio-hardened-x402)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13675/badge)](https://www.bestpractices.dev/projects/13675)

> v0.17.0 — payment integrity: a rejected or cancelled payment refunds its spend exactly once, the payment is recorded before the token leaves the process, and settlements are recorded only for a paid, successful payment on the signed chain. Operator keys are canonical, wallet pins are keyed by CAIP-2 network, audit sinks require verified TLS, and the release workflow verifies the signed tag before building. **Breaking:** SLO triggers need a signed `observed_at` by default; operator keys that can never match, trust-store entries without `alg`, non-`true` MPA webhook votes and plaintext audit-sink endpoints are refused. See CHANGELOG.
>
> v0.16.0 — x402 v1 and v2 payment offers are read where the specification puts them (the v2 `PAYMENT-REQUIRED` header, the v1 JSON body) and paid under the matching header; spec amounts are atomic units and unknown assets are refused. The LangChain and CrewAI adapters bind model requests to approved destinations. **Breaking:** an adapter needs a bound (`allowed_origins=`, `client=` or a spending limit), and a client that screens locally in regex mode refuses entities regex cannot detect (`PERSON`, `LOCATION`, ...). See CHANGELOG.
>
> v0.15.1 — security patch: payment offers are bound to the requested URL, SLO caps bind the signed amount (`max_amount_usd=`), malformed offer fields fail closed, and the offer's token contract (`asset`) is checked before an offer is priced as USDC and is part of the replay fingerprint. See CHANGELOG.
>
> v0.14.2 — security patch: an email address that directly follows another through a local-part character (`a@b.cc+victim@example.com`) passed `PIIFilter` unredacted in 0.14.1 (GHSA-9pcv-26m2-4ch8, medium). An explicit scanner now returns exactly the original pattern's matches in linear time. **Upgrade from 0.14.1.**
>
> v0.14.1 — security patch: the `EMAIL_ADDRESS` pattern in `PIIFilter` is now linear on long runs without `@` (GHSA-g42v-7x68-5c4x, low). A 32 KB value took 2.5 s. The fix changed the matches for adjacent addresses; use 0.14.2. **Upgrade if you pass untrusted text of unbounded length to `PIIFilter`.**
>
> v0.14.0 — support policy: Python 3.11 is now the minimum (3.10 reached end of life in October 2026). This drops the 3.10-only `filelock` 4.1.0 resolution behind GHSA-v4x8-3wr5-3wq8. No API change; stay on 0.13.x if you still run 3.10.
>
> v0.13.0 — decision-record contract: a `NOT_EVALUATED` control verdict lets partial gates record checks they did not run instead of signing pass values, and `payment-decision@1` carries top-level hex `parents` so ADR-0002 provenance walks reach the payment node. Verifiers older than 0.13.0 reject `NOT_EVALUATED` records, so upgrade verifiers first.
>
> v0.12.2 — security patch: Unicode format characters no longer split PII past the filter. `alice\u202e@example.com` previously passed through unredacted because a BiDi override split the address; the normaliser now strips every category `Cf` character (BiDi embeddings, overrides and isolates; tag characters). **Upgrade from any earlier version.**
>
> v0.12.1 — security patch: HTML character references (`&#64;`, `&#x40;`, `&commat;`) no longer carry PII past the filter; they are decoded alongside percent-escapes in the same bounded, matching-only pass. Also raises the `urllib3` floor to 2.8.0 (CVE-2026-97687, CVE-2026-97688, CVE-2026-97689).
>
> v0.12.0 — pay-to pinning and a quote-drift limit: an opt-in `wallet_pinning="warn" | "block"` pins the first `pay_to` seen per origin and network and flags or blocks a later change of recipient before signing; `max_quote_increase_ratio` blocks a quote that climbs past the route's reference price, including a walk up in small steps. Also raises the `cryptography` (CVE-2026-69247) and `anyio` (CVE-2026-63374, CVE-2026-64847) floors.

Security middleware for the [x402 payment protocol](https://www.x402.org/).

Intercepts x402 payment requests **before the client signs a payment** to enforce:

- **PII screening** — Presidio-based detection of personal data (emails, names, SSNs, credit cards, etc.) in payment metadata: `pii_action="block"` refuses the payment, `"redact"` keeps the values out of the audit log, approval requests and telemetry. Screening does not change what the resource server receives in the request URL, and under x402 v1 it does not change what the facilitator receives; under v2 the way to keep descriptive fields from the facilitator is to omit the optional `resource` echo from the payment payload
- **Spending policy** — per-agent, per-endpoint, and per-time-window budget limits that block or throttle payments before execution
- **Replay detection** — HMAC-SHA256 fingerprinting of canonical payment fields to prevent duplicate and replayed payments; case-canonicalised on `pay_to` and `currency` *(v0.4.0)*
- **Audit logging** — HMAC-chained JSON-L audit trail for every payment attempt (including blocked ones)
- **Multi-party authorization** — n-of-m approval requirement for high-value payments, via webhook or HMAC-SHA256 cryptographic countersignature modes *(v0.3.0)*
- **Prometheus metrics** — structured telemetry for every security control activation *(v0.3.0)*
- **Remote screening** *(deprecated: the hosted service is being retired)* — opt-in `remote_screening=True` mode offloads PII analysis to the hosted [`screen.presidio-group.eu`](https://screen.presidio-group.eu) service via `ScreeningClient`; avoids the in-process spaCy dependency *(v0.4.0)*
- **Per-origin wallet allowlist** — per-origin `pay_to` allowlist blocks payments to attacker-controlled addresses when a DNS-poisoned 402 response substitutes the recipient (chain-06 mitigation) *(v0.4.0)*
- **Rail-agnostic core + binding layer** — the screening pipeline (`ScreeningPipeline`) is payment-protocol-independent; everything x402-specific lives in `bindings/x402`. Embed on a different rail by implementing `PaymentProtocolBinding` — the security guarantees travel with the core *(v0.5.0)*
- **OEM embed kit** — [semver/stability guarantees](SEMVER.md), partner-runnable conformance suite (`python -m presidio_x402.conformance`, 7 end-to-end checks, no network), and integration quickstarts for [Coinbase CDP](docs/quickstarts/coinbase-cdp.md), [LangChain](docs/quickstarts/langchain.md), and [CrewAI](docs/quickstarts/crewai.md) *(v0.5.0)*
- **Enterprise hardening** — per-tenant replay namespaces, remote audit sinks, signed evidence verification, OpenTelemetry spans, hot-reloadable policy, release provenance, and latency-SLO CI gates *(v0.6.0)*

Part of the [presidio-hardened-*](https://github.com/presidio-v) toolkit family.

---

## Installation

```bash
pip install presidio-hardened-x402
```

For full NLP-based PII detection (PERSON, ORG, location, etc.):

```bash
pip install "presidio-hardened-x402[nlp]"
python -m spacy download en_core_web_lg
```

`en_core_web_lg` is the model Presidio's default NLP engine loads, and the one
the published evaluation used. Installing `en_core_web_sm` instead leaves
`mode="nlp"` unable to start.

For production replay guard with cross-process deduplication:

```bash
pip install "presidio-hardened-x402[redis]"
```

For Prometheus metrics export:

```bash
pip install "presidio-hardened-x402[prometheus]"
```

For policy-as-code schema validation:

```bash
pip install "presidio-hardened-x402[schema]"
```

---

## Quick Start

### Before (bare x402 — no security controls)

```python
import httpx

async def pay_and_fetch(url: str, signer) -> httpx.Response:
    async with httpx.AsyncClient() as client:
        resp = await client.get(url)
        if resp.status_code == 402:
            payment_details = parse_402_header(resp.headers)
            # No PII check. No policy check. No replay check.
            payment_token = await signer.sign(payment_details)
            resp = await client.get(url, headers={"X-PAYMENT": payment_token})
        return resp
```

### After (presidio-hardened-x402)

```python
from presidio_x402 import HardenedX402Client

async def my_signer(details):
    # Your signing logic (eth-account, solders, CDP SDK, etc.). Return a
    # PaymentResponse whose token is the base64 x402 PaymentPayload for
    # details.x402_version -- see "x402 protocol support" below.
    ...

client = HardenedX402Client(
    payment_signer=my_signer,
    policy={
        "max_per_call_usd": 0.10,
        "daily_limit_usd": 5.0,
        "per_endpoint": {"https://api.example.com": 1.0},
    },
    pii_action="redact",          # redact | block | warn
    pii_entities=["EMAIL_ADDRESS", "US_SSN", "CREDIT_CARD"],  # names need pii_mode="nlp"
    replay_ttl=300,               # seconds
)

response = await client.get("https://api.example.com/resource")
```

What happens transparently:

1. Client sends `GET /resource` → server returns `402` with a payment offer (x402 v2 `PAYMENT-REQUIRED` header or x402 v1 JSON body)
2. **PIIFilter** scans resource URL, description, and reason fields; redacts any PII
3. **PolicyEngine** checks: amount ≤ per-call limit? daily spend within budget? endpoint limit OK?
4. **ReplayGuard** checks: have we paid this exact request within the TTL window?
5. **AuditLog** records the attempt (pass or block) as a tamper-evident JSON-L entry
6. If all checks pass, signer is called → payment header sent (`PAYMENT-SIGNATURE` for v2, `X-PAYMENT` for v1) → resource returned

### x402 protocol support

What the client does itself, and what it leaves to your signer:

| | Supported |
|---|---|
| Reading the offer | x402 v2 base64 `PaymentRequired` in the `PAYMENT-REQUIRED` header; x402 v1 `PaymentRequired` as the 402 JSON body (`"x402Version": 1`); and, for deployments built on earlier releases, a bare-JSON `X-PAYMENT` *response* header (legacy, not part of any x402 version). Precedence in that order. |
| Scheme | `exact` only. The first `exact` requirement that parses and can be priced is used. |
| Amounts | Spec offers carry atomic units (v1 `maxAmountRequired`, v2 `amount`). They are converted to USD only when `asset` is Circle's native USDC on the offer's network (6 decimals; Base, Base Sepolia, Ethereum, Sepolia, Polygon, Avalanche). Any other asset is refused, not guessed. The legacy header keeps its decimal-dollar reading (`"0.01"` is one cent). |
| PII screening | v1 per-requirement `resource` / `description`, v2 `resource.url` / `resource.description`, plus `extra`. |
| Building the `PaymentPayload` | **Not done by this library.** Your `payment_signer` returns the header value: the base64 JSON `PaymentPayload`. `PaymentDetails` gives it `x402_version`, `scheme`, `network`, `asset`, `amount_atomic`, `pay_to`, `deadline_seconds` (`maxTimeoutSeconds`) and `extra`. A v2 payload needs `x402Version: 2` and `accepted` set to the requirement being paid; a v1 payload has top-level `scheme` and `network`. |
| Paid retry | Token in `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1, legacy). Settlement echo read from `PAYMENT-RESPONSE`, `X-PAYMENT-RESPONSE` or `X-PAYMENT-RECEIPT`. |

This is not a drop-in replacement for the Coinbase x402 SDK client: the SDK's scheme clients build and sign the payload, while here that step is yours. Under `pii_action="redact"` a redacted `extra` echoed in a v2 `accepted` can make the server reject the payment; `"block"` avoids that.

---

## Configuration

### Policy

```python
from presidio_x402 import HardenedX402Client, PolicyConfig

policy = PolicyConfig(
    max_per_call_usd=0.05,         # block if maxAmountRequired > this
    daily_limit_usd=2.00,          # block if 24h aggregate spend would exceed this
    per_endpoint={
        "https://premium-api.io": 0.50,  # per-endpoint daily limit
    },
    max_quote_increase_ratio=0.5,  # block a quote > 1.5x the route's reference quote
    window_seconds=86400,          # time window for aggregate limits (default: 24h)
    agent_id="my-agent-v1",        # tag audit events with an agent identifier
)

client = HardenedX402Client(payment_signer=signer, policy=policy)
```

`per_endpoint` keys must be full `http://` or `https://` URL prefixes. They are
canonicalised once (lower-case scheme and host, IDNA host, default port and trailing
`/` dropped). Since 0.17.0 a key that could never match a request (a bare hostname
such as `"premium-api.io"`, no host, userinfo, a query or a fragment) raises
`ValueError` when the policy is loaded; before, such a cap was silently ignored.

### PII Filter

```python
# regex mode (default, zero-setup): catches structured PII
client = HardenedX402Client(
    payment_signer=signer,
    pii_mode="regex",
    pii_entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD"],
    pii_action="redact",
)

# nlp mode: full spaCy NER (requires: pip install presidio-hardened-x402[nlp])
client = HardenedX402Client(
    payment_signer=signer,
    pii_mode="nlp",
    pii_entities=["EMAIL_ADDRESS", "PERSON", "LOCATION", "US_SSN"],
    pii_action="block",     # raise PIIBlockedError instead of redacting
)
```

#### Known detection limits

The filter canonicalises input before matching, so PII survives NFKC forms,
zero-width characters, Cyrillic homoglyphs, non-ASCII hyphens, and — since the
current release — percent-encoding, including one level of double-encoding
(`%2540`). Encoded input is decoded for matching only; the string you get back
is still yours, so benign escapes are never rewritten.

Two bounds are deliberate rather than accidental, and worth knowing:

- **Percent-decoding stops after two rounds.** Triple-encoded PII
  (`%252540`) is not recovered. Decoding until stable would let a short hostile
  input amplify inside the filter, which is the worse trade for a control on the
  payment path.
- **`regex` mode detects structural PII only** — emails, SSNs, credit cards,
  phone numbers, IBANs, IP addresses. Names, organisations, and locations need
  `mode="nlp"`. Asking regex mode for one of them (e.g. `PERSON`) is an error when
  the client screens locally, and a warning with `remote_screening=True`.

Detection gaps are measured, not assumed: `experiments/surface_form_probe.py`
reports the current numbers, and the entity-level results are in
`experiments/results/`.

### Replay Guard

```python
# In-memory (default, single-process)
client = HardenedX402Client(payment_signer=signer, replay_ttl=300)

# Redis-backed (production, cross-process)
client = HardenedX402Client(
    payment_signer=signer,
    replay_ttl=300,
    redis_url="redis://localhost:6379/0",
)
```

### Audit Log

```python
import sys
from presidio_x402 import HardenedX402Client
from presidio_x402.audit_log import StreamAuditWriter

client = HardenedX402Client(
    payment_signer=signer,
    audit_writer=StreamAuditWriter(sys.stdout),   # write JSON-L to stdout
)
```

---

## Multi-Party Authorization (v0.3.0)

For high-value payments that require human or system oversight before execution:

```python
from presidio_x402 import HardenedX402Client
from presidio_x402.mpa import MPAConfig, MPAApproverConfig, MPAEngine

mpa = MPAEngine(MPAConfig(
    threshold=2,               # require 2 of 3 approvals
    min_amount_usd=1.00,       # only for payments ≥ $1.00
    timeout_seconds=30,
    approvers=[
        MPAApproverConfig("alice", mode="webhook",
                          webhook_url="https://approvals.internal/alice"),
        MPAApproverConfig("bob",   mode="webhook",
                          webhook_url="https://approvals.internal/bob"),
        MPAApproverConfig("charlie", mode="webhook",
                          webhook_url="https://approvals.internal/charlie"),
    ],
))

client = HardenedX402Client(payment_signer=signer, mpa_engine=mpa)
```

Approval endpoints receive a JSON POST with `request_id`, `resource_url`, `pay_to`, `amount`,
`currency`, `network`, `asset` (token contract) and `amount_usd`. An approval is a JSON object
whose `approved` member is the JSON boolean `true`: `{"approved": true}`. Every other response is
a denial, including `"approved": "true"`, `1`, a non-object body or a body that does not parse.
An optional string `reason` is recorded with the vote.
For machine-to-machine approvals, use `mode="crypto"` with HMAC-SHA256 countersignatures.
Each approver produces one with `build_countersignature(secret, details, amount_usd)`,
which returns `"<unix_ts>:<hmac_hex>"`; a bare hex digest is rejected, as is a
countersignature older than `max_signature_age_seconds` (default 300). Pass them via
`mpa_signatures={"alice": sig_a, "bob": sig_b}` in the request kwargs.

---

## Prometheus Metrics (v0.3.0)

```python
from presidio_x402 import HardenedX402Client
from presidio_x402.metrics import MetricsCollector

collector = MetricsCollector()
client = HardenedX402Client(payment_signer=signer, metrics_collector=collector)

# Expose /metrics endpoint (e.g., FastAPI)
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST

@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
```

Available metrics: `x402_payments_total`, `x402_payment_amount_usd` (histogram),
`x402_pii_detections_total`, `x402_policy_violations_total`,
`x402_replay_detections_total`, `x402_mpa_events_total`.

---

## Policy-as-Code (v0.3.0)

Define spending policy in a TOML or JSON file and validate it against the
[x402 policy JSON Schema](src/presidio_x402/x402-policy-schema.json):

```toml
# policy.toml
max_per_call_usd = 0.10
daily_limit_usd  = 5.00
agent_id         = "my-agent"

[per_endpoint]
"https://premium-api.io" = 0.50
```

```python
from presidio_x402.x402_policy_schema import load_policy_file

policy = load_policy_file("policy.toml")
client = HardenedX402Client(payment_signer=signer, policy=policy)
```

The schema also accepts an `[mpa]` section, but `load_policy_file` only validates it:
the returned policy carries no multi-party authorization, and the loader logs a
warning when the section is present. Build an `MPAEngine` in code (see
[Multi-Party Authorization](#multi-party-authorization-v030)) and pass
`mpa_engine=` to the client.

---

## Remote Screening (v0.4.0, deprecated)

> **Deprecated.** The hosted `screen.presidio-group.eu` service is being retired. Remote
> screening sends the payment metadata to one more party and offers only regex detection,
> which the library runs locally at no cost; screen in-process instead. The service's public
> signing keys stay available in [`keys/`](keys/) so that what they signed can still be verified.

Offload PII analysis to the hosted [`screen.presidio-group.eu`](https://screen.presidio-group.eu)
service. Useful when you want to keep the agent process small (no in-process spaCy
model) and centralise screening policy across many agents.

```python
from presidio_x402 import HardenedX402Client, ScreeningClient

screening = ScreeningClient(
    "https://screen.presidio-group.eu",
    api_key="...",   # obtain by registering at screen.presidio-group.eu
)
client = HardenedX402Client(
    payment_signer=signer,
    remote_screening=True,
    screening_client=screening,
)
# HardenedX402Client.aclose() does not close the ScreeningClient; call
# `await screening.aclose()` (or use it as an async context manager) as well.
```

The free tier serves the regex-mode screening backend at 100 screenings/day per key.

Remote screening fails closed. The client retries a network error or HTTP 5xx once,
then raises `ScreeningUnavailableError` and the payment is not made; a rejected key
raises `ScreeningAuthError` and an exhausted quota `ScreeningRateLimitError` (all
subclasses of `ScreeningError`). It does not fall back to in-process screening, because
a silent fallback would hide an outage. The local regex filter still runs over the
remote result as a backstop for anything the service missed.

### Per-origin wallet allowlist (v0.4.0)

Defence against DNS-poisoning attacks that substitute the recipient wallet in a 402
response. Configure the trusted `pay_to` addresses per resource origin:

```python
client = HardenedX402Client(
    payment_signer=signer,
    trusted_wallets={
        "https://api.example.com": {"0xAbC...123"},
    },
)
```

Payments to a `pay_to` not in the allowlist for the response's origin are blocked
before signing. Keys must be origins (`https://host[:port]`, no path). They are
canonicalised the same way as `per_endpoint` keys, and since 0.17.0 a bare hostname,
userinfo, path, query or fragment raises `ValueError` at construction instead of
leaving the origin silently unrestricted.

### Pay-to pinning (trust-on-first-use)

The allowlist only covers origins you enumerate. For everything else, `wallet_pinning`
records the first `pay_to` observed per (origin, network), with the network keyed by
its CAIP-2 id where known (`base` and `eip155:8453` share one pin), and reports every later
divergence — a compromised server, a DNS/MITM swap that starts after the first paid
call, or an endpoint that rotates its address per request. Independent measurement of
the live catalogues (probe402, MCRI #001, 21–31 Aug 2026) found 33 of 6,835 quoted
endpoints changing address between observations, one on nearly every probe.

```python
client = HardenedX402Client(
    payment_signer=signer,
    wallet_pinning="block",   # or "warn": record WALLET_ROTATED and proceed
    redis_url="redis://...",  # optional: share the pin table across replicas
)

# A legitimate rotation is an explicit operator step; pins never advance on their own.
client.wallet_pins.pin("https://api.example.com", "base-mainnet", "0xNewWallet...")
```

First sight emits `WALLET_PINNED`; a different address later emits `WALLET_ROTATED`
and, under `"block"`, raises `WalletRotationError` before signing. Origins listed in
`trusted_wallets` are skipped — the allowlist is the stronger statement. Trust on first
use is exactly that: for origins whose recipient you know, use the allowlist.

### Quote-drift limit

`max_quote_increase_ratio` bounds a quote against the *reference quote* for the same
route (the redacted URL without query or fragment). The reference is the first quote
seen and moves down freely, but never up on its own: an increase within the ratio is
paid, not adopted, so a server cannot walk the price up by just under the ratio on every
call. Raise the baseline explicitly with `engine.set_reference_quote(url, usd)`. The same
MCRI #001 window saw 73 endpoints change price; a cached quote is not a contract.

---

## Kubernetes Deployment (v0.3.0)

The bundled Helm chart deploys a **health and metrics sidecar** (`docker/sidecar_app.py`:
`/health`, `/version`, `/metrics`). It does not screen or block payments: PII redaction,
spending limits, replay detection and MPA are enforced by `HardenedX402Client` inside
the agent process. The `x402.*` values are passed to the sidecar as environment
variables, which it does not read; `/health` reports only `x402.agentId`.

No container image is published. Build `docker/Dockerfile`, push it to your registry,
and set the image explicitly (the chart refuses to render without `image.tag`):

```bash
helm install x402 ./helm \
  --set image.repository=registry.example.com/presidio-hardened-x402 \
  --set image.tag=0.17.0 \
  --set x402.agentId=my-agent \
  --set serviceMonitor.enabled=true
```

See [`docs/soc2-reference-architecture.md`](docs/soc2-reference-architecture.md) for
SOC 2 TSC mapping, GDPR obligations, and deployment patterns.

---

## SLO Payment Broker (v0.7.0)

Market-based SLO enforcement: when infrastructure degrades, the agent autonomously pays for
a capacity upgrade via x402 micropayments instead of relying on pre-provisioned autoscaling.
The broker acts only on a **verified** degradation signal — a signed
`evidence-ref@1` from a trusted `presidio-hardened-arch-translucency` signer — so a spoofed or
misconfigured signal cannot trigger a payment (authorization, not metric).

```python
from presidio_x402 import (
    HardenedX402Client, SLOPaymentBroker, SLOPaymentPolicy,
    X402CapacityProvider, ArchTranslucencyAdapter,
)

# arch-translucency's signed degradation feed → verified trigger (fail-closed).
# Each trigger needs a signed, fresh observed_at (arch-translucency >= 0.27.0);
# pass require_observed_at=False only for an older producer.
adapter = ArchTranslucencyAdapter(
    {"presidio-hardened-arch-translucency": {"alg": "ed25519", "public_key": ARCH_PUB}},
    expected_signers=["presidio-hardened-arch-translucency"],
)
client = HardenedX402Client(payment_signer=signer)
broker = SLOPaymentBroker(
    client=client,
    slo_policy=SLOPaymentPolicy(
        cooldown_seconds=300,            # anti-drain
        max_per_slo_event_usd=0.50,
        max_daily_slo_usd=10.00,
        tier_escalation_rules=(1.0, 2.0, 4.0),  # step-up pricing for repeated degradation
    ),
    provider=X402CapacityProvider("compute", "https://compute.example/v1/capacity", client),
    base_event_usd=0.10,
)

for trigger in adapter.build_triggers(signed_envelope):  # verified or skipped
    await broker.handle_trigger(trigger)   # → paid / blocked / skipped, with audit event
```

The signing key lives in a separate bridge sidecar (arch-translucency stays key-less); x402
holds only the public key. The wire contract is pinned by the `evidence-ref@1`
golden-vector tests shared with arch-translucency.

---

## Decision-ref emission (`payment-decision@1`)

A **decision-ref** is a signed, portable record of one payment decision that a third
party verifies **offline** — without re-running the gateway. It binds the per-control
gate verdicts (`pii → trusted_wallet → policy → replay → mpa`), the hashed inputs, and
the effective policy hash into the family `evidence-ref@1` envelope, with a thin,
recomputable `decision_ref` correlation id. Emission is **opt-in and off by default**;
when no emitter is configured, behaviour is byte-identical to prior releases and no
decision-ref code runs. There is no network I/O on the emit path.

```python
from presidio_x402 import HardenedX402Client, DecisionRefEmitter, verify_decision_ref
from presidio_x402.decision_ref import FileDecisionRefWriter

# Signer independence is claim-critical: a policy/approval identity distinct from the
# payment wallet — a self-signed record fails closed on verify (signer_equals_runtime).
emitter = DecisionRefEmitter(
    signing_key=POLICY_PRIVATE_KEY_HEX,          # Ed25519 (or an HMAC secret)
    signer="presidio-hardened-x402-policy",
    writer=FileDecisionRefWriter("/var/log/x402-decisions.jsonl"),
)
client = HardenedX402Client(payment_signer=signer, decision_ref_emitter=emitter)
# ... one signed payment-decision@1 record is emitted per paid payment.

# Verify offline against a pinned trust store (fail-closed, distinct reasons):
result = verify_decision_ref(envelope, {"presidio-hardened-x402-policy":
    {"alg": "ed25519", "public_key": POLICY_PUBLIC_KEY_HEX}})
assert result.ok and result.verdict == "ALLOW"
```

The verifier checks signature, hash integrity, that the recorded verdict **re-derives**
from the recorded controls (`verdict == f(controls)` — the line between *attested* and
*admissible*), that the signer is not the actor's own controller (self-approval fails
closed), and — when the spending policy came from a capability chain
(`capability-grant@1`) — parent linkage to the chain's terminal `grant_hash`.
A minimal offline CLI is provided:

```bash
python -m presidio_x402.decision_ref envelope.jsonl trust-store.json
```

Exit 0 only if at least one envelope was read and every one verifies; 1 if any
fails verification; 2 on an input error (unreadable file, unparseable JSON or
JSON-L line, or no envelopes at all). An empty log is never reported as verified.

**Honest bound.** A decision-ref proves what the library concluded under a *declared*
predicate, tamper-evidently and recomputably. It does **not** prove the process was
uncompromised or that the declared controls are the real controls (no TEE claim). Wire
format and `decision_ref` derivation are pinned by the conformance fixture under
`tests/conformance/decision-ref/`.

## Gate-certificate parents (`[gate]` extra)

A decision-ref made under a config-sourced policy has no capability chain, so on
its own it names no authority. When the payment runs under an ikigov-assess gate,
load the operator's `gate-certificate@1` files once at startup and every record
lists the gate in `parents`:

```python
from pathlib import Path
from presidio_x402 import HardenedX402Client
from presidio_x402.gate import load_gate_parents   # pip install 'presidio-hardened-x402[gate]'

gate = load_gate_parents([Path("gate-certificate.json")], Path("gate-trust.json"))
client = HardenedX402Client(
    payment_signer=signer,
    decision_ref_emitter=emitter,                       # required with gate_parents
    gate_parents=gate,
)
```

Each certificate is verified with ikigov-assess's own verifier and must record
`OPEN`; any refusal raises `GateCertificateError`, so a broken gate never yields a
client. The identity is the certificate's ADR-0006 content hash, written after any
capability-grant parent and identical to what presidio-hardened-x402-mcp writes.
Once the earliest `not_after` passes, records are still emitted but without the
gate, and a warning is logged once.

## Treasury binding (`settlement-ref@1`) — v0.10.0

A decision-ref says *why* a payment was allowed. Reconciling it into a ledger's
close also needs *which settlement it authorized* — and the shipped
`payment-decision@1` record carries no transaction hash. **`settlement-ref@1`** is
that join: a signed, off-chain statement, under the same policy signer, committing
to `{decision_ref, chain (CAIP-2), tx_hash, block_number, log_index}`.

```python
from presidio_x402 import FileSettlementWriter, HardenedX402Client

client = HardenedX402Client(
    payment_signer=signer,
    decision_ref_emitter=emitter,                       # as above
    settlement_writer=FileSettlementWriter("settlements.jsonl"),
)
# The paid response's PAYMENT-RESPONSE echo is parsed and correlated with this
# payment's decision_ref. It carries the tx hash and network — NOT a block number
# or log index, so the record is written with "complete": false and those two
# fields are completed by the operator from a chain lookup.
```

```bash
python -m presidio_x402.treasury_binding export decision.json \
    --settlement settle.json --trust trust.json --key-file policy.key > bundle.json
python -m presidio_x402.treasury_binding verify bundle.json trust.json   # exit 0 iff verified
```

Export is fail-closed: it re-runs the full decision-ref verification (signature
included — which is why `--trust` is required) and refuses a non-verifying
envelope, a non-terminal `REFER` verdict, an out-of-bound identity string, or a
join signed by an identity other than the decision's own signer. The bundle
carries **no key material**: `trust_store_ref` names the signer and key id, and
the verifier resolves both against its own pinned store — a bundle-supplied key
would make verification trust-on-first-use.

**Honest bound.** This is an off-chain join, not an on-chain anchor: an ERC-3009
settlement's calldata carries no decision digest, so there is nothing on chain to
check it against. It asserts only what the signer can — *this decision, that
transaction, signed*. Bundle shape, ingest contract and residual risks:
[`docs/treasury-binding.md`](docs/treasury-binding.md); the cross-language byte
contract: `tests/conformance/treasury-binding/`.

### Provisioning Metadata Redaction

Capacity-upgrade requests can reveal workload type, data classification, or access pattern.
Those heuristics are intentionally opt-in so ordinary payment metadata keeps the v0.6
false-positive profile.

```python
from presidio_x402 import PIIFilter, PROVISIONING_ENTITIES

filt = PIIFilter(
    entities=list(PROVISIONING_ENTITIES),
    redaction_template="<{entity_type}>",
)

clean, entities = filt.scan_and_redact(
    "ml training workload over CONFIDENTIAL data: SELECT email FROM customers"
)
# clean:
# "<WORKLOAD_CLASS> workload over <DATA_CLASSIFICATION> data: <QUERY_PATTERN>"
```

---

## Exceptions

| Exception | Raised when |
|-----------|-------------|
| `PIIBlockedError` | PII detected in metadata and `pii_action="block"` |
| `PolicyViolationError` | Payment amount, aggregate spend, or quote drift exceeds a configured limit (`.reason` names which) |
| `ReplayDetectedError` | Payment fingerprint matches a recent transaction |
| `X402PaymentError` | Upstream payment signing or network error, or `pay_to` outside the origin's allowlist |
| `WalletRotationError` | `wallet_pinning="block"` and the 402 names a different `pay_to` than first pinned for its origin + network (subclass of `X402PaymentError`) |
| `MPADeniedError` | Multi-party authorization required but not enough approvals received |
| `MPATimeoutError` | Multi-party authorization webhook approval timed out |

All exceptions are importable from `presidio_x402`.

---

## Research Artifacts

| Artifact | Location | Description |
|---|---|---|
| Synthetic corpus | [`vstantch/x402-pii-corpus`](https://huggingface.co/datasets/vstantch/x402-pii-corpus) on Hugging Face · `corpus/` | 2,000 labelled x402 metadata triples; generator (`generate.py`, `seed=42`) + metadata (`corpus_meta.json`); raw JSONL reproducible from seed |
| Precision/recall sweep | `experiments/` | 48-configuration grid search (`run_sweep.py`); latency benchmark (`run_latency.py`) |
| Dune Analytics queries | `dune/` | 6 Trino SQL queries used to characterise the live x402 ecosystem (20 projects, 96 wallets, 11 chains, ≥79M transactions); see `dune/README.md` |

---

## Roadmap

| Version | Milestone |
|---------|-----------|
| v0.1.0 | PII redaction + spending policy + replay detection |
| v0.2.0 | Synthetic corpus + 48-configuration precision/recall sweep, LangChain/CrewAI adapters, compliance report · [arXiv:2604.11430](https://arxiv.org/abs/2604.11430) |
| v0.2.1 | Live ecosystem characterisation via Dune Analytics (20 projects, 96 wallets, 11 chains, ≥79M transactions) · Corpus: [Hugging Face](https://huggingface.co/datasets/vstantch/x402-pii-corpus), [IEEE DataPort (doi:10.21227/kpsz-nq73)](https://doi.org/10.21227/kpsz-nq73) |
| v0.3.0 | **Multi-party authorization** (`mpa.py`: n-of-m, webhook + crypto modes) · **Policy-as-code** JSON Schema (IETF draft candidate) · **Prometheus metrics** exporter · Kubernetes Helm chart + Docker image · SOC2 reference architecture |
| v0.4.0 | **Screening API launch** — hosted [`screen.presidio-group.eu`](https://screen.presidio-group.eu) free tier (regex mode, 100 req/day) · `ScreeningClient` + `remote_screening=True` mode · per-origin `pay_to` allowlist (chain-06 mitigation) · audit-cycle hardening (F-A/B 2026-05-03, F-C/D/E 2026-05-10, F1/F2/F3 2026-05-17); see [`CHANGELOG.md`](CHANGELOG.md) |
| v0.5.0 | **OEM embed kit** — rail-agnostic `ScreeningPipeline` core + `bindings/x402` layer (`PaymentProtocolBinding` protocol, hedge against rail fragmentation: ACP/Tempo, AP2) · [SEMVER.md](SEMVER.md) stability guarantees · partner conformance suite (`python -m presidio_x402.conformance`) · CDP/LangChain/CrewAI quickstarts · SBOM in CI · freshness-bound MPA countersignatures (F-8) |
| v0.6.0 | **Production hardening + evidence substrate** — multi-tenant replay namespaces · enterprise audit sinks (S3 / Splunk / Datadog) · signed `evidence-ref@1` verification · SLSA/OIDC release provenance · digest-pinned Docker base + hash-pinned spaCy model · latency SLO and all-matrix coverage CI gates · OTel spans · policy hot-reload · startup key gates · human-pentest retest closure |
| v0.7.0 | **SLO payment broker (library)** — x402 micropayments as runtime infrastructure bids: `SLOPaymentBroker` + `SLOPaymentPolicy` + evidence-anchored `ArchTranslucencyAdapter` + provisioning PII entities; cross-repo validated against `presidio-hardened-arch-translucency`. cs.DC preprint + empirical eval tracked separately |
| v0.8.0 | PII completeness + supply-chain hardening (library) — `nlp` mode is now a structural superset of `regex` (no structured-identifier misses) · composed-envelope `screen_ref` leg · `action_ref` byte-determinism (NFC + non-empty entity sets) · URL-redacted log hygiene · OpenSSF Scorecard workflow/badge + SLSA Build L3 provenance · independent multi-round security audit cleared |
| v0.9.0 | Proof-carrying x402 evidence — `capability-grant@1` attenuable spending grants + opt-in `payment-decision@1` decision refs with raw-offer digest binding, fail-closed offline verification, capability-chain provenance linkage, and PII-free emitted records |
| v0.9.1 | **Security patch** — dependency-audit floors for `click` / `setuptools`, missing-payment-header log exposure hardening, and `setup-uv` v8.3.2 CI action pin |
| v0.10.0 | **Treasury binding** — `settlement-ref@1` signed off-chain join record + fail-closed bundle export/verify CLI · client-side settlement-receipt capture · caller-identity value bounds · cross-language conformance vectors (non-ASCII escaping, lone surrogates, non-string keys, `i64` bounds, depth 128/129) |
| v0.10.1 | **Security patch** — `DecisionRefEmitter` signing key no longer leaks via `repr` (F1, CWE-312) |
| v0.11.0 | **CapabilityEnforcer** — opt-in, default-off `capability-grant@1` enforcement stage on the payment path (`PII → wallet → capability → policy → replay → MPA`); reuses `verify_chain` / `check_payment` / `policy_config_from_chain` / `decision_ref`; `StageTiming` per-stage breakdown; byte-identical when unset |
| v0.11.1 | **Security patch** — percent-encoded PII no longer evades `PIIFilter` (matching runs against a bounded decode, spans mapped back so caller bytes are preserved) · MPA webhook response body bounded on the plain-httpx path (CWE-400) · NLP install pinned to `en_core_web_lg`, the model Presidio actually loads |
| v0.11.2 | **Patch** — declares `tomli` so TOML policy files load on Python 3.10, and `packaging` instead of relying on transitives |
| v0.12.0 | **Pay-to pinning + quote-drift limit** — opt-in trust-on-first-use `pay_to` pinning per (origin, network) with `WALLET_PINNED` / `WALLET_ROTATED` audit events and `WalletRotationError` under `"block"` (`WalletPinStore`, in-memory or Redis) · `PolicyConfig.max_quote_increase_ratio` with an anti-ratchet reference quote · `PolicyViolationError.reason` · `cryptography>=50.0.0` and `anyio>=4.14.2` floors |
| v0.12.1 | **Security patch** — HTML character references (`&#64;`, `&#x40;`, `&commat;`) no longer carry PII past `PIIFilter`: they are decoded with percent-escapes in the same bounded, matching-only pass · `urllib3>=2.8.0` floor |
| v0.12.2 | **Security patch** — Unicode format characters (BiDi embeddings, overrides and isolates; tag characters) no longer split PII past `PIIFilter`: the normaliser strips every category `Cf` character |
| v0.13.0 | **Decision-record contract** — `NOT_EVALUATED` control verdict so partial gates stop signing pass values for checks they never ran (verifiers < 0.13.0 reject such records); top-level hex `parents` in `payment-decision@1` (ADR-0002 DAG walks reach the payment node); per-call violation log names the host, not the URL |
| v0.14.0 | **Support policy** — Python 3.11 minimum (3.10 is end of life); drops the 3.10-only `filelock` 4.1.0 (GHSA-v4x8-3wr5-3wq8); TOML policies load through stdlib `tomllib`; certifi 2026.10.19 (drops emSign ECC Root CA - G3); opentelemetry 1.45.1 |
| v0.14.1 | **Security patch** — `EMAIL_ADDRESS` in `PIIFilter` anchored with a lookbehind so long runs without `@` match in linear time (GHSA-g42v-7x68-5c4x, CWE-1333); superseded by 0.14.2 |
| v0.14.2 | **Security patch** — email addresses found by an explicit linear scanner with exactly the original pattern's matches; closes the adjacent-address redaction bypass of 0.14.1 (GHSA-9pcv-26m2-4ch8, CWE-185) |
| v0.15.0 | **Gate-certificate parents** — `presidio_x402.gate` (`[gate]` extra) verifies ikigov-assess `gate-certificate@1` files; `HardenedX402Client` / `ScreeningPipeline` take `gate_parents` and list the gate in every `payment-decision@1` record's `parents`; expired gates drop out, records keep flowing (#160); opentelemetry 1.45.2 (GHSA-mf5v-w3w3-f6cg) |
| v0.15.1 | **Security patch** — offers bound to the requested URL; SLO caps bind the signed amount (`max_amount_usd=`); malformed offer fields fail closed; `asset` checked against known USDC contracts and fingerprinted (#166, #171) |
| v0.16.0 | **x402 v1/v2 offer parsing** — offers read from the v2 `PAYMENT-REQUIRED` header and the v1 JSON body, paid retry under `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1), atomic amounts, unknown assets refused (#181); adapters bound to approved destinations (#173); regex mode fails closed on undetectable entities (#175); **breaking** for unbound adapters and regex-mode NER entities |
| v0.17.0 | **Payment integrity** — one refund per rejected payment, `PAYMENT_SIGNED` written before the token leaves, settlements bound to a paid success on the signed chain; canonical operator keys and CAIP-2 wallet pins; MPA webhook votes only as JSON `true`; trust-store `alg` mandatory; TLS-verified audit sinks and log redaction; tag-verified release workflow (#184); **breaking** for unsigned SLO triggers, unmatchable operator keys, `alg`-less trust entries and plaintext sinks |
| Future | Deferred #23 prompt-injection / agent-bound response scanning threat-model work |

### Planned direction (next 12 months)

Intended direction, not a commitment — priorities shift with the ecosystem and
security findings:

- **Toward v1.0** — stabilise the public API under [SEMVER.md](SEMVER.md) and
  clear the mainnet release gate (KYB / signing / legal controls) for the paid
  screening route.
- **Prompt-injection / agent-bound response scanning** (deferred issue #23) —
  extend the threat model beyond outbound payment metadata to untrusted
  agent-facing responses.
- **Broader rail coverage** — additional `PaymentProtocolBinding` implementations
  as agentic payment rails consolidate.
- **Evidence and conformance** — grow the partner conformance suite and the
  proof-carrying evidence vocabulary alongside upstream standardisation.

See [PRESIDIO-REQ.md](PRESIDIO-REQ.md) for full deliberation and rationale.

---

## Contributing and support

- **Bug reports and feature requests** — open a
  [GitHub issue](https://github.com/presidio-v/presidio-hardened-x402/issues).
- **Security vulnerabilities** — do *not* open a public issue; follow the private reporting
  process in [SECURITY.md](SECURITY.md).
- **Code contributions** — see [CONTRIBUTING.md](CONTRIBUTING.md) for the pull-request process,
  coding standards, and the test policy. Participation is governed by the
  [Code of Conduct](CODE_OF_CONDUCT.md).
- **Architecture and governance** — [ARCHITECTURE.md](ARCHITECTURE.md) describes the
  components, payment flow, and trust boundaries; [GOVERNANCE.md](GOVERNANCE.md) covers the
  governance model, roles, and project continuity; [ASSURANCE.md](ASSURANCE.md) is the
  security assurance case.

Install from [PyPI](https://pypi.org/project/presidio-hardened-x402/):
`pip install presidio-hardened-x402`.

---

## License

MIT

---

## SDLC

This repository is on the **open-source baseline** of the PRESIDIO hardened-family SDLC
([report](https://github.com/presidio-v/presidio-hardened-docs/blob/main/sdlc/sdlc-report.md) ·
[PDF](https://github.com/presidio-v/presidio-hardened-docs/blob/main/sdlc/sdlc-report.pdf)).
The controls measured for it, and any open gaps, are its row in the
[applicability matrix](https://github.com/presidio-v/presidio-hardened-docs/blob/main/sdlc/applicability.md).

The screening service built from this library (`screen.presidio-group.eu`) is being retired.
It ran on the commercial-operated SDLC baseline; its document set lives in the internal repository.
