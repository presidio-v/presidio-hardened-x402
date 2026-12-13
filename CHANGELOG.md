# Changelog

All notable changes to `presidio-hardened-x402` are documented here. Format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.17.0] — 2026-12-13

### Added

- **Retired signing keys of the hosted screening service** in `keys/`. The JWKS that
  `screen.presidio-group.eu` served, byte for byte, with a README naming what each key signed.
  The service is being retired, so the keys move to the repository, and Zenodo archives them
  with the next release.

### Security

- **One refund per rejected payment, never another payment's fingerprint** (2026-11-01 #6,
  2026-11-29 `core.apply.replay-rejection-no-spend-rollback`). After the spend is recorded,
  every exit from `ScreeningPipeline.apply` that does not return refunds it exactly once (replay
  rejection, MPA denial or timeout, a malformed MPA signature, a store error, cancellation) and
  releases the replay fingerprint only if this call recorded it, so a replayed or malformed
  offer no longer drains the budget and a duplicate stays blocked. A non-ASCII MPA
  countersignature is a mismatch instead of a `TypeError`.
- **Cancellation during signing rolls back** (2026-11-29 N6): the rollback runs in `finally`,
  and `CancelledError` is re-raised unchanged.
- **`PAYMENT_SIGNED` is written before the payment token leaves the process, fail-closed**
  (2026-11-01 #5). If the audit writer fails, the token is not sent and the commit is rolled
  back. A paid retry that fails or is cancelled is recorded as `PAYMENT_ERROR` with outcome
  `unconfirmed` (spend stays charged: the payment may have settled), and a failing
  `PAYMENT_ALLOWED` write no longer loses the paid response. `ComplianceReport` reports that
  spend separately: `unconfirmed_count()` and `unconfirmed_spend_usd()` (and `unconfirmed`,
  `unconfirmed_spend_usd`, per-agent `unconfirmed_payments` / `unconfirmed_usd` in
  `to_dict()`) cover each `PAYMENT_SIGNED` that no `PAYMENT_ALLOWED` confirms, counted once;
  `total_spend_usd()` stays confirmed spend only.
- **Signed-but-failed capacity payments count toward the SLO caps** (2026-11-29 N4). The new
  per-request `on_payment_signed=` callback reports the signed amount before the paid retry;
  `X402CapacityProvider` uses it, and `SLOPaymentBroker` charges the SLO ledger, cooldown and
  escalation for an unconfirmed payment (`SLO_PAYMENT_UNCONFIRMED`, decision `"unconfirmed"`),
  also when the purchase is cancelled after signing.
- **SLO triggers are single-use, fresh and ordered** (2026-11-29 N5). `ArchTranslucencyAdapter`
  accepts each verified (signer, content) once within `max_trigger_age_seconds` (default 900),
  and the signed content's timezone-aware `observed_at` must be within that age, at most 60 s in
  the future, and not older than the last accepted trigger for the same signer and SLO (healthy
  ones included, so a replay cannot reset escalation). `max_trigger_age_seconds=None` turns the
  checks off. The replay state is per instance.
  **Breaking:** `require_observed_at` defaults to `True`, so a trigger without a signed
  `observed_at` is refused. arch-translucency signs it from v0.27.0; for an older producer pass
  `require_observed_at=False`, which accepts such a trigger once per window with a warning.
- **Legacy `X-PAYMENT` amounts must be plain decimals; pricing refusals are audited** (claims
  pass C05, 2026-11-29). In the legacy, non-spec `X-PAYMENT` header, whose
  `maxAmountRequired` is a decimal dollar amount, the value must match
  `[0-9]{1,30}(\.[0-9]{1,18})?`: exponents, signs, whitespace, underscores and non-ASCII
  digits are refused at parse time, JSON ints are bounded by digit count and floats rendered
  without exponent (`math.isfinite`, no overflow on huge ints). x402 v1/v2 offers are not
  affected: their amounts are atomic units, already restricted to 1-78 ASCII digits. An
  unpriceable currency, an amount whose USD value is not a finite float (`"1e400"` through a
  custom binding), or a remote-screening failure now writes `PAYMENT_ERROR`, and
  `amount_to_usd` errors no longer echo the server's amount or currency. The pricing refusal
  is audited before the offer is bound, so it names the requested URL (redacted), never the
  server-asserted `resource`.
- **An MPA skip below `min_amount_usd` is no longer recorded as an approval** (claims pass
  C10): no `approved` metric, and the payment-decision record keeps `mpa` at `NOT_REQUIRED`.
  `MPAEngine.request_approval` now returns `"skipped"` or `"approved"`. SLO broker blocks are
  metered when the new `metrics_collector=` is set.
- **The decision record follows the signature, and its failures are visible** (claims pass
  C21). `HardenedX402Client` writes the payment-decision@1 record after the signer succeeded
  and before the paid retry is sent, so no record vouches for a payment that was never signed;
  the settlement receipt is still correlated with it. A failed emission writes
  `DECISION_REF_FAILED`; with the new `require_decision_ref=True` the payment is refused, the
  commit rolled back and the signed token not sent. New `ScreeningPipeline.screen()` returns
  the deferred record (`PendingDecision`) and `emit_decision()` writes it;
  `ScreeningPipeline.apply()` still writes it before returning, for callers that sign on their
  own.

- **Operator keys are canonical and refused when they can never match** (2026-11-29 N2,
  claims C03). `per_endpoint` and `trusted_wallets` keys are reduced at construction to the
  form the matcher derives from a request URL (lower-case scheme and host, IDNA host, default
  port and trailing `/` dropped), and request-side matching uses the same form, so `:443`,
  host case and userinfo no longer dodge a cap or allowlist. **Breaking:** a key with no
  http(s) scheme, no host, userinfo, a query or a fragment (or a path, for
  `trusted_wallets`) raises `ValueError`; before, a bare hostname such as `api.foo.com` loaded
  and was silently ignored. Keys that collide after canonicalising are refused, and
  `trusted_wallets` values must be a set, list or tuple of non-empty strings.
- **Wallet pins are keyed by the CAIP-2 network id** (2026-11-01 low #4), so `base` and
  `eip155:8453` share one pin and a recipient rotation cannot pass under the alias. A pin
  stored under the pre-0.17.0 key is carried over on first read, so the upgrade does not
  reopen trust-on-first-use.
- **MPA webhook votes count only as JSON `true`** (2026-11-01 low #2, claims C09).
  **Breaking:** an approver's response approves only when it is a JSON object with
  `"approved": true`; truthy look-alikes (`"true"`, `1`, non-empty lists or strings) and
  non-object bodies are denials. Webhook approval requests now carry `asset`, so an approver
  sees which token is paid. The crypto-mode countersignature does not yet bind `asset`; that
  needs a versioned canonical payload.
- **Object trust-store entries must declare `alg`** (2026-11-01 low #1). **Breaking:**
  `hmac-sha256` reads only `key` and `ed25519` only `public_key`, so a public key can no
  longer serve as an HMAC secret to forge evidence. Bare-string HMAC entries are unchanged.
- **Capability attenuation compares effective budget windows** (2026-11-01 low #3). An unset
  window means 86400 s in both attenuation and `policy_config_from_chain`, so a delegate can
  no longer set a shorter window under a parent with none and escape the parent's daily cap.
  A child that leaves the window unset under a shorter parent window is now accepted.
- **The PII filter normalises each decoded pass before matching** (2026-11-01 low #8),
  closing encoded fullwidth, zero-width, non-ASCII-hyphen and homoglyph bypasses; redaction
  offsets map back to the caller's text.
- **Audit sinks refuse unverified TLS** (claims C11). **Breaking:** a plaintext endpoint or an
  injected client whose TLS verification is off or cannot be confirmed is refused; test
  stacks pass `allow_insecure_endpoint_for_testing=True`, which logs a warning. Batches are
  bounded by bytes as well as count, and a record the remote rejects on its own is dropped
  (its size logged, never its content) instead of blocking every record behind it.
- **Log redaction covers loggers created after import, exception tracebacks and email
  addresses** (claims C12).
- **The release workflow verifies the tag before building**: its SSH signature against
  `allowed_signers` on main, that it matches the package version, and that its commit is on
  main. Build tooling is installed pinned by hash.

- **Settlements are recorded only for a paid, successful payment on the signed chain**
  (2026-11-29 N3). The client records a settlement echo only on a 2xx paid response whose
  echo says `success: true` on the signed offer's CAIP-2 chain; anything else is not written
  and emits `SETTLEMENT_REFUSED` (the payment stands). `export_bundle` refuses settlement
  facts that are not successful or name another chain than the decision's `actor.network`,
  and `verify_bundle` adds a `network` layer (`network_mismatch`). **Breaking:** treasury
  export requires `"success": true` in the settlement facts and a decision network with a
  CAIP-2 mapping. Honest bundles exported before still verify.

### Fixed

- `python -m presidio_x402.decision_ref` exits 2 with a one-line error on empty,
  unparseable or undecodable input instead of reporting success or printing a traceback
  (2026-11-01 low #11).

### Documentation

- SECURITY.md states that there is no default spending cap, that only native USDC on six
  networks is priced, and that the x402 SDKs are not a runtime dependency (#170).
- The Helm chart's `appVersion` follows the package and the README roadmap reads in one
  direction (#169); tests hold both.
- `docs/soc2-reference-architecture.md` no longer claims screening keeps PII from the resource server or the x402 v1 facilitator, presents the Helm sidecar as an observability add-on rather than a production payment control (its `helm install` now sets the required `image.tag`), and replaces the nonexistent `report.generate()` with `summary()` and `save_json()` (#188).

## [0.16.0] — 2026-12-09

### Security

- **LLM tool adapters bind model requests to approved destinations** (2026-11-29 audit, medium
  `adapters-llm-url-method-unvalidated-fetch-sink`; 2026-11-01 low #7). `HardenedX402Tool` and
  `HardenedX402CrewTool` check the model's URL and method before anything is sent: with the new
  `allowed_origins=` only those origins are reached; without it only `https` URLs, through a
  transport that resolves the host once, refuses non-public addresses and connects to the
  checked address, with redirects and environment proxies off. `allowed_methods=` defaults to
  `GET` and `POST`. Every `HardenedX402Client` option is now forwarded (`trusted_wallets`,
  `wallet_pinning`, `mpa_engine`, `capability_enforcer`, `decision_ref_emitter`,
  `httpx_client`, ...), or a prebuilt `client=` is used as is. A caller-supplied client without
  `allowed_origins` must use `presidio_x402._netguard.GuardedTransport`. The guarded transport
  keeps no connections alive (a pool keyed by IP would let one hostname's TLS connection carry
  another's request) and resolves the IDNA host the `Host` header carries. Errors never echo
  the URL.
- **MPA webhook SSRF guard covers embedded IPv4 and more non-public ranges** (2026-11-01 low
  #9). IPv4-mapped, IPv4-compatible, well-known NAT64 (`64:ff9b::/96`) and 6to4
  addresses are judged by the embedded IPv4 address; multicast, reserved, site-local,
  benchmarking (`198.18.0.0/15`), Teredo and local-use NAT64 (`64:ff9b:1::/48`) ranges are
  refused, and zone indexes are stripped.
  The predicate (`presidio_x402._netguard`) no longer relies on `is_global`, which reports
  several of these as global.
- **Relative URLs on a `base_url` client no longer skip the per-origin controls** (2026-11-29
  audit N1). The client keys every control on the URL resolved against `base_url`; a requested
  URL without an origin is refused, so two empty origins can no longer compare equal and bypass
  `trusted_wallets` or the wallet pin.
- **No payment after a redirect to another origin.** With a redirect-following `httpx_client`,
  a 402 reached through a cross-origin redirect is refused (`PAYMENT_ERROR`) instead of being
  signed, and the paid retry never follows a redirect, so the payment header cannot travel to
  another origin; it goes to the URL that answered 402.
- **Regex mode no longer drops requested entities silently (#174).** `PERSON`, `LOCATION`
  and other entities regex mode cannot detect were skipped without a warning, so names in
  payment metadata left the process unredacted; the Quick Start itself requested `PERSON`
  in regex mode. `PIIFilter` now exposes `unsupported_entities` and logs a warning, and
  `HardenedX402Client` raises `ValueError` at construction when it screens locally in
  regex mode with such an entity. With `remote_screening=True` it only warns.
  **Breaking** for code that passed `PERSON` (or another NER entity) without
  `pii_mode="nlp"`: that code was not redacting those entities; switch to
  `pii_mode="nlp"` or drop the entity.

- **Spec amounts are atomic units and are priced as such.** A v1/v2 offer of `"10000"` is
  0.01 USDC; it is converted with the asset's 6 decimals before spending policy sees it, so it
  is not priced as $10,000 (or, the other way, a decimal reading cannot understate a spend).
  Conversion is exact string arithmetic. An offer whose `asset` is not a known native USDC
  contract on its network is refused (`X402PaymentError`), not guessed; the first `exact`
  requirement that parses and prices is used. Spec offers get the same hostile-input handling
  as the legacy header: 64 KiB caps on the header and the body, strict base64 and UTF-8,
  `RecursionError` caught, non-object entries skipped, every field type-checked, atomic
  amounts restricted to 1-78 ASCII digits, v2 `network` restricted to CAIP-2, at most 32
  `accepts` entries examined, `mimeType` carried only if it fits the `type/subtype` grammar.
  A present but malformed `PAYMENT-REQUIRED` header fails closed rather than falling through
  to another channel. The decision-ref `offer_hash` binds the bytes of whichever channel
  carried the offer.

### Added

- **x402 v1 and v2 payment offers are read where real servers send them.** Before, the client
  read the offer only from a bare-JSON `X-PAYMENT` *response* header, which no x402 version
  uses; against reference servers it logged a warning and returned the unpaid 402. The default
  `X402Binding` now reads, in this order: the x402 v2 base64 `PaymentRequired` in the
  `PAYMENT-REQUIRED` header, the x402 v1 `PaymentRequired` as the 402 JSON body
  (`"x402Version": 1`), then the old header (kept as a legacy, non-spec channel). Spec fields
  are read under their spec names (`maxTimeoutSeconds`, `asset`, v1 `maxAmountRequired` / v2
  `amount`, v2 `resource.url` / `resource.description`). New:
  `X402Binding.offer_from_response()`, `X402Binding.token_headers_for()`,
  `parse_payment_required_v1()`, `parse_payment_required_v2()`, `atomic_to_decimal()`,
  `X402Offer`, `HEADER_PAYMENT_REQUIRED`, `HEADER_PAYMENT_SIGNATURE`; the gateway uses the two
  methods when a binding has them and falls back to `payment_offer()` / `token_headers()`.
- `PaymentDetails` gains `x402_version`, `scheme`, `amount_atomic` and `mime_type` (all
  defaulted). A signer uses `x402_version` to build the matching `PaymentPayload`; building it
  remains the signer's job.

### Changed

- **The paid retry uses the header of the offer's x402 version**: `PAYMENT-SIGNATURE` for v2,
  `X-PAYMENT` for v1 and the legacy channel. The legacy header keeps its decimal-dollar reading
  of `maxAmountRequired` and now also accepts `maxTimeoutSeconds` when
  `requiredDeadlineSeconds` is absent. The warning for a 402 without an offer now reads
  "carries no payment offer" instead of "missing X-PAYMENT header".
- **Adapter construction is refused without a bound**: pass `allowed_origins=`, a prebuilt
  `client=`, or a `policy` with `max_per_call_usd` or `daily_limit_usd`. Code that built a tool
  with only a signer raises `ValueError`. `payment_signer` is optional when `client=` is given.
- Adapter requests with a method other than `GET`/`POST` (unless allowed), a non-absolute URL,
  or, without `allowed_origins`, an `http://` URL or a non-public address raise
  `X402PaymentError` before any request is sent.
- `load_policy_file` logs a warning when the file has an `[mpa]` section: it is validated
  but not enforced; pass `mpa_engine=` to the client (#174).
- The Helm chart refuses to render without `image.tag`. No image is published, and the old
  default (`0.3.0`) pointed at nothing (#174).

### Documentation

- Round 2 of #174 (from the L4 audit of #175): the second agent-skill copy
  (`.claude/skills/x402/SKILL.md`) no longer recommends `PERSON` in regex mode, which
  raises since #175; the sidecar docstring, `docker/Dockerfile`, the chart description
  and the `mpa` module docstring no longer describe enforcement the sidecar does not do
  or bare-hex MPA signatures; README and `values.yaml` no longer say `/health` reports
  the limit values (it reports only the agent id). Round 3: the sample plan line in both
  skill copies no longer reports `PERSON` for the local regex filter.
- README (#174): the Quick Start no longer requests `PERSON` in regex mode; the
  policy-as-code example drops `[mpa]` and says how MPA is enforced; crypto-mode MPA
  countersignatures are documented as `"<unix_ts>:<hmac_hex>"` from
  `build_countersignature`; the Kubernetes section says the chart deploys a health and
  metrics sidecar that enforces nothing, and that the image must be built.
- The LangChain quickstart no longer says the agent cannot pay an unexpected wallet when
  `trusted_wallets` is set: the adapter does not forward that option. Both adapter quickstarts
  now state what the tools do not restrict (model-chosen URL and method, the payee controls) and
  how to run them until the 0.16.0 fix, and pin the current `>=0.15,<0.16` line.
### Research artefacts

These change nothing under `src/` and are not part of the installed package.

- New `experiments` extra (`x402[evm,httpx]==2.30.0`, `fastapi`, `starlette`, `matplotlib`)
  for the end-to-end transmission experiment in `experiments/transmission/`, which runs the
  reference SDK's client, middleware and facilitator in-process.
- `corpus/generate.py --pool large` draws literal values from enlarged pools
  (`corpus/pools.py`); the default pool and the archived corpus are byte-identical to before.
- `experiments/bootstrap_ci.py` gains `--cluster` (cluster bootstrap by template) and its
  `--min-score` default moves from 0.4 to 0.5, the recommended threshold.
- `verify_claims.py` recomputes the quantitative claims of the ARRAY revision from tracked
  files; `data/` holds the endpoint-probe records and Dune extracts it reads.

## [0.15.1] — 2026-11-29

Security patch: the two medium findings of the 2026-11-01 audit (#166) and the offer-parser
report of 2026-11-20 (#171). Additive API only (`max_amount_usd=`, `PaymentDetails.asset`).

### Security

- **Payment offers are bound to the requested URL.** The wallet allowlist, pay-to pinning,
  capability prefix, per-endpoint ledger, quote-drift reference and replay fingerprint were
  keyed on the offer's `resource`, which the paid server controls. A server at an allowlisted,
  pinned or budgeted origin could name another origin, port or path in its 402 offer and have
  its own `payTo` or price signed. `HardenedX402Client` now passes the requested URL to the
  pipeline: an offer whose `resource` names a different origin is refused and audited
  (`PAYMENT_ERROR`) before any control runs, and every control keys on the canonical requested
  URL (lower-case scheme and host, default port dropped). Servers that report an internal or
  different origin in `resource` are now refused. Found by the 2026-11-01 security audit
  (medium).
- **SLO caps bind the signed payment.** `X402CapacityProvider` sent the broker's per-event cap
  to the capacity server only as JSON, so the signed amount was whatever the server offered,
  and the SLO ledger recorded the cap instead of the payment. The cap now reaches the gateway
  as a per-request ceiling (`max_amount_usd`), checked against the offer before signing
  (`PolicyViolationError`, reason `"request_cap"`), and the receipt and ledger record the
  amount actually signed. Found by the 2026-11-01 security audit (medium).
- **Malformed offer fields fail closed.** A `requiredDeadlineSeconds` of `"soon"`, `null`,
  a list, a float or `1e308` raised a raw `ValueError`/`TypeError`/`OverflowError` outside the
  sanitised error path, and a non-string `payTo`, `network` or `resource` failed later with
  an `AttributeError`. Every offer field is now type-checked in the parser and fails as
  `X402PaymentError` without echoing the value. The deadline must be an integer (or a string
  of ASCII digits) from 1 to 86,400 seconds; a JSON-number `maxAmountRequired` is still
  accepted, but `NaN`/`Infinity` are refused. Reported by a third party, 2026-11-20 (low).
- **The token contract is checked before an offer is priced as USDC.** The offer's `asset`
  (the token the payer signs for) was never read, and a missing `currency` became `"USDC"`,
  so a non-dollar token could be priced against USD limits. `asset` is now parsed into
  `PaymentDetails.asset` and added to the replay fingerprint. With no `currency`, a known
  Circle USDC contract on the offer's own network reads as USDC, and any other `asset` is
  refused. A `currency` that contradicts a known USDC contract is refused too. An offer with
  neither field still reads as USDC, now with a warning. Fingerprints of offers without an
  `asset` are unchanged. Reported by a third party, 2026-11-20 (low to medium).

### Added

- `PaymentDetails.asset` and `compute_fingerprint(asset=...)`; `USDC_CONTRACTS` in
  `presidio_x402.bindings.x402` (Base, Base Sepolia, Ethereum, Sepolia, Polygon, Avalanche).
- `max_amount_usd=` on `HardenedX402Client` requests: a per-request ceiling on the signed
  amount. The amount actually paid is exposed as `response.extensions["presidio_x402_paid_usd"]`.

### Changed

- `ScreeningPipeline.apply()` takes `requested_url=` and `max_amount_usd=`. The per-endpoint
  policy now keys on the unredacted URL (the canonical requested URL, or the offer `resource`
  for direct callers that omit `requested_url`), as the wallet, capability and replay controls
  already did; it used the PII-redacted URL in `pii_action="redact"` mode.

## [0.15.0] — 2026-11-14

### Added

- **Gate-certificate parents on `payment-decision@1` records (#160).** `HardenedX402Client`
  and `ScreeningPipeline` take `gate_parents`, built once with
  `presidio_x402.gate.load_gate_parents` from operator-configured ikigov-assess
  `gate-certificate@1` files and a trust store (new `[gate]` extra). Each certificate is verified
  with ikigov-assess's own verifier and must record `OPEN`; a refusal raises
  `GateCertificateError`, and `gate_parents` without a `decision_ref_emitter` raises
  `ValueError`. Every record then lists the gate's ADR-0006 identity in `parents`, after any
  capability-grant parent, so the config-sourced policy path now carries the
  classification -> gate -> payment edge. After the earliest `not_after` the record is still
  emitted, without the gate. The behaviour and identity match presidio-hardened-x402-mcp's
  `PRESIDIO_X402_MCP_GATE_CERTIFICATE`. Without `gate_parents`, records are unchanged.

### Security

- Locked opentelemetry-api/sdk 1.45.2 (semantic-conventions 0.66b2): `traceparent` extraction
  is length-bounded, closing a quadratic-time parsing DoS (GHSA-mf5v-w3w3-f6cg, medium).

## [0.14.2] — 2026-11-08

### Security

- **Email redaction bypass for adjacent addresses (GHSA-9pcv-26m2-4ch8, regression in 0.14.1).**
  The 0.14.1 fix anchored the `EMAIL_ADDRESS` pattern with a lookbehind. That kept it linear but
  stopped a match from starting right after a previous one joined by a local-part character, so
  in `a@b.cc+victim@example.com` the second address passed `PIIFilter` unredacted. An explicit
  scanner now returns exactly the matches of the original pattern in linear time; a
  differential test checks it against the regex on random input.

## [0.14.1] — 2026-11-08

### Security

- The `EMAIL_ADDRESS` pattern in `PIIFilter` was quadratic on a long run of
  local-part characters with no `@` (32 KB: 2.5 s; 1 MB: hours), so untrusted text of
  unbounded length could burn CPU (GHSA-g42v-7x68-5c4x, CWE-1333). A lookbehind now
  starts a match only at the start of a run. (Correction: this changed the matches for
  adjacent addresses and opened a redaction bypass; see 0.14.2 and GHSA-9pcv-26m2-4ch8.) The hosted
  screening API was bounded by its 4,096-character field limit.

## [0.14.0] — 2026-11-07

### Changed

- **Python 3.11 is now the minimum** (`requires-python = ">=3.11"`). Python 3.10
  reached end of life in October 2026. CI tests 3.11, 3.12 and 3.13. TOML policy
  files load through stdlib `tomllib`, so the `tomli` dependency for 3.10 is gone.
  Stay on 0.13.x if you still run 3.10.

### Security

- Dropping 3.10 removes the second `filelock` resolution (4.1.0, used only on 3.10)
  from `uv.lock`. That closes GHSA-v4x8-3wr5-3wq8 (Dependabot #36, HIGH); 4.2.4 was
  already used on 3.11+.

- `certifi` 2026.2.25 → 2026.10.19 in `uv.lock` (PYSEC-2026-4320). The new bundle
  drops emSign ECC Root CA - G3, the root behind the eMudhra intermediates with
  trivially recoverable keys (Mozilla bug 2083449). Python HTTPS clients such as
  httpx trust certifi and do not check revocation.
- `opentelemetry-api` / `-sdk` 1.42.1 → 1.45.1 in `uv.lock` (CVE-2026-114603).
- The CI dependency audit now also covers the `nlp` extra.

## [0.13.0] — 2026-10-18

### Added
- **`NOT_EVALUATED` control verdict in `payment-decision@1`.** A gate that runs
  only some of the five controls (a single MCP tool, for instance) had to record
  pass values (`TRUSTED`, `FRESH`, `NOT_REQUIRED`) for the rest, so the signed
  record claimed checks that never happened. Every control now also accepts
  `NOT_EVALUATED`, exported as `presidio_x402.NOT_EVALUATED`. It never fails or
  refers the decision, so `f(controls)` covers only what was checked; a record
  that evaluates no control fails closed, and `policy.policy_snapshot_hash` is
  required only when the policy control ran. Verifiers older than this release
  reject records that use it (fail-closed), so upgrade verifiers first.

### Security
- **Per-call policy violations log the host, not the URL.** The warning carried
  the full `resource_url`. The pipeline passes the post-redaction URL, but a
  caller that calls `PolicyEngine.check_and_record` directly with a raw URL would
  have put path and query PII into the log.

### Fixed
- **`payment-decision@1` now carries a top-level `parents` array.** Lineage
  was only recorded under `provenance.parents` as labelled strings
  (`capability-grant:<hash>`), so a generic provenance-parents walk could not
  reach the payment node's upstream authority. The signed content now also
  carries `parents`: the bare lowercase-hex content hashes, order-preserving,
  omitted when empty. Malformed parent entries fail closed at emission.
  `provenance.parents` is kept unchanged as a labelled mirror, and
  `verify_decision_ref(require_parents=...)` accepts either spelling, so
  records signed before this change still verify and still link (#141).

## [0.12.2] — 2026-10-18

### Security
- **Unicode format characters no longer split PII past the filter.** The
  normaliser stripped a fixed list of zero-width codepoints but not the BiDi
  embeddings, overrides and isolates (U+202A–U+202E, U+2066–U+2069) or the tag
  characters (U+E0001–U+E007F), so `alice\u202e@example.com` reached the server
  unredacted: the control split the address and neither fragment matched. The
  normaliser now strips every character of Unicode category `Cf`, which closes the
  class instead of one codepoint at a time. Found by the 2026-10-18 audit (F-A).

## [0.12.1] — 2026-10-09

### Security
- **HTML character references no longer carry PII past the filter.** The match
  pass decoded percent-escapes (v0.11.1) but not character references, so
  `alice&#64;example.com`, `alice&#x40;example.com` and `alice&commat;example.com`
  passed through unredacted — metadata that went through an HTML or XML layer
  carries exactly these. `scan_and_redact` now decodes decimal, hex and named
  references alongside percent-escapes, in the same bounded two-round pass, so a
  percent-encoded reference (`%26%2364%3B`) and a double-encoded one
  (`&amp;#64;`) are caught too. As before, decoding is for **matching only**:
  spans map back to the caller's bytes, benign references (`&amp;`, `&lt;`) are
  returned unchanged, and invalid or unterminated ones are copied through
  verbatim. Bare digit runs (`4155550182`) and `[at]`/`[dot]` spellings remain
  out of scope for regex mode: matching them would redact ordinary numbers and
  words. Found while validating the audit backlog (F384).
- **`urllib3` floor 2.8.0 (CVE-2026-97687, CVE-2026-97688, CVE-2026-97689;
  Dependabot #35).** urllib3 2.7.0 carries three advisories fixed in 2.8.0:
  - CVE-2026-97687 / GHSA-8988-9cw3-xx77 (high, 1.26.0–2.7.0): the TLS settings
    for an HTTPS proxy (`proxy_ssl_context`, `proxy_assert_hostname`,
    `proxy_assert_fingerprint`) can be ignored or overridden by the target
    server's, so the proxy hop may be verified under the wrong policy.
  - CVE-2026-97688 / GHSA-gh4c-6fx4-qh6g (medium, 2.6.2–2.7.0): a streamed,
    chunked Deflate response with bytes past the end of the compressed stream
    spins forever.
  - CVE-2026-97689 / GHSA-vxq7-64xx-v4gw (high, 1.10.3–2.7.0): a chunked
    response whose chunk-size line never ends is buffered into memory without
    bound.

  The package reaches this library only as a transitive of `presidio-analyzer`
  (via `requests`); nothing here imports it, so the exposure sits in a caller
  that uses `requests` through an HTTPS proxy or streams responses with it.
  Re-locked with `uv lock --upgrade-package urllib3` (2.7.0 → 2.8.0, no other
  package moved) and raised the declared floor from `>=2.7.0`, so a fresh
  downstream resolve cannot regress below the fix line either.

## [0.12.0] — 2026-09-29

### Added
- **Pay-to pinning (`wallet_pinning="warn" | "block"`).** Trust-on-first-use
  recipient tracking for the origins `trusted_wallets` does not enumerate. The
  first `pay_to` observed per (origin, network) is pinned and emits
  `WALLET_PINNED`; a later challenge naming a different address emits
  `WALLET_ROTATED` and, under `"block"`, raises the new `WalletRotationError`
  (a subclass of `X402PaymentError`) before signing. Pins never advance on
  their own — accepting a rotation is `client.wallet_pins.pin(...)`. Backed by
  the new `WalletPinStore` (in-memory, or Redis via the existing `redis_url`,
  no expiry by default). Origins with an explicit allowlist entry are skipped.
  Keyed off the pre-redaction origin for the same reason as the allowlist
  (F-02), and off the network so per-rail recipients are not false rotations.
  Motivated by MCRI #001 (probe402, 21–31 Aug 2026): 33 of 6,835 quoted
  endpoints changed payment address between observations, one on nearly every
  probe — a population no static allowlist can be maintained against. Default
  `None`: no pin code path runs and the pipeline is byte-identical.
- **Quote-drift limit (`PolicyConfig.max_quote_increase_ratio`).** Blocks a
  quote that exceeds the route's reference quote by more than the ratio
  (`0.5` → above 1.5×). The reference is the first quote seen for the route
  (redacted URL without query/fragment, so per-user identifiers collapse) and
  moves down freely but never up on its own: an increase within the ratio is
  paid, not adopted, which is what stops a server walking the price up in
  sub-ratio steps. `PolicyEngine.reference_quote()` / `set_reference_quote()`
  expose and rebase it. Present in the policy JSON schema; SLO policies carry
  it through `from_dict`. Same MCRI window: 73 endpoints changed price.
- **`PolicyViolationError.reason`** names the limit that fired (`per_call`,
  `daily_limit`, `per_endpoint`, `quote_drift`; `limit_exceeded` when
  constructed by hand) and is now the label passed to
  `MetricsCollector.record_policy_violation`, which previously received the
  constant `"limit_exceeded"`.

### Security
- **`cryptography` floor raised to 50.0.0 (CVE-2026-69247 / GHSA-g6cj-pr64-35w5).**
  49.0.0 and earlier expose a Bleichenbacher oracle in PKCS#7 `EnvelopedData`
  decryption through distinguishable errors and timing; 50.0.0 carries the fix.
  This package uses `cryptography` only for Ed25519 sign/verify in `mica.py` and
  `capability.py`, so no code path here reaches the affected PKCS#7 decryption —
  but the floor is what stops a fresh resolve, or a downstream consumer that
  never sees our lockfile, from landing on a vulnerable build. Bumped in
  `pyproject.toml` (core + `[evidence]` extra), `_KNOWN_VULNERABLE`, and
  `uv.lock` (49.0.0 → 50.0.0), which is what the `pip-audit` CI gate resolves
  against.
  Merged as 0.11.3 on 2026-08-04 but never tagged or published; it first
  ships here.
- **`anyio` floor 4.14.2 (CVE-2026-63374, CVE-2026-64847).** `anyio` is a
  runtime transitive of the core `httpx` dependency; the lock shipped 4.13.0 and
  the two advisories published after the last `main` build, so the
  `Dependency Security Audit` gate went red on an untouched lockfile (`main`
  run 313 and every open PR). Re-locked with `uv lock --upgrade-package anyio`
  (4.14.2 on 3.10, 4.15.1 on 3.11+) and declared `anyio>=4.14.2` in
  `pyproject.toml` on the `idna` precedent, so a fresh downstream resolve cannot
  regress below the fix line either.
- **`uv.lock`: `pip` 26.1.2 → 26.2.1 (PYSEC-2026-3721).** `pip` is not a
  dependency of this package; it reaches the locked audit environment as a
  transitive of `pip-audit`'s `pip-api`, which is exactly the environment the
  `Dependency Security Audit` CI gate scans. The advisory published after the
  last `main` build, so the gate went red on an untouched lockfile. Re-locked
  with `uv lock --upgrade-package pip`; no `_KNOWN_VULNERABLE` floor, since
  the import-time audit covers runtime dependencies only.

### Changed
- `decision_ref` policy snapshot/limit hashes include `max_quote_increase_ratio`
  **only when it is set**, so every previously issued `payment-decision@1`
  record and conformance vector hashes exactly as before.
- `ScreeningPipeline.apply` cyclomatic pin lowered 30 → 26: the trusted-wallet
  allowlist moved into `_screen_wallet` together with the new pin stage.

### Fixed
- `presidio_x402.__version__` reported `0.10.0` since v0.10.0 and is now
  kept equal to the installed distribution version, which a new test pins.

## [0.11.2] — 2026-08-03

### Fixed
- **`tomli` was never declared, so TOML policy files did not work on Python 3.10.**
  `requires-python` is `>=3.10`, stdlib `tomllib` is 3.11+, and
  `load_policy_file()` reaches TOML on 3.10 only through `tomli` — which appeared
  in no dependency list. The README documents `load_policy_file("policy.toml")` as
  public API, so that example raised `ImportError` on a core install at the lowest
  supported Python. The existing TOML tests could not see it: `pytest-cov` pulls
  `coverage[toml]` → `tomli`, so the 3.10 CI leg tested against an environment
  richer than the one users get. Declared as `tomli>=2.0.1; python_version < "3.11"`.
- **`packaging` was a 3-hop transitive under the import-time CVE audit.**
  `_on_import_audit()` compares installed dependencies against the
  `_KNOWN_VULNERABLE` floors using `packaging.version`, behind a guarded import
  whose fallback skips every comparison. Losing `packaging` therefore disabled the
  dependency-CVE warning *silently* instead of raising, and it resolved only via
  presidio-analyzer → spaCy → thinc/weasel. Now a declared core dependency.

### Added
- **Packaging-contract tests** (`tests/test_declared_dependencies.py`) asserting
  that directly imported modules are declared requirements, plus a
  `load_policy_file` test that forces the pre-3.11 `tomli` branch on any
  interpreter. Both gaps above were invisible to functional tests, which pass
  whenever the package is installed for unrelated reasons.
- **A per-function cyclomatic-complexity ratchet in CI**
  (`tests/test_complexity_ceiling.py`). `run_audit.py` measured complexity only
  against a hand-refreshed baseline, so a function could grow for months without
  anything failing. It pins each function at its measured value and fails in both
  directions — above a pin is a regression, below means the pin is stale.

### Changed
- **`ScreeningPipeline.apply()` reduced from cyclomatic complexity 50 to 30**
  (407 → 277 lines); no behavioural change. Decision-ref bookkeeping was a
  `ControlResults | None` threaded through the method behind six `is not None`
  guards — 23 references, the only non-sequential concern in it, and the reason
  the stage ordering was hard to follow. It is now a null-object recorder, at a
  measured cost of 0.166 us per payment on the default path. The 100-line PII
  stage moved to `_screen_pii`. The remaining stages stay inline deliberately:
  their ordering is a security property and is meant to stay readable top to
  bottom. The gateway, adversary-chain and remote-screening suites are the
  conformance proof.

## [0.11.1] — 2026-08-02

### Fixed
- **`PIIFilter` missed percent-encoded PII — a silent redaction bypass.**
  `_normalise` closed the Unicode evasion paths (NFKC, invisible codepoints,
  Cyrillic homoglyphs, hyphen folding) but did no percent-decoding, so
  `alice.martin%40example.com` — the ordinary way an address appears inside a URL
  path or query string — never reached the email pattern in a form it could
  match. `experiments/surface_form_probe.py` measured **0 of 6** encoded forms
  detected against v0.11.0 at the recommended configuration, with both unencoded
  controls detected; the address passed through unredacted into the payment
  payload. `resource_url` is by construction a URL and carries 45% of the entity
  labels in the evaluation corpus, so this was the most likely encoding for real
  x402 metadata to use.

  Matching now runs additionally against a **bounded percent-decode** of the
  input, with the resulting spans mapped back to the caller's own bytes. The
  decode is capped at two rounds (enough for double-encoded `%2540`; not
  "decode until stable", which would make the normaliser an amplification vector
  on hostile input), is skipped entirely when the input holds no well-formed
  escape, and passes malformed escapes through verbatim rather than raising —
  the filter is fail-closed on exceptions, so a decode error would block an
  otherwise legitimate payment. Decoding is used for **matching only**: the
  returned string is still the caller's, so benign escapes are not rewritten and
  URL semantics are preserved (`%2F` is not `/`). Both `regex` and `nlp` modes
  are covered, as is `scan_dict`. Re-running the probe now reports 6/6 detected
  and 0/6 surviving. No published evaluation number moves — the corpus contains
  zero `%` characters.
- **MPA webhook response body was unbounded on the plain-httpx path**
  (CWE-400, audit finding F1 of 2026-07-19). `_MPA_RESPONSE_MAX_BYTES` was
  enforced while streaming inside `_post_pinned_https` but not on the
  `self._httpx.post()` branch, taken for an IP-literal webhook URL or with
  `dns_rebinding_protection` disabled; `resp.json()` then parsed an unbounded
  body. A hostile approver at such a URL could exhaust agent process memory. The
  cap is now applied on both branches before the response is verified or parsed.
  Reaching it requires operator-level misconfiguration *and* a hostile approver.

### Changed
- NLP-mode install instructions now name **`en_core_web_lg`**, not
  `en_core_web_sm`, in `README.md`, `docker/Dockerfile` (hash-pinned to the same
  wheel the deployed service uses), and the `ImportError` hint raised by
  `PIIFilter(mode="nlp")`. `en_core_web_lg` is what Presidio's default NLP engine
  loads and what the published evaluation used; the previous instructions
  produced an image in which `mode="nlp"` could not start.

## [0.11.0] — 2026-07-27

### Added
- **`CapabilityEnforcer` — `capability-grant@1` enforced on the payment path (E2 /
  CJ-EVAL Phase A+B).** A thin, **opt-in, default-off** `ScreeningPipeline` stage
  that makes each outgoing x402 payment prove it is authorised by a verified
  `presidio-hardened/capability-grant@1` chain **before** signing/transmission. It
  slots in between the trusted-wallet allowlist and the policy engine (`PII →
  trusted-wallet → capability → policy → replay → MPA`) — a pure predicate placed
  ahead of the stateful gates, so a block needs no compensating rollback. It
  **reuses** the released pieces rather than reimplementing them: `verify_chain` /
  `VerifiedGrantChain.check_payment` (per-call cap, endpoint prefix, validity
  window), `policy_config_from_chain`, and `decision_ref` for a block-time signed
  `payment-decision@1` DENY parent-linked to the chain's terminal `grant_hash`. Two
  modes: a *configured* pre-verified chain, or *per-call* verification of a
  presented chain. When unset, **no capability code runs and behaviour is
  byte-identical** to prior releases; no network I/O on any path. New
  `presidio_x402.capability_enforcer` module (`CapabilityEnforcer`, `StageTiming`),
  wired into `ScreeningPipeline` / `HardenedX402Client` via the additive
  `capability_enforcer=` parameter. `ScreeningPipeline.apply(stage_timings=…)`
  optionally reports the monotonic per-stage breakdown `redaction | capability
  verification | evidence write`. Measures the *released* grant@1 artifact
  end-to-end; ZK-tier numbers remain literature-cited (CJ-EVAL Phase C). See
  the harnesses under `experiments/`
  (`e2_replay.py`, `e2_chains.py`, `e2_violations.py` + `e2_violations.jsonl`).

## [0.10.1] — 2026-07-27

### Security
- **`DecisionRefEmitter` no longer leaks its signing key via `repr` (F1, CWE-312).**
  The Ed25519 private key in `signing_key` surfaced through the auto-generated
  dataclass `repr`, so debug logging of the emitter or any traceback holding it
  exposed key material. The field is now `field(repr=False)` — still required and
  readable by the signing path, but absent from `repr`/tracebacks/debug logs. A
  regression test asserts the key is not in `repr()`. (`asdict()` still emits the
  field — inherent to dataclasses; `repr` was the finding's exposure vector.)

## [0.10.0] — 2026-07-27

### Added
- **Treasury binding — `settlement-ref@1`, a signed off-chain join record.** A
  `payment-decision@1` record says *why* a payment was allowed but carries no
  transaction hash, so it cannot be reconciled against the settlement it
  authorized. The new artifact closes that gap: a signed `evidence-ref@1`
  envelope, under the same policy signer, committing to `{decision_ref, chain
  (CAIP-2), tx_hash, block_number, log_index}` and nothing else. It is
  deliberately **not** the on-chain anchor an earlier design sketched — an
  ERC-3009 settlement's calldata carries no decision digest, so a
  `calldata_digest` check would verify nothing, and a "decision precedes
  settlement" check compares the settlement's own block time with itself. The
  record asserts only what the signer can: *this decision, that transaction,
  signed*. The stronger pre-settlement on-chain commitment remains available as
  a future opt-in mode; it costs an extra chain transaction per payment.
- **`presidio_x402.treasury_binding` — fail-closed bundle export + offline
  verify, with a CLI.** `export` re-runs the *whole* decision-ref verification —
  signature included, which is why a trust store is a required argument rather
  than an optional one — and refuses to emit a bundle for an envelope that does
  not verify, a non-terminal `REFER` verdict, an out-of-bound caller identity
  string, out-of-domain settlement facts, or a join that would be signed by an
  identity other than the decision's own signer. `DENY` *is* exportable on
  purpose: a settlement that happened despite a DENY is the anomaly an auditor
  most needs to see. The bundle carries **no key material** — `trust_store_ref`
  names the signer and key id, and the verifier resolves both against its own
  pinned store, because a bundle-supplied public key would make verification
  trust-on-first-use and defeat the pin. The signing key is read from a file or
  `PRESIDIO_X402_EVIDENCE_KEY`, never from `argv`, which is world-readable in
  `ps` output. Exit 0 verified / 1 fail-closed with a distinct reason / 2 usage.
- **Client-side settlement-receipt capture (opt-in `settlement_writer=`).** The
  paid response's `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE` /
  `X-PAYMENT-RECEIPT` echo is parsed into rail-agnostic settlement facts and
  correlated with that payment's `decision_ref`. Documented honestly: **the echo
  carries the transaction hash and the network, not a block number and not a log
  index**, so those come back `null`, the record is flagged `"complete": false`,
  and completing them from a chain or indexer lookup is an operator step. They
  are required rather than optional because without a log index there is no key
  on which a ledger can enforce one-settlement-one-leg. Capture is strictly
  observational — it runs after the paid response is in hand, performs no
  network I/O, and cannot change a payment outcome. The `decision_ref` is
  captured through a request-local closure, never client state, so concurrent
  requests through one client cannot correlate a receipt with each other's
  decision.
- **Caller-identity value bounds on the export and verify paths.** `agent_id`,
  `actor.payment_signer`, `pay_to`, `resource_origin` and `mpa.approval_refs`
  are caller-supplied strings, and a wallet address is pseudonymous personal
  data to a GDPR-minded auditor. They are bounded by length and charset (no
  control, format, surrogate, private-use or unassigned code point — a charset
  bound, not an ASCII allowlist, so an international agent id stays legal). The
  bound is re-applied on read, so a bundle from a laxer producer still fails.
  This replaces the overclaim that the record is PII-free: only the `controls{}`
  block is structurally PII-free.
- **Bundle summary fields are cross-checked against the envelopes.** The
  top-level `decision_ref`, `settlement_ref`, `settlement_key` and `verdict` are
  a mirror of what the envelopes prove; verification never reads them and
  re-derives everything. But a consumer enforcing "one settlement, one leg" reads
  `settlement_key`, so a mirror that can disagree with what it mirrors is a trap
  — swapping in a settlement-ref for another transaction leaves a stale key
  naming the old one. A disagreement is now a distinct fail-closed reason
  (`summary_mismatch`), not a warning.
- **Cross-language conformance vectors** under
  `tests/conformance/treasury-binding/`, with `PROVENANCE.json` and a
  deterministic generator. They are the *normative* contract between this
  repository's Python canonicaliser and the sibling Rust one — x402 is Python,
  the ledger is Rust, and nothing is imported across that boundary, so the
  contract is the bytes. Covers the axes that can actually diverge: non-ASCII
  escaping (emoji, combining marks, U+007F, C0 controls), non-ASCII key ordering
  (equal by construction — pinned so a toolchain change cannot break it
  silently), lone surrogates, non-string object keys, integers past `i64::MAX`,
  floats, and the depth boundary at 128/129 with the depth definition pinned
  alongside it. Plus the two family negatives as complete signed envelopes: both
  verify cryptographically and both must still be rejected.

### Changed
- **`mica.canonical_bytes` now fails closed across its whole input domain.** A
  string carrying an unpaired surrogate raised a bare `UnicodeEncodeError` from
  the UTF-8 encode step — an interpreter accident escaping a boundary whose
  callers catch `EvidenceError` — and now raises `EvidenceError`. Non-string
  object keys are also rejected: `json.dumps` sorts integer keys *numerically*
  and only then stringifies them (`1, 2, 10`), while every sibling canonicaliser
  sorts the strings (`"1", "10", "2"`), which is a silent cross-language hash
  divergence. Neither change affects any valid input, so no emitted bytes move;
  the float guard and the key guard now share one walk instead of two.
- `ScreeningPipeline.apply()` accepts an optional `on_decision_ref` callback
  (additive keyword) so a caller can correlate the emitted decision-ref with a
  settlement observed later, without the pipeline holding per-payment state that
  concurrent calls would race on.
- `PaymentProtocolBinding` gains an *optional*, duck-typed
  `settlement_receipt(headers)` method. The gateway probes for it with `getattr`
  and skips capture when absent, so third-party bindings keep working unchanged.

### Fixed
- **Replay-fingerprint collision on high-precision amounts.** `_canonical_amount`
  stripped trailing zeros with `Decimal.normalize()`, a *context* operation bounded
  by the default 28-significant-digit precision. Any amount longer than that was
  silently rounded, so distinct amounts differing only past the 28th significant
  digit canonicalised to the same string and produced the same replay fingerprint —
  e.g. `…5555555` and `…5555556` (31 digits) both became
  `5555555555555555555555555556000`. Across 5000 distinct 31-digit amounts, 4994
  collided. `amount` originates in the server's 402 response and is therefore
  attacker-influenced. Impact is fail-closed (a distinct payment could be rejected as
  a duplicate) rather than a bypass. Canonicalisation is now context-free and exact.
  **Amounts of 28 or fewer significant digits are unaffected — verified byte-identical
  across 20 000 randomised inputs, so existing fingerprints do not change.** Found by
  the Atheris `_canonical_amount` harness.

### Added
- **Coverage-guided fuzzing of the canonicalisation and digest layer (Atheris).**
  Four property harnesses under `fuzz/`, exercised in CI on every push and pull
  request, time-boxed per harness. They assert the byte-determinism contracts the
  evidence layer rests on rather than merely reaching for coverage:
  `canonical_bytes` (determinism, JSON round-trip, type-aware injectivity, NFC/NFD
  non-collapse, float fail-closed via `EvidenceError`), `compute_fingerprint` and
  `_canonical_amount` (replay-guard canonicalisation), `compute_decision_ref`, and
  `compute_action_ref`. Fuzzing dependencies live in a separate `fuzz` extra —
  `pip install -e ".[fuzz]"` — and are not pulled in by `dev`. Atheris 3.x ships no
  cp310 wheel, so the fuzz job pins Python 3.12; the 3.10–3.13 test matrix is
  unchanged. Ruff now also lints `fuzz/`.

## [0.9.1] — 2026-07-14

### Security
- **Dependency audit remediation.** Added explicit minimum-safe floors for
  `click>=8.3.3` (PYSEC-2026-2132) and `setuptools>=83.0.0`
  (PYSEC-2026-3447), and refreshed `uv.lock` so the release-extra
  `pip-audit` gate resolves a clean graph.
- **Log exposure hardening.** The missing `X-PAYMENT` header warning no longer
  includes the request URL, avoiding accidental clear-text logging of
  PII-bearing paths or query strings. Regression coverage asserts that
  email/token-shaped URL material is omitted.

### Changed
- Updated the pinned `astral-sh/setup-uv` GitHub Action from v8.3.0 to v8.3.2.

## [0.9.0] — 2026-07-05

### Added
- **Capability certificates (`presidio-hardened/capability-grant@1`).** A
  signed, offline-verifiable, attenuable spending grant format for turning
  operator policy into a portable capability chain. Grants use the family
  canonical JSON profile, detached Ed25519 signatures, SHA-256 content
  addressing, float-free amount encoding, monotone caveat attenuation, strict
  expiry, and a `PolicyConfig` bridge for admitted chains.
- **Decision-ref emission (`presidio-hardened-x402/payment-decision@1`).** A signed,
  portable, offline-verifiable record of one payment decision — the per-control gate
  verdicts (`pii → trusted_wallet → policy → replay → mpa`), hashed inputs, and the
  effective policy hash bound into the family `evidence-ref@1` envelope, with a thin,
  recomputable `decision_ref` correlation id (Pillar II of the Computational
  Jurisprudence program). New `presidio_x402.decision_ref` module: `DecisionRefEmitter`,
  `build_payment_decision_content`, `build_decision_evidence`, `compute_decision_ref`,
  `verify_decision_ref`, `f_controls`, `ControlResults`, file/null writers, and an
  offline CLI verifier (`python -m presidio_x402.decision_ref`). Emission is **opt-in
  via `HardenedX402Client(decision_ref_emitter=...)` and off by default** — behaviour is
  byte-identical to prior releases when unset, and there is no network I/O on the emit
  path. The verifier fails closed with distinct reasons (hash mismatch, non-recomputable
  verdict, self-approval `signer_equals_runtime`, unknown signer, bad signature, broken
  parent linkage) and, when the policy came from a `capability-grant@1` chain, checks
  provenance linkage to the chain's terminal `grant_hash`. PII-freedom is structural: the
  record carries only hashes and entity-type labels, never a raw metadata string; the
  `offer_hash` is the SHA-256 digest of the raw 402 offer bytes as received and is omitted
  with `offer_hash_absent: "not-retained"` when those bytes are unavailable. Wire format
  pinned by `tests/conformance/decision-ref/`.

## [0.8.1] — 2026-06-29

### Fixed
- **`pii_filter.py` — PHONE span boundary.** The structural phone pattern's
  leading `\b` with an optional `\(?` truncated parenthesized / `+1` numbers
  (`(415) 555-0182` matched as `415) 555-0182`), leaving the leading `(`
  un-redacted and mis-aligning the redaction span. The area code is now matched
  as a whole unit (`(NNN)` or `NNN` + separator) with digit lookarounds. Full
  forms are captured; no change to credit-card / SSN matching.

## [0.8.0] — 2026-06-29

PII-completeness, byte-determinism, and supply-chain hardening (library). The
headline change: NLP mode is now a structural **superset** of regex, so the
high-accuracy engine can no longer silently miss the structured identifiers
(SSN, phone, credit card, …) that the zero-setup regex engine already caught.

### Added
- **`screen_ref` leg** for composed-envelope screening pointers — a signed,
  PII-free screening verdict block that other parties can canonicalize and
  countersign alongside their own evidence refs.

### Changed
- **`pii_filter.py` — NLP mode is a superset of regex.** `mode="nlp"` now
  registers the structural pattern recognizers (`US_SSN`, `PHONE_NUMBER`,
  `CREDIT_CARD`, `EMAIL_ADDRESS`, `IBAN`, `IP_ADDRESS`) on top of the spaCy NER
  pipeline, so it detects every entity regex mode does *plus* the NER entities.
  Previously a bare `AnalyzerEngine` scored some structured identifiers below
  threshold and let them through. The default zero-setup `mode="regex"` is
  unchanged; `mode="nlp"` still requires the spaCy model extra.

### Security
- **`action_ref.py`** rejects empty entity-type sets and NFC-normalizes its
  fields before hashing, closing two byte-determinism gaps so the same action
  always yields the same `action_ref` (audit F1/F2).
- **Log hygiene:** the missing-payment-header warning redacts the resource URL
  before logging, so a PII-bearing URL cannot reach a log sink.
- **Supply chain:** weekly OpenSSF Scorecard workflow + README badge; Scorecard
  Token-Permissions / SAST / Signed-Releases / Branch-Protection remediations;
  SLSA Build L3 provenance documented.
- **Independent multi-round security audit** of the v0.8.0 release cycle —
  library scope cleared (PII recognizer completeness, `action_ref` determinism,
  log hygiene, supply chain) with no Critical/High/Medium findings; see
  [`SECURITY-AUDIT-2026-06-29-v0.8.0.md`](SECURITY-AUDIT-2026-06-29-v0.8.0.md).

## [0.7.0] — 2026-06-21

Market-based SLO enforcement (library). The agent becomes an economic actor that
pays for capacity upgrades when infrastructure degrades — but only on a
cryptographically **verified** degradation signal. The empirical evaluation,
cs.DC preprint, and a real/mock capacity provider are tracked separately on the
publication track and are not part of this library release.

### Added
- **`slo_broker.py`** — `SLOPaymentBroker`: wraps `HardenedX402Client`; on a
  verified `SLOTrigger` applies cooldown + tier escalation + per-event/daily caps,
  buys capacity via a pluggable `CapacityProvider` (default `X402CapacityProvider`),
  and emits `SLO_PAYMENT_TRIGGERED` / `SLO_PAYMENT_BLOCKED` audit events. Decisions
  are serialized (`asyncio.Lock`) so concurrent triggers cannot both pass cooldown.
- **`slo_policy.py`** — `SLOPaymentPolicy(PolicyConfig)`: `latency_threshold_ms`,
  `max_per_slo_event_usd`, `cooldown_seconds`, `max_daily_slo_usd`,
  `tier_escalation_rules`. As a `PolicyConfig` subclass, SLO spend also counts
  against the ordinary budgets (shared ledger).
- **`arch_translucency_adapter.py`** — `ArchTranslucencyAdapter` + `SLOTrigger`:
  fail-closed gate that accepts a degradation signal only when content↔hash and
  signature↔trusted-signer both verify (`mica.verify_ref`), with an optional signer
  allow-list and an overridable `field_map`.
- **Provisioning PII entities** — opt-in `WORKLOAD_CLASS`, `DATA_CLASSIFICATION`,
  `QUERY_PATTERN` (`PROVISIONING_ENTITIES`) redact workload context before it reaches
  a third-party compute provider. Default PII behaviour is unchanged.

### Security
- **T-SLO-1 (spending drain):** the SLO trigger is an *authorization, not a metric* —
  a spoofed or misconfigured degradation signal cannot trigger a payment because it
  carries no valid signature. Cooldown + caps are defence-in-depth.
- **T-SLO-2 (workload-metadata leakage):** provisioning PII entities (above).
- **T-SLO-3 (vendor lock-in):** pluggable `CapacityProvider` registry.
- **Third-party audit remediation:** production-tree conformance checks no longer use
  bare `assert`, CI now runs `pip-audit` across release extras, and the v0.7.0 audit
  remediation record is included in the source tree.

### Notes
- Validated end-to-end against the real `presidio-hardened-arch-translucency`
  evidence producer + signing-bridge sidecar (degrade → sign → verify → pay; wrong
  key rejected). The public wire contract remains pinned by the vendored
  `evidence-ref@1` vectors and the v0.7.0 audit remediation record.

## [0.6.0] — 2026-06-21

The production-hardening and evidence-substrate release. v0.6.0 closes the
v0.6.0 hardening payload, records human-pentest retest closure with no open
Critical/High/Medium findings, and keeps prompt-injection / agent-bound response
scanning issue #23 deferred outside this release.

### Added
- **Enterprise remote audit sinks** (`audit_sinks.py`): `S3AuditWriter`,
  `SplunkAuditWriter`, `DatadogAuditWriter`, and `MultiAuditWriter` provide
  bounded, fail-safe fan-out to object storage and SIEM/log-intake targets. The
  Splunk sink requires HTTPS HEC URLs; the Datadog sink validates the `site`
  hostname component.
- **OpenTelemetry spans** for security-control activations. The optional `[otel]`
  extra adds `opentelemetry-api`; absent the extra, span creation is a no-op.
- **Policy hot-reload**: `PolicyEngine.update_config()` and
  `HardenedX402Client.update_policy()` allow thread-safe runtime policy swaps
  without reconstructing the client.
- **Per-tenant replay namespaces** in `ReplayGuard`, preserving replay isolation
  for multi-tenant deployments that share Redis.
- **Hard startup gates** for production key material:
  `PRESIDIO_X402_REQUIRE_CHAIN_KEY=1` and
  `PRESIDIO_X402_REQUIRE_FINGERPRINT_KEY=1` hard-fail when stable keys are absent.
- **Latency SLO CI gate**: regex PII p99 is benchmarked and fails CI above the
  50 ms budget.
- **All-matrix coverage upload**: Codecov now receives coverage for each Python
  matrix leg instead of Python 3.12 only. This closes GitHub issue #49 when the
  v0.6.0 branch merges.
- **SLSA/OIDC release hardening**: the publish workflow uses PyPI Trusted
  Publishing, generates a CycloneDX SBOM, attaches release assets only after
  successful PyPI publish, and creates build provenance attestations.
- **Docker supply-chain pinning**: `tools/docker/Dockerfile` digest-pins the
  Python base image and installs the spaCy model from a hash-pinned wheel.
- **Human pentest spec and retest evidence** are recorded in the internal
  security-audit artifacts. Both Medium findings from the pentest protocol were
  remediated and retested.
- **Action reference primitive**: `compute_action_ref()` and
  `format_action_ref_timestamp()` expose deterministic action-ref derivation for
  pre-execution decision trails.
- **MiCA/EU evidence module** (`mica.py`, session-3 T3): emits Ed25519-signed
  (or HMAC-SHA256) compliance-supporting evidence in the cross-repo
  `presidio-hardened/evidence-ref@1` wire format over a verified audit window.
  The obligation map is data with per-entry legal basis, verification status,
  confidence, and deployment-flag conditions (MiCA Art. 68(8)/(9), DORA
  Arts. 9/17, GDPR Art. 5(1)(c); opt-in MiCA Art. 92(1) PPAET input and DORA
  Art. 9(4) MPA items). Honest-claims enforcement: attestations are emitted only
  when the audit window evidences them; an explicit TFR Art. 14(4)
  layer-separation record prevents redaction-vs-travel-rule overclaiming; AMLR
  citations are absent until article-level verification (guarded by test).
  Fail-closed throughout: broken audit chain, missing key, empty window, or
  missing deployment flags refuse to sign. Research memo with per-claim
  verification status: `docs/mica-obligations.md`. New optional extra
  `[evidence]` (cryptography>=48.0.1); HMAC mode needs no extra. Public API:
  `build_evidence`, `Obligation`, `OBLIGATION_MAP`, `EvidenceError`.
- **Evidence read path**: `verify_ref`, `verify_ed25519`, `verify_hmac`,
  `load_trust_store`, and `parse_document` verify the vendored
  `evidence-ref@1` vectors fail-closed with trust-store rotation support.

### Changed
- Amount parsing and policy ledgers now use `Decimal` internally to avoid float
  drift around spending-policy boundaries.
- The CrewAI optional extra remains intentionally empty until CrewAI's unresolved
  `chromadb` CVE has a fixed version; the adapter stays importable for
  integrators who install and audit CrewAI separately.

### Fixed
- Hosted screening client 200 responses are now validated for top-level object
  shape, bounded string redacted fields, bounded string entity types, and bounded
  entity counts.
- `verify_ref()` now returns `False` instead of raising for malformed raw trust
  entries, matching the documented fail-closed boolean contract.
- Regex-mode credit-card redaction now catches common dashed, spaced, and
  Unicode-hyphen-normalized card numbers in `resource_url`, `description`, and
  `reason`.

### Security
- Added explicit minimum-safe dependency floors for `urllib3>=2.7.0`,
  `cryptography>=48.0.1`, and `idna>=3.15`; project-scoped and all-extras
  dependency audits report no known vulnerabilities.
- Release workflow actions are pinned to immutable commit SHAs.
- Issue #23 (third-party prompt/content injection into agent-bound envelopes) is
  explicitly deferred and remains open; it is not a v0.6.0 release blocker.

## [0.5.0] — 2026-06-12

The OEM embed-kit release (session-3 T1+T2). Includes everything previously
listed under Unreleased (MPA freshness binding, sink-level redaction, F1/F2
hardening) — folded into this version. Founder-signed release pending.

### Added
- **Rail-agnostic screening core:** `core.ScreeningPipeline` — the four-control
  sequence (PII → trusted-wallet → policy → replay → MPA, with audit and
  speculative-commit rollback) extracted verbatim from the gateway. Operates on
  `PaymentDetails` alone; contains no payment-protocol assumptions. Behaviour,
  audit events, metrics, and exceptions are byte-identical to v0.4.0.
- **Binding layer:** `bindings/x402.X402Binding` owns everything x402-specific
  (402 status, `X-PAYMENT` header, scheme `exact`, `accepts[]` parsing with the
  F-04/F1 hardening). New `PaymentProtocolBinding` protocol in `_types`;
  `HardenedX402Client(binding=...)` accepts a custom rail binding — the hedge
  against payment-rail fragmentation (Stripe ACP/Tempo, AP2).
- `PIIFilter.scan_fields(mapping)` — rail-agnostic generalisation of
  `scan_payment_fields` for bindings with different metadata field names.
- **Partner conformance suite:** `python -m presidio_x402.conformance` — 7
  end-to-end checks (API surface, pre-signing redaction, fail-closed PII block,
  policy block, replay + rollback, audit-chain integrity incl. tamper
  detection, binding parse hardening). No network; exit 0/1. Runs in CI on
  every push and intended for OEM partners' CI on every upgrade.
- **SEMVER.md** — public-API definition, pre-1.0 semver profile, behavioural
  security invariants that outrank API stability, partner pin guidance.
- Integration quickstarts: `docs/quickstarts/{coinbase-cdp,langchain,crewai}.md`.
- SBOM job (CycloneDX) in CI; conformance-suite step in the test matrix.

### Fixed
- `ComplianceReport` chain verification now resolves the chain key live from
  the `audit_log` module instead of a value snapshot taken at import. The
  snapshot silently desynced writer and verifier when the key changed after
  import (module reload), failing the chain check on untampered logs. Found by
  the new partner conformance suite running inside the full pytest matrix.

### Changed
- `gateway.py` is now a thin composition of `ScreeningPipeline` + the configured
  binding. All pre-v0.5.0 import paths keep working, including the grandfathered
  gateway aliases (`_parse_402_header`, `_HEADER_PAYMENT`, `_SUPPORTED_SCHEME`,
  `_amount_to_usd`) — kept until v1.0.0 per SEMVER.md.
- Roadmap re-slotted: the previously planned v0.5.0 scope (multi-tenant key
  scoping, enterprise audit sinks, SLSA L3, key-env startup gates) moves to
  v0.6.0; the SLO payment broker moves to v0.7.0. Rationale: OEM outreach (Q3)
  needs the embed kit first; see PRESIDIO-REQ.md.
- **BREAKING (crypto-mode MPA):** countersignatures are now freshness-bound. The
  wire format is `"<unix_ts>:<hmac_hex>"` and the signed payload includes the
  approver's timestamp; the engine rejects signatures outside the new
  `MPAConfig.max_signature_age_seconds` window (default 300s). This prevents a
  captured countersignature from being replayed for an identical payment once the
  ReplayGuard TTL elapses (F-8, audit 2026-06-03). Approvers should produce
  signatures with the new `build_countersignature()` helper; bare-hex signatures
  from prior versions no longer validate.

### Added
- `mpa.build_countersignature(shared_secret, details, amount_usd)` — public
  helper that produces the timestamped crypto-mode countersignature.
- Sink-level secret redaction: `install_log_redaction()` attaches a
  `RedactingFilter` (`SecretRedactor`) to every logger in the `presidio_x402`
  namespace at import time, scrubbing API keys, bearer tokens, and 32-byte hex
  key/signature material from log records before they reach any handler. Wallet
  *addresses* (20-byte) are intentionally preserved. Closes the call-site-only
  redaction gap flagged by the third-party family audit (rec R2, 2026-06-06).

### Security
- Harden `_parse_402_header` against non-dict `accepts[]` entries. A hostile 402
  server sending a primitive (e.g. `{"accepts": ["exact"]}`) previously raised an
  uncaught `AttributeError` that bypassed the sanitised audit path; non-dict
  entries are now skipped and surface as the structured "No supported payment
  scheme" `X402PaymentError` (F1, audit 2026-06-07; CWE-20).
- `PIIFilter.scan_dict` now scans and redacts string **keys** in addition to
  values. PII embedded as a dict key (e.g. `{"alice@example.com": ...}`) in the
  server-controlled `extra` field previously passed through unredacted to MPA
  webhooks and the audit log (F2, audit 2026-06-07; CWE-200).
- Add explicit `idna>=3.15` floor (previously only transitive via httpx) to
  evict CVE-2026-45409 on a fresh resolve (defense-in-depth; family audit rec R3).
- Pin all GitHub Actions in CI/CodeQL workflows to commit SHAs (was floating
  `@v6`/`@v7` tags), closing a supply-chain tag-mutation vector. Dependabot's
  `github-actions` ecosystem keeps the pins current (config audit, 2026-06-07).

### Added (packaging)
- Top-level `LICENSE` file (MIT) so GitHub detects the license badge; the
  package already declared `license = "MIT"` in `pyproject.toml` (config audit).

### Documentation
- `SECURITY.md` now documents which security controls are automatic vs. opt-in,
  removing ambiguity in the prior controls list (family audit rec R5).

## [0.4.0] — 2026-05-17

The screening-api release. Pairs the published `screen.presidio-group.eu`
service (deploy 2026-04-20) with the library `remote_screening=True` mode.

### Added
- `screening_client.ScreeningClient` — httpx-injectable client for the hosted
  Presidio screening service; opt-in via `HardenedX402Client(remote_screening=True)`.
- Per-origin `pay_to` allowlist in `gateway.py` (chain-06 mitigation).

### Changed
- `compute_fingerprint` now canonicalises `pay_to` (lowercase) and `currency`
  (uppercase) before HMAC, closing the case-variant replay-bypass surface (F1,
  audit 2026-05-17).
- `audit_log` now logs at ERROR when `PRESIDIO_X402_CHAIN_KEY` is unset,
  matching the existing `replay_guard` pattern (F2, audit 2026-05-17).
- Replay fingerprint canonicalisation switched from pipe-joined string to
  JSON-array encoding to avoid server-controlled-`resource_url` collisions
  (F-D, audit 2026-05-10).
- Replay detection event now emits at ERROR with a structured `extra` payload
  for SIEM correlation (F-E, audit 2026-05-10).
- Bandit SAST step in `tools/.github/workflows/codeql.yml` no longer uses
  `--exit-zero`; MEDIUM+ findings at MEDIUM+ confidence now block CI (F-C,
  audit 2026-05-10).

### Security
- New length cap on the `X-PAYMENT` header (64 KiB) before `json.loads`,
  blocking client-side DoS from hostile 402 servers (F3, audit 2026-05-17).
- Outbound MPA HMAC + response-side `compare_digest` validation closes the
  chain-07 SSRF surface (F-A/F-B, audit 2026-05-03).
- PII filter `scan_dict` now covers the `extra` metadata dict on
  `PaymentDetails`, closing the chain-04 / F-A surface (audit 2026-05-03).
- Dependency bumps: `urllib3` 2.6.3 → 2.7.0 (CVE-2026-44431, CVE-2026-44432),
  `langsmith` 0.7.32 → 0.8.4 (CVE-2026-45134), `python-multipart` 0.0.26 →
  0.0.27 (CVE-2026-42561), `langchain-core` 1.3.0 → 1.3.3 (CVE-2026-44843),
  `python-dotenv` 1.1.1 → 1.2.2 (GHSA-mf9w-mj56-hr94).

### Notes
- 274 tests pass on Python 3.10 / 3.11 / 3.12 / 3.13.
- 8 adversary chains dispositioned per `adversary-attack/README.md` (3 CLOSED,
  3 MITIGATED-config, 2 PARTIAL with residual scope deferred to v0.5.0).
- Two configuration env vars are required for full security posture in
  multi-replica / persistent deployments: `PRESIDIO_X402_FINGERPRINT_KEY` and
  `PRESIDIO_X402_CHAIN_KEY`. Both fall back to per-process keys with ERROR-level
  startup logs; hard startup-gates are queued for v0.5.0.

## [0.3.0] — 2026-04 (no changelog entry kept)

Multi-party authorisation engine (`MPAEngine`), policy-as-code JSON Schema
(`x402_policy_schema.py`), Prometheus metrics (`MetricsCollector`), Helm chart
and Docker sidecar image. See `git log v0.2.0..v0.3.0` for detail.
