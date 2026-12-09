# Transmission experiment

What reaches the facilitator? An end-to-end run on the reference x402 SDK
(PyPI `x402==2.30.0`), under v1 and v2 delivery, with and without client-side
screening. Verification and settlement go through the SDK's own facilitator code.
The experiment records the raw bytes of every message sent to the resource server
and to the facilitator.

## Run

```bash
UV_CACHE_DIR=$TMPDIR/uvcache uv sync -p 3.13 --extra dev --extra nlp --extra schema --extra experiments
# en_core_web_lg 3.8.0 must be installed in .venv for --pii-mode nlp

.venv/bin/python -m experiments.transmission.run_transmission --pii-mode regex
.venv/bin/python -m experiments.transmission.run_transmission --pii-mode nlp

# Gateway arms against the offer-parsing branch of presidio_x402 (sibling checkout)
PYTHONPATH=../public-parsing/src .venv/bin/python -m experiments.transmission.run_transmission \
    --pii-mode regex --gateway-offer-parsing
PYTHONPATH=../public-parsing/src .venv/bin/python -m experiments.transmission.run_transmission \
    --pii-mode nlp --gateway-offer-parsing
```

`--pii-mode` is required and has no default. `nlp` is the paper's recommended
configuration: `mode=nlp`, the six swept entity types, `min_score=0.5`. `regex`
uses the same entity list; PERSON is then unsupported. In nlp mode the harness
makes `tldextract` (used by presidio-analyzer's email recogniser) snapshot-only
(`suffix_list_urls=()`, no cache), so it makes no network attempt.

Outputs in `experiments/results/`:

| file | content |
|---|---|
| `transmission_results_{regex,nlp}.json` | every message (raw bytes as text), byte length, PII found per view, facilitator verify/settle result, chain calls, diffs vs `reference` |
| `transmission_summary_{regex,nlp}.md` | headline table (what the facilitator received), per-message tables, diffs |
| `transmission_results_gateway_offer_parsing_{regex,nlp}.json` / `transmission_summary_gateway_offer_parsing_{regex,nlp}.md` | the same for the offer-parsing gateway arms |

Test: `tests/test_transmission_experiment.py`. It checks the headline
invariants in regex mode. It also checks that each committed result file equals
a fresh run once volatile fields are normalised. The nlp and offer-parsing
checks are skipped when the spaCy model or the sibling checkout is missing.

## Scenarios

All values are synthetic: `Jane Doe`, `jane.doe@example.com`, DOB `1980-03-14`,
and `202-555-0143` (a fictional 555-01xx number).

| scenario | versions | request | server description | v1 `resource` |
|---|---|---|---|---|
| `p1_url` (URL-only control; the headline) | v1, v2 | `GET /api/records?patient=Jane%20Doe&email=jane.doe@example.com` | neutral: `Laboratory results (JSON)` | full request URL |
| `p1_url_v1path` | v1 | same | neutral | origin + path, no query |
| `p1_url_desc` | v1, v2 | same | `Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143` | full request URL |
| `p2_path_bazaar` | v2 | `GET /api/patients/Jane%20Doe?email=...`, route `GET /api/patients/[name]` declaring the Bazaar extension | neutral | n/a |

In the reference SDK the description is set per route (`RouteConfig.description`),
not per request. A description that names a patient therefore implies a route per
patient, which is why the URL-only control is separate.

### What legacy v1 middleware put in `resource`

The 2.30.0 Python SDK has no v1 resource server, so the two v1 variants follow
the legacy packages. These were checked against package code downloaded from
PyPI and npm; I did not check the git history.

| package | expression | query string |
|---|---|---|
| PyPI `x402==1.0.0`, `x402/fastapi/middleware.py:97` | `resource or str(request.url)` | included |
| PyPI `x402==1.0.0`, `x402/flask/middleware.py:174-181` | `X-Original-URI` header, else `config["resource"] or request.url` | included |
| npm `x402-hono@1.2.0`, `dist/cjs/index.js:60-68` | `c.req.url`, or the forwarded proto/host + `pathname` + `search` | included |
| npm `x402-express@1.2.0`, `dist/cjs/index.js:58` | `` `${req.protocol}://${req.headers.host}${req.path}` `` | excluded (`req.path`) |
| npm `x402-next@1.2.0`, `dist/cjs/index.cjs:323` | `` `${protocol}//${host}${pathname}` `` | excluded |

No v1 or v2 schema has a `reason` field, so none is exercised.

## Components (all in-process, no sockets)

| component | v2 | v1 |
|---|---|---|
| Resource server | SDK `x402ResourceServer` + `register_exact_evm_server` + SDK FastAPI `payment_middleware`, served by `httpx.ASGITransport` | `build_v1_app`, a reconstruction from SDK v1 schema models (the SDK says "V2 only (no server-side for V1)"). It answers 402 with a `PaymentRequiredV1` body, accepts the `X-PAYMENT` retry, and posts its own `PaymentRequirementsV1` to /verify and /settle |
| Facilitator | SDK `x402Facilitator` + `register_exact_evm_facilitator` (exact/EVM, v2 and v1) behind `httpx.MockTransport`, which records each request. The chain is `StubChain` | same |
| Client | SDK `x402Client` + `register_exact_evm_client` + `x402AsyncTransport` | same |
| Network / asset | exact, `eip155:84532`, Base Sepolia USDC, $0.01 | exact, `base-sepolia`, same asset |

What the SDK facilitator checks here, all in SDK code:

- scheme and network;
- the EIP-712 domain is present;
- the recipient equals `payTo`;
- the amount equals the requirement;
- the validity window (`validBefore` ≥ now + 6 s, `validAfter` ≤ now);
- the EIP-3009 signature, recovered locally by ecrecover against the payer, since the payer is an EOA;
- the asset has bytecode;
- a simulated `transferWithAuthorization`.

`settle` re-verifies, then calls `write_contract` and waits for the receipt.

What `StubChain` decides, as a stand-in for chain state:

- the asset has code and the payer does not;
- the simulated or executed transfer succeeds if the token address is right, the nonce is unused and the balance is sufficient;
- the receipt has status 1 and `logs=None`, so the SDK skips its Transfer-event check.

EIP-1271, ERC-6492 and Permit2 paths are not modelled.

The SDK caches "asset is a contract" for the whole process. The harness resets
that cache per run (`reset_asset_contract_cache`) so every run makes the same
chain reads.

The `tamper_sig` arm is a negative control: one changed hex digit in the
signature is rejected (`invalid_exact_evm_payload_signature`) on both v1 and v2.
`PaymentPayload.resource` and `extensions` are neither signed nor checked by the
exact/EVM facilitator.

One SDK client override: `HTTPFacilitatorClient.get_supported` builds its own
`httpx.Client` and ignores the configured one. The harness overrides that single
factory method (`_get_sync_client`).

Keys: payer `keccak256("presidio-hardened-x402 transmission experiment throwaway key")`
and facilitator `keccak256("... facilitator key")`. Both are fixed and public and
never funded. The SDK draws a fresh EIP-3009 nonce every run, and the validity
window depends on the clock; those fields, the signature and the tx hash are
normalised for the diffs and the reproducibility test.

## Arms

| arm | what it does | how |
|---|---|---|
| `reference` | SDK default. In v2 the client echoes the server's `ResourceInfo` and `extensions` | no hooks |
| `omit` | v2: drop `resource`. v1: nothing to drop (`PaymentPayloadV1` has no metadata) | `on_after_payment_creation`, mutating `context.payment_payload` in place |
| `redact` | v2: `resource.url` and `resource.description` through `presidio_x402.PIIFilter` (paper configuration). v1: nothing to redact | same hook |
| `block` | `PIIFilter` scans the offer (v2 `ResourceInfo`; v1 `resource` and `description`). Any detection aborts: no payment and no retry | `on_before_payment_creation` returning `AbortResult` |
| `presidio_gateway` | `presidio_x402.HardenedX402Client` from this checkout (redact mode), recorded as is | `HardenedX402Client(httpx_client=...)` |
| `tamper_sig` | negative control: one hex digit of the signature changed | after-creation hook |
| `omit_all` (v2) | drop `resource` **and** `extensions` | after-creation hook |
| `omit_all_builder_code` (v2) | `omit_all`, with the SDK's `BuilderCodeClientExtension("bc_probe")` registered | after-creation hook + `register_extension` |
| `oracle_redact` (v2) | replace every known synthetic value, plain or percent-encoded, in `resource` and `extensions`. This is an upper bound for any filter | after-creation hook |
| `gateway_echo` / `gateway_omit` / `gateway_redacted` (offer-parsing mode only) | offer-parsing `HardenedX402Client` (redact mode). Its signer builds the payload with the SDK. v2 resource and extensions are the server's originals (echo), absent (omit), or a `ResourceInfo` from the gateway's redacted `resource_url`/`description`/`mime_type` with no extensions (redacted) | `make_gateway_signer`: `x402Client.create_payment_payload` on a `PaymentRequired` rebuilt from `PaymentDetails` |

Why the hooks mutate in place: the SDK ignores the return value of an
after-creation hook, and no hook can replace the payload. In exact/EVM the
signature covers only the EIP-3009 authorisation, so changing `resource` does not
invalidate it; the SDK facilitator accepts the result.

After the hooks, `_enrich_payment_payload_with_extensions_async`
(`x402/client_base.py:727-756`) runs. If any ClientExtension is registered, it
re-merges `payment_required.extensions` into the payload. That undoes an
`extensions` omission made in the hook: arm `omit_all_builder_code` shows the
Bazaar `pathParams` arriving at the facilitator again. Omitting `resource`
survives the re-merge.

## Extensions

Altering a server-advertised extension `info` field is rejected: the resource
server's `validate_extensions` subset check returns `extension_echo_mismatch`,
before any facilitator call. Dropping `extensions` passes.

Bazaar copies the concrete path value of a parameterised route into
`extensions.bazaar.info.input.pathParams`, and the client echoes it to the
facilitator.

Omitting `resource` also degrades discovery. The SDK's Bazaar facilitator
extension (`x402/extensions/bazaar/facilitator.py`, `extract_discovery_info`,
about lines 665-737) takes the catalogue URL from `payload.resource.url` (query
and fragment stripped, or replaced by `routeTemplate`). It takes the description,
mimeType and service metadata from `payload.resource` in v2. In v1 it takes
`resource`, `description` and `mimeType` from the requirements.

## String search (`find_pii`)

Each table cell lists the views of a message in which a value appears:

- `raw`: an exact, case-sensitive substring.
- The other views are case-folded:
  - `ci`: case-insensitive raw;
  - `pct`: percent-decoded (`unquote` / `unquote_plus`);
  - `pct2`: decoded twice;
  - `json`: after `\uXXXX` unescaping;
  - `b64`: decoded base64, for the `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`, `X-PAYMENT` and `X-PAYMENT-RESPONSE` headers by name at any length, plus any other base64 token of 24 characters or more;
  - `b64+pct`: base64 then percent-decoded;
  - `digits`: every non-digit removed (`phone_digits` only).
- The name is also searched by part (`first`, `last`) as whole words. A part
  can match inside the email address (`jane.doe@...`).

The request to the resource server always carries the query-string identifier in
its request line. That holds in every arm that sends a request, including
`block`, because the first request goes out before the offer can be seen.

## Limitations

- In-process transports. A message's "raw bytes" are an HTTP/1.1 serialisation of
  the httpx `Request`: request line, `headers.raw` and body. The facilitator body
  bytes are exactly what httpx encoded. Nothing was captured on a real socket.
- Chain state is a stub. Balance, nonce state, asset bytecode and the receipt
  are decided by `StubChain`, not by a node; the Transfer-event check is skipped
  (`logs=None`).
- The v1 resource server is reconstructed, because the reference Python SDK no
  longer ships one.
- The hooks mutate the payload in place, which the SDK does not document as an
  API.
- The PII filter's detection is reported as observed. In nlp mode no URL-position
  name is recognised as PERSON. The surname disappears from the `p1_url`
  redacted URL only because the EMAIL span covers `Doe&email=...`.
