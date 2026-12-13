# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.17.x  | ✓ (latest release; Python 3.11+) |
| 0.16.x  | ✓ |
| 0.15.x  | ✓ |
| 0.14.x  | ✓ |
| 0.13.x  | ✓ (last line supporting Python 3.10) |
| 0.12.x  | ✓ |
| 0.11.x  | security fixes only |
| 0.10.x  | security fixes only |
| 0.9.x   | security fixes only |
| 0.8.x   | security fixes only |
| 0.7.x and older | security fixes only |

## Reporting a Vulnerability

Please report security vulnerabilities by opening a private GitHub Security Advisory
(via the "Security" tab → "Report a vulnerability") rather than a public issue.

Include:

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

You will receive an acknowledgement within 5 business days. We aim to release a patch
within 30 days of a confirmed vulnerability.

**Credit.** We credit reporters of valid vulnerabilities by name in the published
GitHub Security Advisory and in the `CHANGELOG.md` entry for the fix, unless the
reporter asks to remain anonymous.

## Security Controls

presidio-hardened-x402 provides the following security controls for x402 payments:

1. **PII redaction** — Presidio-based detection and redaction of personal data from payment
   metadata fields before blockchain commit
2. **Spending policy enforcement** — Per-agent, per-endpoint, and per-time-window budget
   limits enforced before payment execution
3. **Replay detection** — HMAC-SHA256 fingerprinting of canonical payment fields with TTL
   deduplication to prevent duplicate payments
4. **Audit logging** — HMAC-chained JSON-L audit trail for every payment attempt
5. **Multi-party authorization (MPA)** — n-of-m approval requirement for high-value payments,
   via webhook or HMAC-SHA256 cryptographic countersignature modes (v0.3.0+)
6. **Prometheus metrics** — Structured telemetry for all security control activations,
   enabling real-time alerting on policy violations, PII detections, and replay attempts (v0.3.0+)
7. **Enterprise audit sinks** — Optional S3, Splunk HEC, and Datadog audit writers
   with bounded buffers and TLS enforcement (v0.6.0+); from v0.17.0 injected clients
   must verify TLS too, batches are bounded by bytes, and a record the remote rejects
   on its own is dropped (size logged, never content) instead of blocking the rest
8. **Evidence verification** — Signed `evidence-ref@1` emission and trust-store-backed
   verification for compliance-supporting audit windows (v0.6.0+)

### Automatic vs. opt-in controls

To avoid over-claiming, the table below states exactly which controls are applied
automatically by `HardenedX402Client` on every payment flow and which require
explicit configuration by the integrator. Controls marked **opt-in** are *not*
active unless you enable them.

| Control | Mode | How to enable |
|---------|------|---------------|
| PII detection + redaction of payment metadata | **Automatic** | On by default (`pii_action="redact"`); `regex` engine, zero-setup |
| `pii_action="block"` / `"warn"` instead of redact | Opt-in | Pass `pii_action=` to the client |
| spaCy NER (`nlp`) PII engine | Opt-in | Install `presidio-hardened-x402[nlp]` + set the regex/nlp mode flag; `regex` is the default |
| Spending-policy enforcement | **Automatic when a policy is set** | Pass `policy={...}`; with no policy, no budget limits are enforced |
| Replay detection | **Automatic** (in-memory) | On by default; set `PRESIDIO_X402_FINGERPRINT_KEY` + the Redis backend for cross-process durability |
| Audit logging (HMAC-chained JSON-L) | **Automatic when an audit writer is set** | Provide an `audit_writer`; set `PRESIDIO_X402_CHAIN_KEY` for a stable chain key (else per-process key + ERROR log) |
| Multi-party authorization (MPA) | Opt-in | Construct and pass an `MPAEngine` |
| Hosted screening service | Opt-in | `remote_screening=True` + a `screening_client` (local regex still runs as backstop) |
| Prometheus metrics | Opt-in | Install `prometheus-client` and wire a `MetricsCollector` (graceful no-op when absent) |
| OpenTelemetry spans | Opt-in | Install `[otel]` and configure an exporter; disabled is a no-op |
| Remote audit sinks | Opt-in | Use `MultiAuditWriter` with `S3AuditWriter`, `SplunkAuditWriter`, or `DatadogAuditWriter` |
| Evidence signing / verification | Opt-in | Use `build_evidence()` / `verify_ref()` with a deployment trust store |
| SLO payment broker (v0.7.0) | Opt-in | `SLOPaymentBroker` pays only on a **verified** signed degradation trigger (`ArchTranslucencyAdapter` → `verify_ref`); cooldown + per-event/daily caps + escalation as defence-in-depth |

Header/secret redaction at the logging sink ships in v0.5.0 (family audit rec
R2): `install_log_redaction()` runs at package import and scrubs API keys,
bearer tokens, and 32-byte hex key/signature material from every
`presidio_x402` log record. From v0.17.0 it also scrubs email addresses and
exception tracebacks, and covers child loggers created after import through a
handler on the `presidio_x402` logger. Integrator code outside this logger namespace must
still follow the same discipline. From v0.5.0 the documented security
guarantees can be verified end-to-end in your environment with the partner
conformance suite: `python -m presidio_x402.conformance` (see SEMVER.md).

## Spending Limits and Allowed Assets

There is **no default spending cap**. `PolicyConfig.max_per_call_usd`, `daily_limit_usd` and
`per_endpoint` are unset until you set them; an unconfigured `HardenedX402Client` pays any
offer the other controls admit. Set at least `max_per_call_usd` and `daily_limit_usd` in
production. The LangChain and CrewAI adapters refuse construction without a bound
(`allowed_origins=`, a prebuilt `client=`, or a policy with one of those two caps).

Only native USDC is priced. An offer is accepted only when its `asset` is the USDC contract
of its network (`USDC_CONTRACTS` in `presidio_x402.bindings.x402`: Base, Base Sepolia,
Ethereum, Sepolia, Polygon, Avalanche); any other asset is refused (`X402PaymentError`),
never guessed. Spec amounts are atomic units converted with the asset's 6 decimals.

The library does not depend on the x402 SDKs at runtime: `src/` imports none of them, so
SDK spending-cap fixes released without advisories do not apply to it. The reference Python
SDK appears only in the `experiments` extra, pinned exactly (`x402==2.30.0`, later than
the 2026-08-18 releases); a test keeps that pin from moving below them.

## Threat Model

See `PRESIDIO-REQ.md` for the full threat model and security design rationale, and
[`ASSURANCE.md`](ASSURANCE.md) for the consolidated security assurance case (threat model,
trust boundaries, secure-design argument, and how common implementation weaknesses are
countered).

### v0.3.0 additions

| Threat | Mitigation |
|--------|-----------|
| Large-value payment without human oversight | MPA engine requires n-of-m approvals above configurable USD threshold |
| Compromised single approver in MPA | Threshold design: n-of-m means one compromised approver does not unilaterally approve |
| MPA denial-of-service (timeout) | `MPATimeoutError` blocks payment on timeout; no implicit approval |
| Forged MPA webhook response | Crypto mode verifies HMAC-SHA256 countersignatures against shared secrets |
| Unobservable security control activations | Prometheus metrics expose every PII detection, policy block, replay, and MPA event |

### v0.7.0 additions (SLO payment broker)

| Threat | Mitigation |
|--------|-----------|
| T-SLO-1 — SLO-triggered spending drain (spoofed/misconfigured degradation signals) | Trigger is an *authorization, not a metric*: only a fail-closed-verified signed `evidence-ref` from a trusted arch-translucency signer can trigger a payment; cooldown + per-event/daily caps + step-up escalation are defence-in-depth |
| T-SLO-2 — Workload-metadata leakage to a compute provider | Opt-in provisioning PII entities (`WORKLOAD_CLASS`, `DATA_CLASSIFICATION`, `QUERY_PATTERN`) redact workload context before transmission |
| T-SLO-3 — Vendor lock-in via payment coupling | Pluggable `CapacityProvider` registry |

### v0.8.0 additions (PII completeness + determinism)

| Threat | Mitigation |
|--------|-----------|
| The high-accuracy engine silently misses structured identifiers | `mode="nlp"` registers the structural recognizers (`US_SSN`, `PHONE_NUMBER`, `CREDIT_CARD`, `EMAIL_ADDRESS`, `IBAN`, `IP_ADDRESS`) as a superset of regex on top of NER — no structured identifier scores below threshold and slips through |
| Non-deterministic `action_ref` (replay / attribution ambiguity) | `action_ref` rejects empty entity-type sets and NFC-normalizes fields before hashing — the same action always yields the same ref |
| PII-bearing resource URL reaching a log sink | The missing-payment-header warning omits the request URL entirely |

## Dependency Security

- Dependencies are pinned to minimum-safe versions
- `dependabot.yml` is configured for automated dependency updates
- CodeQL analysis is run on every push and pull request
- CI runs `pip-audit` against release extras (`evidence`, `redis`, `audit-s3`,
  `langchain`, `prometheus`, `otel`, `schema`) before merge
- Critical security updates are backported to the current supported version

### Active audit waivers

`audit-exceptions.txt` lists every advisory CI's pip-audit ignores, each with a scope,
a kind and an expiry; an expired entry fails CI again.

| Advisory | Package | Scope | Kind | Expires | Why |
|---|---|---|---|---|---|
| PYSEC-2026-4403, -4405, -4406 | orjson 3.11.8 | `langchain` extra | blocker | 2027-03-13 | Every orjson release through 3.13.0 is affected, so no pin fixes it. orjson arrives only through `langsmith` (a `langchain-core` dependency); `presidio_x402` never imports or calls it. Exposure is LangSmith tracing in the operator's own LangChain process. Remove the entries when orjson publishes a fix. |

## Supply-Chain Provenance (SLSA Build L3)

Release artefacts for `presidio-hardened-x402` reach **SLSA v1.0 Build Level 3**.
The release workflow (`.github/workflows/publish.yml`, triggered by a signed
`v*` tag) runs on GitHub-hosted runners and emits:

- **Build provenance** — `actions/attest-build-provenance` produces a
  Sigstore-signed in-toto attestation linking the source revision to each
  artefact digest. On GitHub-hosted runners this provenance is L3-grade:
  builds are isolated/ephemeral, and the signing identity is a short-lived
  OIDC token from GitHub's control plane that the build steps cannot access —
  so a tampered build cannot forge matching provenance.
  The build job holds no OIDC or attestation rights: provenance is signed in
  the publish job, after the founder approves the `release` environment, over
  the exact files uploaded to PyPI. An unapproved tag gets no provenance.
- **PEP 740 attestations** on PyPI, published via Trusted Publishing (OIDC, no
  stored API tokens).
- **CycloneDX SBOM** (`sbom.cdx.json`) generated per release and attached to
  the GitHub Release.
- **Signed git tags** (org SSH signing key) and SHA-pinned GitHub Actions.

Verify a downloaded wheel:

```bash
gh attestation verify presidio_hardened_x402-<version>-py3-none-any.whl \
  --repo presidio-v/presidio-hardened-x402
```

The L3 claim is contingent on GitHub-hosted runners; the full
requirement-by-requirement mapping (and the caveat that self-hosted runners
would cap the level at L2) is maintained in the SDLC supply-chain report. We do
not yet claim hermetic or reproducible builds — that is a stretch target beyond
the L3 baseline, not an L3 requirement.

### Obtaining the public signing keys

- **Release artefacts (wheels/sdists)** are verified with Sigstore-backed build
  provenance — no key to fetch manually. Run
  `gh attestation verify <artefact> --repo presidio-v/presidio-hardened-x402`
  (shown above); the trusted identity is the repository's OIDC signer.
- **Git release tags** are SSH-signed with the organisation's ed25519 release
  signing key, which is registered as a **signing key** on the maintainer's
  GitHub account — so GitHub shows each release tag as **Verified** on the
  Releases page and via the API
  (`gh api repos/presidio-v/presidio-hardened-x402/git/tags/<sha> --jq .verification.verified`).
  The public key is published in the repository's
  [`allowed_signers`](allowed_signers) file; to verify a tag locally, run
  `git -c gpg.ssh.allowedSignersFile=allowed_signers verify-tag <tag>`.
- **PyPI releases** carry PEP 740 attestations published via Trusted Publishing;
  `pip`/`uv` and the PyPI UI surface these automatically.

## Known Limitations

- The `PaymentSigner` protocol is abstract; the security of the signing implementation
  is the caller's responsibility
- The `nlp` PII mode requires a spaCy NER model; the `regex` mode covers structural PII
  only (emails, SSNs, credit cards, phone numbers) and may miss free-text PII
- The in-memory replay guard does not persist across process restarts; use the Redis
  backend for production deployments requiring cross-process deduplication
- The CrewAI adapter remains importable, but the `crewai` extra is intentionally
  empty until CrewAI's `chromadb` dependency has a fixed release for CVE-2026-45829.
  Install CrewAI separately only after your own dependency audit and risk acceptance.

## Software Development Lifecycle

This repository is developed under the Presidio hardened-family SDLC. The public report
— scope, standards mapping, threat-model gates, and supply-chain controls — is at
<https://github.com/presidio-v/presidio-hardened-docs/blob/main/sdlc/sdlc-report.md>.

## Manual Security Audit History

- [`SECURITY-AUDIT-2026-06-29-v0.8.0.md`](SECURITY-AUDIT-2026-06-29-v0.8.0.md) —
  v0.8.0 independent multi-round security review (library scope) — GO, no open
  Critical/High/Medium findings.
- [`SECURITY-AUDIT-2026-06-21-v0.7.0.md`](SECURITY-AUDIT-2026-06-21-v0.7.0.md) —
  v0.7.0 third-party functional/security audit remediation status.
