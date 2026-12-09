# Live-ecosystem data

Raw artefacts behind the ecosystem census and endpoint probe (Section 4 of the paper
"Personal Data in x402 Payment Metadata: Protocol Data Flow, an Ecosystem Census, and the
Limits of Client-Side Detection"). Every number the paper derives from these files is
recomputed by `verify_claims.py` at the repository root:

```bash
.venv/bin/python verify_claims.py
```

The four TSVs and `scan_results.jsonl` are byte-identical to the copies archived at IEEE
DataPort ([doi:10.21227/kpsz-nq73](https://doi.org/10.21227/kpsz-nq73)), under
`dune/exports/` and `live/` respectively. `base_ecosystem_summary.md` and
`polygon_volume_summary.md` are not part of that deposit.

## Files

| File | What it is | Backs |
|---|---|---|
| `query0_facilitator_list.tsv` | The facilitator registry: wallet count per chain and project (37 rows; 96 wallets, 20 projects, 11 EVM chains). Columns: `blockchain`, `project`, `wallet_count`. | Section 4.2, Table 2 (wallets and projects per chain) |
| `polygon_volume_summary.md` | The recorded summary of the Polygon volume query (about 7.2M transactions, about 99.8% Polygon Labs). The per-wallet result was not exported and these figures cannot be recomputed. | Table 2, Polygon transactions |
| `query2a_base_p1.tsv`, `query2a_base_p2.tsv`, `query2a_base_p3.tsv` | Per-wallet transaction volume on Base for the 52 x402 facilitator wallets, exported from Dune in three pages (25 + 25 + 2 rows). Columns: `facilitator_wallet`, `tx_count`, `first_tx`, `last_tx`, `active_days`, `avg_tx_per_day`. | Table 2 and Section 4.2 (72,017,905 transactions; the nine-wallet Coinbase batch signature) |
| `base_ecosystem_summary.md` | Per-project roll-up of the three pages above, with wallets attributed to projects via `dune/query3_resolve_unknowns.sql`. Generated 2026-04-04; working notes from collection time were removed for the revision, and the table is unchanged. | Table 3, Section 4.2 (eleven active projects, 15,800,396 transactions) |
| `scan_results.jsonl` | Unauthenticated HTTP probe of 19 live x402 endpoints, one record per endpoint per extracted field (36 records). Fields include the request URL, HTTP status, x402 version, spec delivery (v1 body / v2 header), network, scheme, maximum amount, `payTo` and asset addresses, the extracted field name and length, and the PII entity types the filter reported. The probed endpoints are public services; the parameters in the URLs are the providers' own documentation examples (`example.com`, `8.8.8.8`, `password=example`), not caller data. | Section 4.4, Table 4 (17 responsive endpoints, structural patterns P1-P3) |

## Provenance

**On-chain census (Dune Analytics).** The TSVs are the output of
`dune/query2a_volume_base.sql`, run on the Dune medium engine on 2026-04-04 over Base
transactions with `block_time >= 2025-10-01` and `success = TRUE`. Facilitator wallets
come from the public Dune community query `query_6054244` (hashed official EVM
facilitator address-to-project map); wallets that query did not attribute were resolved
with `dune/query3_resolve_unknowns.sql`. The full query set, run order and engine notes
are in [`dune/README.md`](../dune/README.md). Dune results reflect chain state at
execution time, so a re-run today returns higher counts; the files here pin the
2026-04-04 snapshot the paper reports.

**Endpoint probe.** Collected on 2026-04-04 (timestamps in the `ts` field, 10:25-10:26
UTC). Each endpoint received a single unauthenticated request (GET, or POST with a
minimal body where needed to reach the 402 gate). No payment was made and no credentials
or user data were sent. The 402 payment specification was parsed from the JSON body (v1)
or the base64 `PAYMENT-REQUIRED` header (v2), and the `resource` and `description`
strings were scanned with presidio-hardened-x402 v0.2.1 in NLP mode at `min_score=0.4`
(the `entities` field records what that build reported; the paper uses these records for
the structural analysis, not as a measurement of the current filter). Two endpoints did
not return a 402 (`status: "non-402"`). Seed endpoints: the `x402.fatihai.app`
`.well-known/x402` manifest (16), the x402index aggregator (1), and two
provider-specific endpoints (Hyperbolic, SerenDB).

The `payTo` and asset values are on-chain addresses that each endpoint publishes in its
public 402 response; no personal data of individuals is contained in these files.
