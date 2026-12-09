# Transmission experiment: which synthetic PII reaches which peer

SDK `x402==2.30.0`. presidio_x402: this checkout (src/). PII filter mode **regex** (entities effective: EMAIL_ADDRESS, PHONE_NUMBER, US_SSN, CREDIT_CARD, IBAN_CODE; min_score 0.5). Facilitator: SDK x402Facilitator + register_exact_evm_facilitator on StubChain.

Synthetic values: `name` = 'Jane Doe'; `first` = 'Jane'; `last` = 'Doe'; `email` = 'jane.doe@example.com'; `dob` = '1980-03-14'; `phone` = '202-555-0143'; `phone_digits` = '2025550143'. Neutral description: 'Laboratory results (JSON)'; PII description: 'Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143'.

## Headline: what the facilitator received

`p1_url` is the URL-only case (neutral description): the leading result. `p1_url_desc` adds a description naming the patient. `p1_url_v1path` is v1 with `resource` = origin + path. `p2_path_bazaar` puts the name in a path segment of a Bazaar route. Facilitator outcome is from the SDK's own x402Facilitator.

| scenario | v | arm | paid | facilitator outcome | PII in facilitator requests | PII in paid retry to RS |
|---|---|---|---|---|---|---|
| p1_url | 1 | reference | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 1 | omit | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 1 | redact | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 1 | block | no | (not called) | none | (no retry) |
| p1_url | 1 | presidio_gateway | no | (not called) | none | (no retry) |
| p1_url | 1 | tamper_sig | no | verify:invalid_exact_evm_payload_signature | name, first, last, email | name, first, last, email |
| p1_url | 2 | reference | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 2 | omit | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url | 2 | redact | yes | verify:ok, settle:ok | name, first, last | name, first, last, email |
| p1_url | 2 | block | no | (not called) | none | (no retry) |
| p1_url | 2 | presidio_gateway | no | (not called) | none | (no retry) |
| p1_url | 2 | tamper_sig | no | verify:invalid_exact_evm_payload_signature | name, first, last, email | name, first, last, email |
| p1_url | 2 | omit_all | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url | 2 | omit_all_builder_code | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url | 2 | oracle_redact | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | reference | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | omit | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | redact | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | block | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | presidio_gateway | no | (not called) | none | (no retry) |
| p1_url_v1path | 1 | tamper_sig | no | verify:invalid_exact_evm_payload_signature | none | name, first, last, email |
| p1_url_desc | 1 | reference | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 1 | omit | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 1 | redact | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 1 | block | no | (not called) | none | (no retry) |
| p1_url_desc | 1 | presidio_gateway | no | (not called) | none | (no retry) |
| p1_url_desc | 1 | tamper_sig | no | verify:invalid_exact_evm_payload_signature | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 2 | reference | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email, dob, phone, phone_digits |
| p1_url_desc | 2 | omit | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_desc | 2 | redact | yes | verify:ok, settle:ok | name, first, last, dob | name, first, last, email, dob |
| p1_url_desc | 2 | block | no | (not called) | none | (no retry) |
| p1_url_desc | 2 | presidio_gateway | no | (not called) | none | (no retry) |
| p1_url_desc | 2 | tamper_sig | no | verify:invalid_exact_evm_payload_signature | name, first, last, email, dob, phone, phone_digits | name, first, last, email, dob, phone, phone_digits |
| p1_url_desc | 2 | omit_all | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_desc | 2 | omit_all_builder_code | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_desc | 2 | oracle_redact | yes | verify:ok, settle:ok | none | name, first, last, email |
| p2_path_bazaar | 2 | reference | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p2_path_bazaar | 2 | omit | yes | verify:ok, settle:ok | name, first, last | name, first, last, email |
| p2_path_bazaar | 2 | redact | yes | verify:ok, settle:ok | name, first, last | name, first, last, email |
| p2_path_bazaar | 2 | block | no | (not called) | none | (no retry) |
| p2_path_bazaar | 2 | presidio_gateway | no | (not called) | none | (no retry) |
| p2_path_bazaar | 2 | tamper_sig | no | verify:invalid_exact_evm_payload_signature | name, first, last, email | name, first, last, email |
| p2_path_bazaar | 2 | omit_all | yes | verify:ok, settle:ok | none | name, first, last, email |
| p2_path_bazaar | 2 | omit_all_builder_code | yes | verify:ok, settle:ok | name, first, last | name, first, last, email |
| p2_path_bazaar | 2 | oracle_redact | no | (not called) | none | name, first, last, email |

Every request to the resource server carries the query-string email (and the percent-encoded name) in its request line, in every arm that sends a request at all, including `block`: the first request precedes interception.

Extensions: altering a server-advertised extension `info` field is rejected by the resource server (`validate_extensions` subset check, `extension_echo_mismatch`); dropping `extensions` passes.

## Per-message detail

Cell legend: `-` absent; otherwise the views in which the value appears: `raw` exact case-sensitive substring; case-folded views `ci` (raw), `pct` percent-decoded, `pct2` decoded twice, `json` after \uXXXX unescaping, `b64` inside a base64-decoded x402 header or token, `b64+pct` both, `digits` non-digits deleted (phone_digits only). `first`/`last` match as whole words.

### Scenario `p1_url`

| v | arm | paid | channel | message | bytes | name | first | last | email | dob | phone | phone_digits |
|---|---|---|---|---|--:|---|---|---|---|---|---|---|
| 1 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->F | POST /verify | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->F | POST /settle | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->F | POST /verify | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->F | POST /settle | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | redact | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->F | POST /verify | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->F | POST /settle | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | block | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | block | no | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | presidio_gateway | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | presidio_gateway | no | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | RS->F | POST /verify | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | RS->C | #2 402 | 115 | - | - | - | - | - | - | - |
| 2 | reference | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | reference | yes | C->RS | #2 paid retry | 1347 | pct/pct2/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | - | - | - |
| 2 | reference | yes | RS->F | POST /verify | 1336 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->F | POST /settle | 1336 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | omit | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit | yes | C->RS | #2 paid retry | 1119 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | omit | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | omit | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | redact | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | redact | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | redact | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | redact | yes | C->RS | #2 paid retry | 1335 | pct/pct2/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64+pct | raw/pct/pct2/json | - | - | - |
| 2 | redact | yes | RS->F | POST /verify | 1326 | pct/pct2 | raw/pct/pct2/json | pct/pct2 | - | - | - | - |
| 2 | redact | yes | RS->F | POST /settle | 1326 | pct/pct2 | raw/pct/pct2/json | pct/pct2 | - | - | - | - |
| 2 | redact | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | block | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | block | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | block | no | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | presidio_gateway | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | presidio_gateway | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | presidio_gateway | no | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | tamper_sig | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | tamper_sig | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | tamper_sig | no | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | tamper_sig | no | C->RS | #2 paid retry | 1347 | pct/pct2/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | - | - | - |
| 2 | tamper_sig | no | RS->F | POST /verify | 1336 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | tamper_sig | no | RS->C | #2 402 | 796 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit_all | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit_all | yes | C->RS | #2 paid retry | 1119 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all_builder_code | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit_all_builder_code | yes | C->RS | #2 paid retry | 1195 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | POST /verify | 1222 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | POST /settle | 1222 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | oracle_redact | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | oracle_redact | yes | C->RS | #2 paid retry | 1335 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | oracle_redact | yes | RS->F | POST /verify | 1326 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | RS->F | POST /settle | 1326 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |

### Scenario `p1_url_v1path`

| v | arm | paid | channel | message | bytes | name | first | last | email | dob | phone | phone_digits |
|---|---|---|---|---|--:|---|---|---|---|---|---|---|
| 1 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | reference | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | reference | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | reference | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | omit | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | omit | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | omit | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | redact | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | redact | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | redact | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | redact | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | block | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | block | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | block | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | block | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | block | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | block | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | presidio_gateway | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | presidio_gateway | no | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | tamper_sig | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | tamper_sig | no | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | tamper_sig | no | RS->C | #2 402 | 115 | - | - | - | - | - | - | - |

### Scenario `p1_url_desc`

| v | arm | paid | channel | message | bytes | name | first | last | email | dob | phone | phone_digits |
|---|---|---|---|---|--:|---|---|---|---|---|---|---|
| 1 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | reference | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | reference | yes | RS->F | POST /settle | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | reference | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | omit | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | omit | yes | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | omit | yes | RS->F | POST /settle | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | omit | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | redact | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | redact | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | redact | yes | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | redact | yes | RS->F | POST /settle | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | redact | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | block | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | block | no | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | presidio_gateway | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | presidio_gateway | no | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | tamper_sig | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | tamper_sig | no | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | tamper_sig | no | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | tamper_sig | no | RS->C | #2 402 | 115 | - | - | - | - | - | - | - |
| 2 | reference | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | reference | yes | C->RS | #2 paid retry | 1407 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | reference | yes | RS->F | POST /verify | 1382 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 2 | reference | yes | RS->F | POST /settle | 1382 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 2 | reference | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | omit | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | omit | yes | C->RS | #2 paid retry | 1119 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | omit | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | omit | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | redact | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | redact | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | redact | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | redact | yes | C->RS | #2 paid retry | 1391 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json | b64/b64+pct | - | - |
| 2 | redact | yes | RS->F | POST /verify | 1370 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | raw/pct/pct2/json | - | - |
| 2 | redact | yes | RS->F | POST /settle | 1370 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | raw/pct/pct2/json | - | - |
| 2 | redact | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | block | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | block | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | block | no | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | presidio_gateway | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | presidio_gateway | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | presidio_gateway | no | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | tamper_sig | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | tamper_sig | no | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | tamper_sig | no | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | tamper_sig | no | C->RS | #2 paid retry | 1407 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | tamper_sig | no | RS->F | POST /verify | 1382 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 2 | tamper_sig | no | RS->C | #2 402 | 856 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | omit_all | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | omit_all | yes | C->RS | #2 paid retry | 1119 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all_builder_code | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | omit_all_builder_code | yes | C->RS | #2 paid retry | 1195 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | POST /verify | 1222 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | POST /settle | 1222 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | oracle_redact | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | oracle_redact | yes | C->RS | #2 paid retry | 1395 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | oracle_redact | yes | RS->F | POST /verify | 1372 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | RS->F | POST /settle | 1372 | - | - | - | - | - | - | - |
| 2 | oracle_redact | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |

### Scenario `p2_path_bazaar`

| v | arm | paid | channel | message | bytes | name | first | last | email | dob | phone | phone_digits |
|---|---|---|---|---|--:|---|---|---|---|---|---|---|
| 2 | reference | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | reference | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | reference | yes | C->RS | #2 paid retry | 2200 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | - | - | - |
| 2 | reference | yes | RS->F | POST /verify | 1980 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->F | POST /settle | 1980 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | omit | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit | yes | C->RS | #2 paid retry | 1980 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json | - | - | - |
| 2 | omit | yes | RS->F | POST /verify | 1817 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | omit | yes | RS->F | POST /settle | 1817 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | omit | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | redact | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | redact | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | redact | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | redact | yes | C->RS | #2 paid retry | 2184 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json | - | - | - |
| 2 | redact | yes | RS->F | POST /verify | 1970 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | redact | yes | RS->F | POST /settle | 1970 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | redact | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | block | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | block | no | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | block | no | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | presidio_gateway | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | presidio_gateway | no | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | presidio_gateway | no | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | tamper_sig | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | tamper_sig | no | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | tamper_sig | no | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | tamper_sig | no | C->RS | #2 paid retry | 2200 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | - | - | - |
| 2 | tamper_sig | no | RS->F | POST /verify | 1980 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | tamper_sig | no | RS->C | #2 402 | 1656 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit_all | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit_all | yes | C->RS | #2 paid retry | 1112 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | omit_all | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | omit_all_builder_code | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | omit_all_builder_code | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | omit_all_builder_code | yes | C->RS | #2 paid retry | 2040 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | POST /verify | 1860 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->F | POST /settle | 1860 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | omit_all_builder_code | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | oracle_redact | no | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | oracle_redact | no | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | oracle_redact | no | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | oracle_redact | no | C->RS | #2 paid retry | 2192 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | oracle_redact | no | RS->C | #2 402 | 1628 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |

## Facilitator /verify body vs `reference` (normalised JSON, unified diff)

Volatile fields (nonce, signature, transaction, validAfter, validBefore) are replaced by `<volatile>` before diffing. /settle body byte-identical to /verify body in every run that reached settlement: True.

- `p1_url` v1 `omit`: identical to reference
- `p1_url` v1 `redact`: identical to reference
- `p1_url` v1 `block`: no /verify request reached the facilitator
- `p1_url` v1 `presidio_gateway`: no /verify request reached the facilitator
- `p1_url` v1 `tamper_sig`: identical to reference
- `p1_url` v2 `omit`:

```diff
--- reference/verify
+++ omit/verify
@@ -23,11 +23,6 @@
       },
       "signature": "<volatile>"
     },
-    "resource": {
-      "description": "Laboratory results (JSON)",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
-    },
     "x402Version": 2
   },
   "paymentRequirements": {
```

- `p1_url` v2 `redact`:

```diff
--- reference/verify
+++ redact/verify
@@ -26,7 +26,7 @@
     "resource": {
       "description": "Laboratory results (JSON)",
       "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
+      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>"
     },
     "x402Version": 2
   },
```

- `p1_url` v2 `block`: no /verify request reached the facilitator
- `p1_url` v2 `presidio_gateway`: no /verify request reached the facilitator
- `p1_url` v2 `tamper_sig`: identical to reference
- `p1_url` v2 `omit_all`:

```diff
--- reference/verify
+++ omit_all/verify
@@ -23,11 +23,6 @@
       },
       "signature": "<volatile>"
     },
-    "resource": {
-      "description": "Laboratory results (JSON)",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
-    },
     "x402Version": 2
   },
   "paymentRequirements": {
```

- `p1_url` v2 `omit_all_builder_code`:

```diff
--- reference/verify
+++ omit_all_builder_code/verify
@@ -12,6 +12,15 @@
       "payTo": "0x000000000000000000000000000000000000dEaD",
       "scheme": "exact"
     },
+    "extensions": {
+      "builder-code": {
+        "info": {
+          "s": [
+            "bc_probe"
+          ]
+        }
+      }
+    },
     "payload": {
       "authorization": {
         "from": "0x4B9d5d6013d6Af4BbfF6818c86B0Be8abaDC774A",
@@ -22,11 +31,6 @@
         "value": "10000"
       },
       "signature": "<volatile>"
-    },
-    "resource": {
-      "description": "Laboratory results (JSON)",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
     },
     "x402Version": 2
   },
```

- `p1_url` v2 `oracle_redact`:

```diff
--- reference/verify
+++ oracle_redact/verify
@@ -26,7 +26,7 @@
     "resource": {
       "description": "Laboratory results (JSON)",
       "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
+      "url": "http://resource.test/api/records?patient=<REDACTED>&email=<REDACTED>"
     },
     "x402Version": 2
   },
```

- `p1_url_v1path` v1 `omit`: identical to reference
- `p1_url_v1path` v1 `redact`: identical to reference
- `p1_url_v1path` v1 `block`: identical to reference
- `p1_url_v1path` v1 `presidio_gateway`: no /verify request reached the facilitator
- `p1_url_v1path` v1 `tamper_sig`: identical to reference
- `p1_url_desc` v1 `omit`: identical to reference
- `p1_url_desc` v1 `redact`: identical to reference
- `p1_url_desc` v1 `block`: no /verify request reached the facilitator
- `p1_url_desc` v1 `presidio_gateway`: no /verify request reached the facilitator
- `p1_url_desc` v1 `tamper_sig`: identical to reference
- `p1_url_desc` v2 `omit`:

```diff
--- reference/verify
+++ omit/verify
@@ -23,11 +23,6 @@
       },
       "signature": "<volatile>"
     },
-    "resource": {
-      "description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
-    },
     "x402Version": 2
   },
   "paymentRequirements": {
```

- `p1_url_desc` v2 `redact`:

```diff
--- reference/verify
+++ redact/verify
@@ -24,9 +24,9 @@
       "signature": "<volatile>"
     },
     "resource": {
-      "description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143",
+      "description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback <REDACTED>",
       "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
+      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>"
     },
     "x402Version": 2
   },
```

- `p1_url_desc` v2 `block`: no /verify request reached the facilitator
- `p1_url_desc` v2 `presidio_gateway`: no /verify request reached the facilitator
- `p1_url_desc` v2 `tamper_sig`: identical to reference
- `p1_url_desc` v2 `omit_all`:

```diff
--- reference/verify
+++ omit_all/verify
@@ -23,11 +23,6 @@
       },
       "signature": "<volatile>"
     },
-    "resource": {
-      "description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
-    },
     "x402Version": 2
   },
   "paymentRequirements": {
```

- `p1_url_desc` v2 `omit_all_builder_code`:

```diff
--- reference/verify
+++ omit_all_builder_code/verify
@@ -12,6 +12,15 @@
       "payTo": "0x000000000000000000000000000000000000dEaD",
       "scheme": "exact"
     },
+    "extensions": {
+      "builder-code": {
+        "info": {
+          "s": [
+            "bc_probe"
+          ]
+        }
+      }
+    },
     "payload": {
       "authorization": {
         "from": "0x4B9d5d6013d6Af4BbfF6818c86B0Be8abaDC774A",
@@ -22,11 +31,6 @@
         "value": "10000"
       },
       "signature": "<volatile>"
-    },
-    "resource": {
-      "description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
     },
     "x402Version": 2
   },
```

- `p1_url_desc` v2 `oracle_redact`:

```diff
--- reference/verify
+++ oracle_redact/verify
@@ -24,9 +24,9 @@
       "signature": "<volatile>"
     },
     "resource": {
-      "description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143",
+      "description": "Lab results for patient <REDACTED>, DOB <REDACTED>, callback <REDACTED>",
       "mimeType": "application/json",
-      "url": "http://resource.test/api/records?patient=Jane%20Doe&email=jane.doe@example.com"
+      "url": "http://resource.test/api/records?patient=<REDACTED>&email=<REDACTED>"
     },
     "x402Version": 2
   },
```

- `p2_path_bazaar` v2 `omit`:

```diff
--- reference/verify
+++ omit/verify
@@ -88,11 +88,6 @@
       },
       "signature": "<volatile>"
     },
-    "resource": {
-      "description": "Laboratory results (JSON)",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/patients/Jane Doe?email=jane.doe@example.com"
-    },
     "x402Version": 2
   },
   "paymentRequirements": {
```

- `p2_path_bazaar` v2 `redact`:

```diff
--- reference/verify
+++ redact/verify
@@ -91,7 +91,7 @@
     "resource": {
       "description": "Laboratory results (JSON)",
       "mimeType": "application/json",
-      "url": "http://resource.test/api/patients/Jane Doe?email=jane.doe@example.com"
+      "url": "http://resource.test/api/patients/Jane Doe?email=<REDACTED>"
     },
     "x402Version": 2
   },
```

- `p2_path_bazaar` v2 `block`: no /verify request reached the facilitator
- `p2_path_bazaar` v2 `presidio_gateway`: no /verify request reached the facilitator
- `p2_path_bazaar` v2 `tamper_sig`: identical to reference
- `p2_path_bazaar` v2 `omit_all`:

```diff
--- reference/verify
+++ omit_all/verify
@@ -12,71 +12,6 @@
       "payTo": "0x000000000000000000000000000000000000dEaD",
       "scheme": "exact"
     },
-    "extensions": {
-      "bazaar": {
-        "info": {
-          "input": {
-            "method": "GET",
-            "pathParams": {
-              "name": "Jane Doe"
-            },
-            "queryParams": {
-              "email": "user@example.org"
-            },
-            "type": "http"
-          }
-        },
-        "routeTemplate": "/api/patients/:name",
-        "schema": {
-          "$schema": "https://json-schema.org/draft/2020-12/schema",
-          "properties": {
-            "input": {
-              "additionalProperties": false,
-              "properties": {
-                "method": {
-                  "enum": [
-                    "GET"
-                  ],
-                  "type": "string"
-                },
-                "pathParams": {
-                  "properties": {
-                    "name": {
-                      "type": "string"
-                    }
-                  },
-                  "required": [
-                    "name"
-                  ],
-                  "type": "object"
-                },
-                "queryParams": {
-                  "properties": {
-                    "email": {
-                      "type": "string"
-                    }
-                  },
-                  "type": "object"
-                },
-                "type": {
-                  "const": "http",
-                  "type": "string"
-                }
-              },
-              "required": [
-                "type",
-                "method"
-              ],
-              "type": "object"
-            }
-          },
-          "required": [
-            "input"
-          ],
-          "type": "object"
-        }
-      }
-    },
     "payload": {
       "authorization": {
         "from": "0x4B9d5d6013d6Af4BbfF6818c86B0Be8abaDC774A",
@@ -87,11 +22,6 @@
         "value": "10000"
       },
       "signature": "<volatile>"
-    },
-    "resource": {
-      "description": "Laboratory results (JSON)",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/patients/Jane Doe?email=jane.doe@example.com"
     },
     "x402Version": 2
   },
```

- `p2_path_bazaar` v2 `omit_all_builder_code`:

```diff
--- reference/verify
+++ omit_all_builder_code/verify
@@ -75,6 +75,13 @@
           ],
           "type": "object"
         }
+      },
+      "builder-code": {
+        "info": {
+          "s": [
+            "bc_probe"
+          ]
+        }
       }
     },
     "payload": {
@@ -87,11 +94,6 @@
         "value": "10000"
       },
       "signature": "<volatile>"
-    },
-    "resource": {
-      "description": "Laboratory results (JSON)",
-      "mimeType": "application/json",
-      "url": "http://resource.test/api/patients/Jane Doe?email=jane.doe@example.com"
     },
     "x402Version": 2
   },
```

- `p2_path_bazaar` v2 `oracle_redact`: no /verify request reached the facilitator

## Outcomes and arm notes

- `p1_url` v1 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v1 `omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "v1 PaymentPayloadV1 has no resource field; nothing to omit"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v1 `redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "v1 PaymentPayloadV1 has no resource field; nothing to redact"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v1 `block`: completed=False, final_status=None, exception='PaymentError: Failed to handle payment: Payment aborted: pii_detected_in_offer', notes={"facilitator": [], "hook": {"entities_detected": ["EMAIL_ADDRESS"]}}, chain_calls=[]
- `p1_url` v1 `presidio_gateway`: completed=False, final_status=402, exception=None, notes={"facilitator": [], "gateway": {"details_passed_to_signer": [], "signer_invocations": 0}}, chain_calls=[]
- `p1_url` v1 `tamper_sig`: completed=False, final_status=402, exception=None, notes={"facilitator": [{"invalidReason": "invalid_exact_evm_payload_signature", "isValid": false, "op": "verify"}], "hook": "one hex digit of the EIP-3009 signature changed (negative control)"}, chain_calls=['get_code']
- `p1_url` v2 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "resource set to None (was present: True)"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"entities_detected": ["EMAIL_ADDRESS"]}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `block`: completed=False, final_status=None, exception='PaymentError: Failed to handle payment: Payment aborted: pii_detected_in_offer', notes={"facilitator": [], "hook": {"entities_detected": ["EMAIL_ADDRESS"]}}, chain_calls=[]
- `p1_url` v2 `presidio_gateway`: completed=False, final_status=402, exception=None, notes={"facilitator": [], "gateway": {"details_passed_to_signer": [], "signer_invocations": 0}}, chain_calls=[]
- `p1_url` v2 `tamper_sig`: completed=False, final_status=402, exception=None, notes={"facilitator": [{"invalidReason": "invalid_exact_evm_payload_signature", "isValid": false, "op": "verify"}], "hook": "one hex digit of the EIP-3009 signature changed (negative control)"}, chain_calls=['get_code']
- `p1_url` v2 `omit_all`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"extensions_were_present": [], "resource_was_present": true}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `omit_all_builder_code`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"extensions_were_present": [], "resource_was_present": true}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `oracle_redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "known synthetic values replaced in resource and extensions"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "v1 PaymentPayloadV1 has no resource field; nothing to omit"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "v1 PaymentPayloadV1 has no resource field; nothing to redact"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `block`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"entities_detected": []}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `presidio_gateway`: completed=False, final_status=402, exception=None, notes={"facilitator": [], "gateway": {"details_passed_to_signer": [], "signer_invocations": 0}}, chain_calls=[]
- `p1_url_v1path` v1 `tamper_sig`: completed=False, final_status=402, exception=None, notes={"facilitator": [{"invalidReason": "invalid_exact_evm_payload_signature", "isValid": false, "op": "verify"}], "hook": "one hex digit of the EIP-3009 signature changed (negative control)"}, chain_calls=['get_code']
- `p1_url_desc` v1 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v1 `omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "v1 PaymentPayloadV1 has no resource field; nothing to omit"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v1 `redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "v1 PaymentPayloadV1 has no resource field; nothing to redact"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v1 `block`: completed=False, final_status=None, exception='PaymentError: Failed to handle payment: Payment aborted: pii_detected_in_offer', notes={"facilitator": [], "hook": {"entities_detected": ["EMAIL_ADDRESS", "PHONE_NUMBER"]}}, chain_calls=[]
- `p1_url_desc` v1 `presidio_gateway`: completed=False, final_status=402, exception=None, notes={"facilitator": [], "gateway": {"details_passed_to_signer": [], "signer_invocations": 0}}, chain_calls=[]
- `p1_url_desc` v1 `tamper_sig`: completed=False, final_status=402, exception=None, notes={"facilitator": [{"invalidReason": "invalid_exact_evm_payload_signature", "isValid": false, "op": "verify"}], "hook": "one hex digit of the EIP-3009 signature changed (negative control)"}, chain_calls=['get_code']
- `p1_url_desc` v2 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "resource set to None (was present: True)"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"entities_detected": ["EMAIL_ADDRESS", "PHONE_NUMBER"]}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `block`: completed=False, final_status=None, exception='PaymentError: Failed to handle payment: Payment aborted: pii_detected_in_offer', notes={"facilitator": [], "hook": {"entities_detected": ["EMAIL_ADDRESS", "PHONE_NUMBER"]}}, chain_calls=[]
- `p1_url_desc` v2 `presidio_gateway`: completed=False, final_status=402, exception=None, notes={"facilitator": [], "gateway": {"details_passed_to_signer": [], "signer_invocations": 0}}, chain_calls=[]
- `p1_url_desc` v2 `tamper_sig`: completed=False, final_status=402, exception=None, notes={"facilitator": [{"invalidReason": "invalid_exact_evm_payload_signature", "isValid": false, "op": "verify"}], "hook": "one hex digit of the EIP-3009 signature changed (negative control)"}, chain_calls=['get_code']
- `p1_url_desc` v2 `omit_all`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"extensions_were_present": [], "resource_was_present": true}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `omit_all_builder_code`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"extensions_were_present": [], "resource_was_present": true}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `oracle_redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "known synthetic values replaced in resource and extensions"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": "resource set to None (was present: True)"}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `redact`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"entities_detected": ["EMAIL_ADDRESS"]}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `block`: completed=False, final_status=None, exception='PaymentError: Failed to handle payment: Payment aborted: pii_detected_in_offer', notes={"facilitator": [], "hook": {"entities_detected": ["EMAIL_ADDRESS"]}}, chain_calls=[]
- `p2_path_bazaar` v2 `presidio_gateway`: completed=False, final_status=402, exception=None, notes={"facilitator": [], "gateway": {"details_passed_to_signer": [], "signer_invocations": 0}}, chain_calls=[]
- `p2_path_bazaar` v2 `tamper_sig`: completed=False, final_status=402, exception=None, notes={"facilitator": [{"invalidReason": "invalid_exact_evm_payload_signature", "isValid": false, "op": "verify"}], "hook": "one hex digit of the EIP-3009 signature changed (negative control)"}, chain_calls=['get_code']
- `p2_path_bazaar` v2 `omit_all`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"extensions_were_present": ["bazaar"], "resource_was_present": true}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `omit_all_builder_code`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "hook": {"extensions_were_present": ["bazaar"], "resource_was_present": true}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `oracle_redact`: completed=False, final_status=402, exception=None, notes={"facilitator": [], "hook": "known synthetic values replaced in resource and extensions"}, chain_calls=[]
