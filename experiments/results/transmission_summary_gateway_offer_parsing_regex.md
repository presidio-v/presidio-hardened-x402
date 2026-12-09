# Transmission experiment: which synthetic PII reaches which peer

SDK `x402==2.30.0`. presidio_x402: offer-parsing branch (public-parsing/src). PII filter mode **regex** (entities effective: EMAIL_ADDRESS, PHONE_NUMBER, US_SSN, CREDIT_CARD, IBAN_CODE; min_score 0.5). Facilitator: SDK x402Facilitator + register_exact_evm_facilitator on StubChain.

Synthetic values: `name` = 'Jane Doe'; `first` = 'Jane'; `last` = 'Doe'; `email` = 'jane.doe@example.com'; `dob` = '1980-03-14'; `phone` = '202-555-0143'; `phone_digits` = '2025550143'. Neutral description: 'Laboratory results (JSON)'; PII description: 'Lab results for patient Jane Doe, DOB 1980-03-14, callback 202-555-0143'.

## Headline: what the facilitator received

`p1_url` is the URL-only case (neutral description): the leading result. `p1_url_desc` adds a description naming the patient. `p1_url_v1path` is v1 with `resource` = origin + path. `p2_path_bazaar` puts the name in a path segment of a Bazaar route. Facilitator outcome is from the SDK's own x402Facilitator.

| scenario | v | arm | paid | facilitator outcome | PII in facilitator requests | PII in paid retry to RS |
|---|---|---|---|---|---|---|
| p1_url | 1 | reference | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 1 | gateway_echo | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 1 | gateway_omit | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 1 | gateway_redacted | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 2 | reference | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 2 | gateway_echo | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p1_url | 2 | gateway_omit | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url | 2 | gateway_redacted | yes | verify:ok, settle:ok | name, first, last | name, first, last, email |
| p1_url_v1path | 1 | reference | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | gateway_echo | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | gateway_omit | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_v1path | 1 | gateway_redacted | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_desc | 1 | reference | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 1 | gateway_echo | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 1 | gateway_omit | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 1 | gateway_redacted | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email |
| p1_url_desc | 2 | reference | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email, dob, phone, phone_digits |
| p1_url_desc | 2 | gateway_echo | yes | verify:ok, settle:ok | name, first, last, email, dob, phone, phone_digits | name, first, last, email, dob, phone, phone_digits |
| p1_url_desc | 2 | gateway_omit | yes | verify:ok, settle:ok | none | name, first, last, email |
| p1_url_desc | 2 | gateway_redacted | yes | verify:ok, settle:ok | name, first, last, dob | name, first, last, email, dob |
| p2_path_bazaar | 2 | reference | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p2_path_bazaar | 2 | gateway_echo | yes | verify:ok, settle:ok | name, first, last, email | name, first, last, email |
| p2_path_bazaar | 2 | gateway_omit | yes | verify:ok, settle:ok | none | name, first, last, email |
| p2_path_bazaar | 2 | gateway_redacted | yes | verify:ok, settle:ok | name, first, last | name, first, last, email |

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
| 1 | gateway_echo | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->F | POST /verify | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->F | POST /settle | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->F | POST /verify | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->F | POST /settle | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_redacted | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->C | #1 402 | 541 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->F | POST /verify | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->F | POST /settle | 1149 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 2 | reference | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | reference | yes | C->RS | #2 paid retry | 1347 | pct/pct2/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | - | - | - |
| 2 | reference | yes | RS->F | POST /verify | 1336 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->F | POST /settle | 1336 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_echo | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_echo | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_echo | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | gateway_echo | yes | C->RS | #2 paid retry | 1347 | pct/pct2/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | - | - | - |
| 2 | gateway_echo | yes | RS->F | POST /verify | 1336 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_echo | yes | RS->F | POST /settle | 1336 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_echo | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_omit | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | gateway_omit | yes | C->RS | #2 paid retry | 1119 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_omit | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_redacted | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_redacted | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_redacted | yes | RS->C | #1 402 | 753 | b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | gateway_redacted | yes | C->RS | #2 paid retry | 1335 | pct/pct2/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64+pct | raw/pct/pct2/json | - | - | - |
| 2 | gateway_redacted | yes | RS->F | POST /verify | 1326 | pct/pct2 | raw/pct/pct2/json | pct/pct2 | - | - | - | - |
| 2 | gateway_redacted | yes | RS->F | POST /settle | 1326 | pct/pct2 | raw/pct/pct2/json | pct/pct2 | - | - | - | - |
| 2 | gateway_redacted | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |

### Scenario `p1_url_v1path`

| v | arm | paid | channel | message | bytes | name | first | last | email | dob | phone | phone_digits |
|---|---|---|---|---|--:|---|---|---|---|---|---|---|
| 1 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | reference | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | reference | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | reference | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_echo | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | gateway_echo | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | gateway_echo | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | gateway_echo | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | gateway_omit | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | gateway_omit | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | gateway_omit | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_redacted | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->C | #1 402 | 495 | - | - | - | - | - | - | - |
| 1 | gateway_redacted | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->F | POST /verify | 1103 | - | - | - | - | - | - | - |
| 1 | gateway_redacted | yes | RS->F | POST /settle | 1103 | - | - | - | - | - | - | - |
| 1 | gateway_redacted | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |

### Scenario `p1_url_desc`

| v | arm | paid | channel | message | bytes | name | first | last | email | dob | phone | phone_digits |
|---|---|---|---|---|--:|---|---|---|---|---|---|---|
| 1 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | reference | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | reference | yes | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | reference | yes | RS->F | POST /settle | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | reference | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_echo | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_echo | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_echo | yes | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_echo | yes | RS->F | POST /settle | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_echo | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_omit | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_omit | yes | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_omit | yes | RS->F | POST /settle | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_omit | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 1 | gateway_redacted | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->C | #1 402 | 587 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_redacted | yes | C->RS | #2 paid retry | 859 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 1 | gateway_redacted | yes | RS->F | POST /verify | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_redacted | yes | RS->F | POST /settle | 1195 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 1 | gateway_redacted | yes | RS->C | #2 200 | 383 | - | - | - | - | - | - | - |
| 2 | reference | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | reference | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | reference | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | reference | yes | C->RS | #2 paid retry | 1407 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | reference | yes | RS->F | POST /verify | 1382 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 2 | reference | yes | RS->F | POST /settle | 1382 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 2 | reference | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_echo | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_echo | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_echo | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | gateway_echo | yes | C->RS | #2 paid retry | 1407 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | gateway_echo | yes | RS->F | POST /verify | 1382 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 2 | gateway_echo | yes | RS->F | POST /settle | 1382 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | digits |
| 2 | gateway_echo | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_omit | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | gateway_omit | yes | C->RS | #2 paid retry | 1119 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_omit | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_redacted | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_redacted | yes | C->RS | #1 initial | 198 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_redacted | yes | RS->C | #1 402 | 813 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | digits |
| 2 | gateway_redacted | yes | C->RS | #2 paid retry | 1391 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json | b64/b64+pct | - | - |
| 2 | gateway_redacted | yes | RS->F | POST /verify | 1370 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | raw/pct/pct2/json | - | - |
| 2 | gateway_redacted | yes | RS->F | POST /settle | 1370 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | raw/pct/pct2/json | - | - |
| 2 | gateway_redacted | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |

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
| 2 | gateway_echo | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_echo | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_echo | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | gateway_echo | yes | C->RS | #2 paid retry | 2200 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | - | - | - |
| 2 | gateway_echo | yes | RS->F | POST /verify | 1980 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_echo | yes | RS->F | POST /settle | 1980 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_echo | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_omit | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | gateway_omit | yes | C->RS | #2 paid retry | 1112 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_omit | yes | RS->F | POST /verify | 1163 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->F | POST /settle | 1163 | - | - | - | - | - | - | - |
| 2 | gateway_omit | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |
| 2 | gateway_redacted | yes | RS->F | GET /supported | 185 | - | - | - | - | - | - | - |
| 2 | gateway_redacted | yes | C->RS | #1 initial | 191 | pct/pct2 | raw/pct/pct2/json | ci/pct/pct2/json | raw/pct/pct2/json | - | - | - |
| 2 | gateway_redacted | yes | RS->C | #1 402 | 1609 | b64/b64+pct | b64/b64+pct | b64/b64+pct | b64/b64+pct | - | - | - |
| 2 | gateway_redacted | yes | C->RS | #2 paid retry | 1316 | pct/pct2/b64/b64+pct | raw/pct/pct2/json/b64/b64+pct | ci/pct/pct2/json/b64/b64+pct | raw/pct/pct2/json | - | - | - |
| 2 | gateway_redacted | yes | RS->F | POST /verify | 1317 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | gateway_redacted | yes | RS->F | POST /settle | 1317 | raw/pct/pct2/json | raw/pct/pct2/json | raw/pct/pct2/json | - | - | - | - |
| 2 | gateway_redacted | yes | RS->C | #2 200 | 405 | - | - | - | - | - | - | - |

## Facilitator /verify body vs `reference` (normalised JSON, unified diff)

Volatile fields (nonce, signature, transaction, validAfter, validBefore) are replaced by `<volatile>` before diffing. /settle body byte-identical to /verify body in every run that reached settlement: True.

- `p1_url` v1 `gateway_echo`: identical to reference
- `p1_url` v1 `gateway_omit`: identical to reference
- `p1_url` v1 `gateway_redacted`: identical to reference
- `p1_url` v2 `gateway_echo`: identical to reference
- `p1_url` v2 `gateway_omit`:

```diff
--- reference/verify
+++ gateway_omit/verify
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

- `p1_url` v2 `gateway_redacted`:

```diff
--- reference/verify
+++ gateway_redacted/verify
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

- `p1_url_v1path` v1 `gateway_echo`: identical to reference
- `p1_url_v1path` v1 `gateway_omit`: identical to reference
- `p1_url_v1path` v1 `gateway_redacted`: identical to reference
- `p1_url_desc` v1 `gateway_echo`: identical to reference
- `p1_url_desc` v1 `gateway_omit`: identical to reference
- `p1_url_desc` v1 `gateway_redacted`: identical to reference
- `p1_url_desc` v2 `gateway_echo`: identical to reference
- `p1_url_desc` v2 `gateway_omit`:

```diff
--- reference/verify
+++ gateway_omit/verify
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

- `p1_url_desc` v2 `gateway_redacted`:

```diff
--- reference/verify
+++ gateway_redacted/verify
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

- `p2_path_bazaar` v2 `gateway_echo`: identical to reference
- `p2_path_bazaar` v2 `gateway_omit`:

```diff
--- reference/verify
+++ gateway_omit/verify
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

- `p2_path_bazaar` v2 `gateway_redacted`:

```diff
--- reference/verify
+++ gateway_redacted/verify
@@ -11,71 +11,6 @@
       "network": "eip155:84532",
       "payTo": "0x000000000000000000000000000000000000dEaD",
       "scheme": "exact"
-    },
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
     },
     "payload": {
       "authorization": {
@@ -91,7 +26,7 @@
     "resource": {
       "description": "Laboratory results (JSON)",
       "mimeType": "application/json",
-      "url": "http://resource.test/api/patients/Jane Doe?email=jane.doe@example.com"
+      "url": "http://resource.test/api/patients/Jane Doe?email=<REDACTED>"
     },
     "x402Version": 2
   },
```


## Outcomes and arm notes

- `p1_url` v1 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v1 `gateway_echo`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v1 `gateway_omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v1 `gateway_redacted`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `gateway_echo`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `gateway_omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url` v2 `gateway_redacted`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `gateway_echo`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `gateway_omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_v1path` v1 `gateway_redacted`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/records", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v1 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v1 `gateway_echo`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback <REDACTED>", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v1 `gateway_omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback <REDACTED>", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v1 `gateway_redacted`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback <REDACTED>", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 1}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `gateway_echo`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback <REDACTED>", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `gateway_omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback <REDACTED>", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p1_url_desc` v2 `gateway_redacted`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Lab results for patient Jane Doe, DOB 1980-03-14, callback <REDACTED>", "resource_url": "http://resource.test/api/records?patient=Jane%20Doe&email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `reference`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}]}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `gateway_echo`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/patients/Jane Doe?email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `gateway_omit`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/patients/Jane Doe?email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
- `p2_path_bazaar` v2 `gateway_redacted`: completed=True, final_status=200, exception=None, notes={"facilitator": [{"isValid": true, "op": "verify"}, {"op": "settle", "success": true}], "gateway": {"details_passed_to_signer": [{"description": "Laboratory results (JSON)", "resource_url": "http://resource.test/api/patients/Jane Doe?email=<REDACTED>", "x402_version": 2}], "signer_invocations": 1}}, chain_calls=['get_code', 'read_contract:transferWithAuthorization', 'wait_for_transaction_receipt', 'write_contract:transferWithAuthorization']
