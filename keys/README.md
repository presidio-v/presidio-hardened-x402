# Retired signing keys

`presidio-screen-2026-06-jwks.json` holds the public halves of the two Ed25519 keys the hosted
screening service published at `https://screen.presidio-group.eu/.well-known/jwks.json`. The
file is byte-identical to what that URL served on 2026-12-10
(SHA-256 `37d196358b9c1963f4a6160f502bf599144a72556e34945e5ef3d28be647c97b`).

Both keys are retired. They sign nothing from 2026-12-10, and the service that held them is
being decommissioned (registration closed 2026-12-10, endpoints off 2027-01-05). The keys stay
here so that what they signed can still be verified once the service and its URL are gone.

| `kid` | Role | What it signed |
|---|---|---|
| `presidio-screen-2026-06-ed25519` | `screen_ref` signer in composed verification envelopes | One signature: the third leg of the three-signer envelope of 2026-06-28 in [x402-foundation/x402#2332](https://github.com/x402-foundation/x402/issues/2332) (1464-byte canonical, SHA-256 `4bac8c11…`) |
| `presidio-x402-audit-2026-06-ed25519` | `evidence-ref@1` audit tokens of the paid `/v1/screen` route (Base Sepolia testnet) | Audit tokens issued to paid screening calls, if any |

The file is unchanged, so it carries no retirement marker; JWK has no standard member for one.
Verify against this file, or pin the commit that added it, rather than the old service URL.
