"""Re-probe the live x402 endpoints of the paper's 2026-04-04 study.

Sends the same single unauthenticated request per endpoint as the original
probe (GET, or a minimal POST body), parses the 402 offer with the library's
spec-conformant parser (v2 ``PAYMENT-REQUIRED`` header, v1 JSON body, legacy
``X-PAYMENT`` header), and records what ``pii_action="block"`` would decide
under two entity sets:

* ``six``: the six types the corpus sweep covers (the recommended set);
* ``default``: the library default entity set (adds URL, IP_ADDRESS, ...).

No payment is made: no signer exists in this script and the gateway is not
used. Nothing beyond what the original probe sent is transmitted.

Usage::

    .venv/bin/python -m experiments.reprobe_live \
        --out experiments/results/reprobe_live.json
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx

from presidio_x402 import __version__
from presidio_x402.bindings.x402 import X402Binding
from presidio_x402.exceptions import X402PaymentError
from presidio_x402.pii_filter import PIIFilter

SIX = ["EMAIL_ADDRESS", "PERSON", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD", "IBAN_CODE"]

# Seed list and POST bodies of the 2026-04-04 probe (data/scan_results.jsonl).
ENDPOINTS: list[tuple[str, str, bytes | None]] = [
    ("https://www.x402index.com/api/all", "GET", None),
    ("https://x402.fatihai.app/api/dns-lookup?domain=example.com", "GET", None),
    ("https://x402.fatihai.app/api/whois?domain=example.com", "GET", None),
    ("https://x402.fatihai.app/api/ip-info?ip=8.8.8.8", "GET", None),
    ("https://x402.fatihai.app/api/qr-code?text=hello", "GET", None),
    ("https://x402.fatihai.app/api/url-meta?url=https://example.com", "GET", None),
    ("https://x402.fatihai.app/api/html-to-markdown?url=https://example.com", "GET", None),
    ("https://x402.fatihai.app/api/ssl-check?domain=example.com", "GET", None),
    ("https://x402.fatihai.app/api/http-headers?url=https://example.com", "GET", None),
    ("https://x402.fatihai.app/api/password-strength?password=example", "GET", None),
    ("https://x402.fatihai.app/api/text-stats?text=hello+world", "GET", None),
    ("https://x402.fatihai.app/api/scrape?url=https://example.com", "GET", None),
    ("https://x402.fatihai.app/api/json-format", "POST", b'{"json": "{}"}'),
    ("https://x402.fatihai.app/api/base64", "POST", b'{"text": "hello", "action": "encode"}'),
    ("https://x402.fatihai.app/api/verify-email", "POST", b'{"email": "test@example.com"}'),
    ("https://x402.fatihai.app/api/domain-health", "POST", b'{"domain": "example.com"}'),
    ("https://x402.fatihai.app/api/ai-generate", "POST", b'{"topic": "test"}'),
    (
        "https://hyperbolic-x402.vercel.app/v1/chat/completions",
        "POST",
        b'{"model": "meta-llama/Llama-3.3-70B-Instruct",'
        b' "messages": [{"role": "user", "content": "hi"}]}',
    ),
    ("https://x402.serendb.com/api/query", "POST", b'{"query": "SELECT 1"}'),
]


def _decision(filt: PIIFilter, url: str, desc: str) -> dict:
    _, _, _, ents = filt.scan_payment_fields(url, desc, "")
    types = sorted({e.entity_type for e in ents})
    return {"entities": types, "block": bool(types)}


def probe(client: httpx.Client, filters: dict[str, PIIFilter]) -> list[dict]:
    binding = X402Binding()
    out = []
    for url, method, body in ENDPOINTS:
        rec: dict = {"url": url, "method": method, "ts": datetime.now(UTC).isoformat()}
        try:
            headers = {"Content-Type": "application/json"} if body else {}
            resp = client.request(method, url, content=body, headers=headers)
        except httpx.HTTPError as exc:
            # Keep the message: "ConnectError" alone cannot tell an expired
            # certificate from a refused connection.
            rec.update(status=None, error=type(exc).__name__, error_detail=str(exc)[:300])
            out.append(rec)
            continue
        rec["status"] = resp.status_code
        rec["server"] = resp.headers.get("server")
        offer = binding.offer_from_response(resp.status_code, resp.headers, resp.content)
        if offer is None:
            rec["offer"] = None
            out.append(rec)
            continue
        rec["channel"] = offer.channel
        try:
            d = binding.parse_payment_required(offer)
        except X402PaymentError as exc:
            rec["parse_error"] = str(exc)
            out.append(rec)
            continue
        rec.update(
            parsed=True,
            x402_version=d.x402_version,
            network=d.network,
            amount_atomic=d.amount_atomic,
            amount_usd=str(d.amount_usd) if hasattr(d, "amount_usd") else None,
            resource_url=d.resource_url,
            description=d.description,
            decisions={k: _decision(f, d.resource_url, d.description) for k, f in filters.items()},
        )
        out.append(rec)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="experiments/results/reprobe_live.json")
    ap.add_argument("--mode", default="nlp", choices=["nlp", "regex"])
    args = ap.parse_args()
    filters = {
        "six": PIIFilter(mode=args.mode, entities=SIX, min_score=0.5),
        "default": PIIFilter(mode=args.mode, min_score=0.5),
    }
    with httpx.Client(timeout=15, follow_redirects=False) as client:
        records = probe(client, filters)
    result = {
        "library_version": __version__,
        "mode": args.mode,
        "min_score": 0.5,
        "run_at": datetime.now(UTC).isoformat(),
        "records": records,
    }
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    parsed = [r for r in records if r.get("parsed")]
    print(f"{len(records)} endpoints, {len(parsed)} offers parsed")
    for r in records:
        dec = r.get("decisions", {})
        print(
            r.get("status"),
            r.get("channel", "-"),
            r["url"][:70],
            "six:",
            dec.get("six", {}).get("entities"),
            "default:",
            dec.get("default", {}).get("entities"),
            r.get("parse_error", ""),
        )


if __name__ == "__main__":
    main()
