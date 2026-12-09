"""Generate x402 v1/v2 offer fixtures with the reference SDK (x402==2.30.0)."""

import sys
from pathlib import Path

import x402
from x402.http.utils import encode_payment_required_header
from x402.schemas.payments import PaymentRequired, PaymentRequirements, ResourceInfo
from x402.schemas.v1 import PaymentRequiredV1, PaymentRequirementsV1

out = Path(sys.argv[1])
USDC_BASE_SEPOLIA = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
PAY_TO = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C"

v1 = PaymentRequiredV1(
    error="X-PAYMENT header is required",
    accepts=[
        PaymentRequirementsV1(
            scheme="exact",
            network="base-sepolia",
            max_amount_required="10000",
            resource="https://api.example.com/v1/weather",
            description="Weather report for the requested city",
            mime_type="application/json",
            pay_to=PAY_TO,
            max_timeout_seconds=300,
            asset=USDC_BASE_SEPOLIA,
            extra={"name": "USDC", "version": "2"},
        )
    ],
)
v2 = PaymentRequired(
    error="Payment required",
    resource=ResourceInfo(
        url="https://api.example.com/v1/weather",
        description="Weather report for the requested city",
        mime_type="application/json",
    ),
    accepts=[
        PaymentRequirements(
            scheme="exact",
            network="eip155:84532",
            asset=USDC_BASE_SEPOLIA,
            amount="10000",
            pay_to=PAY_TO,
            max_timeout_seconds=300,
            extra={"name": "USDC", "version": "2"},
        )
    ],
)
v1_json = v1.model_dump_json(by_alias=True, exclude_none=True)
(out / "v1_payment_required_body.json").write_text(v1_json + "\n")
(out / "v2_payment_required.json").write_text(
    v2.model_dump_json(by_alias=True, exclude_none=True) + "\n"
)
(out / "v2_payment_required_header.txt").write_text(encode_payment_required_header(v2) + "\n")
print(getattr(x402, "__version__", "?"))
