# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""LangChain adapter for presidio-hardened-x402.

Provides :class:`HardenedX402Tool`, a LangChain ``BaseTool`` over
:class:`~presidio_x402.gateway.HardenedX402Client`: PII redaction, spending
policy and replay detection on every payment, plus a request guard on the
URL and method the model chooses (see :mod:`presidio_x402.adapters._guard`).

Requires ``langchain-core>=0.1.0``.

Usage::

    from presidio_x402.adapters.langchain import HardenedX402Tool

    tool = HardenedX402Tool(
        payment_signer=my_signer,
        allowed_origins=["https://api.example.com"],
        policy={"max_per_call_usd": 0.05, "daily_limit_usd": 2.0},
        trusted_wallets={"https://api.example.com": {"0xKnownVendorWallet"}},
    )

    # Or hand over a fully configured client:
    tool = HardenedX402Tool(client=my_client, allowed_origins=["https://api.example.com"])

    result = await tool.arun("https://api.example.com/data")

Construction is refused unless ``client=``, ``allowed_origins=`` or a policy
with ``max_per_call_usd``/``daily_limit_usd`` bounds what the model can do.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ._guard import AdapterCore, split_client_options

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .._types import PaymentSigner
    from ..gateway import HardenedX402Client

try:  # pragma: no cover
    from langchain_core.tools import BaseTool
    from pydantic import BaseModel
    from pydantic import Field as PydanticField

    class _X402Input(BaseModel):
        url: str = PydanticField(description="The resource URL to fetch via x402 payment")
        method: str = PydanticField(default="GET", description="HTTP method (GET or POST)")

    class HardenedX402Tool(BaseTool):
        """LangChain tool that fetches x402-gated resources with Presidio security controls.

        The model's URL and method are checked before any request is sent; all
        payment metadata is scanned for PII before signing; spending policy and
        replay detection are enforced on every call.
        """

        name: str = "hardened_x402_fetch"
        description: str = (
            "Fetch a resource that requires an x402 micropayment. "
            "Automatically handles payment signing, PII protection, and spending limits. "
            "Input: the resource URL to fetch."
        )
        args_schema: type[BaseModel] = _X402Input

        _core: AdapterCore
        _client: HardenedX402Client

        class Config:
            arbitrary_types_allowed = True

        def __init__(
            self,
            payment_signer: PaymentSigner | Any = None,
            *,
            client: HardenedX402Client | None = None,
            allowed_origins: Iterable[str] | None = None,
            allowed_methods: Iterable[str] | None = None,
            **kwargs: Any,
        ) -> None:
            client_options, tool_options = split_client_options(kwargs)
            super().__init__(**tool_options)
            core = AdapterCore(
                payment_signer,
                client=client,
                allowed_origins=allowed_origins,
                allowed_methods=allowed_methods,
                client_options=client_options,
            )
            object.__setattr__(self, "_core", core)
            object.__setattr__(self, "_client", core.client)

        def _run(self, url: str, method: str = "GET") -> str:
            raise NotImplementedError(
                "HardenedX402Tool is async-only. Use arun() or an async agent executor."
            )

        async def _arun(self, url: str, method: str = "GET") -> str:
            """Fetch *url* via x402 payment with all security controls applied."""
            return await self._core.fetch(url, method)

        async def aclose(self) -> None:
            """Close the underlying httpx client."""
            await self._client.aclose()

except ImportError:

    class HardenedX402Tool:  # type: ignore[no-redef]
        """Stub raised when langchain-core is not installed."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError("LangChain adapter requires: pip install langchain-core>=0.1.0")
