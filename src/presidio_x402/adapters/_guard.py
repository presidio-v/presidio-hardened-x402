# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Framework-free core of the LLM tool adapters.

A tool that gives a model fetch-and-pay authority must decide, without the
model, which requests may leave the process. :class:`AdapterCore` holds that
decision for both the LangChain and the CrewAI tool:

- **Origins.** With ``allowed_origins`` only those origins (scheme, host, port)
  are reached. Without it, only ``https`` URLs are reached, through a transport
  that resolves the host once, refuses loopback, private, link-local and other
  non-public addresses, and connects to the checked address (no DNS rebinding,
  no redirects, no proxy from the environment).
- **Methods.** ``allowed_methods`` (default ``GET`` and ``POST``).
- **Payee controls.** Every :class:`~presidio_x402.gateway.HardenedX402Client`
  option is forwarded, or a prebuilt client is used as is, so
  ``trusted_wallets``, ``wallet_pinning``, MPA, the capability enforcer and the
  decision-ref emitter apply to model-driven payments.
- **A bound.** Construction is refused unless there is a prebuilt client, an
  origin allowlist, or a policy with ``max_per_call_usd`` or ``daily_limit_usd``.
"""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING, Any

import httpx

from .._netguard import BlockedDestinationError, GuardedTransport, ip_is_blocked
from ..core import resource_origin
from ..exceptions import X402PaymentError
from ..gateway import HardenedX402Client
from ..policy_engine import _coerce_config

if TYPE_CHECKING:
    from collections.abc import Iterable

__all__ = ["DEFAULT_ALLOWED_METHODS", "AdapterCore", "split_client_options"]

DEFAULT_ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "POST"})

CLIENT_OPTIONS: frozenset[str] = frozenset(
    name
    for name in inspect.signature(HardenedX402Client.__init__).parameters
    if name not in ("self", "payment_signer")
)


def split_client_options(kwargs: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split constructor kwargs into ``(client options, framework options)``."""
    client = {k: v for k, v in kwargs.items() if k in CLIENT_OPTIONS}
    rest = {k: v for k, v in kwargs.items() if k not in CLIENT_OPTIONS}
    return client, rest


def _canonical_origin(origin: str) -> str:
    try:
        url = httpx.URL(origin)
    except httpx.InvalidURL as exc:
        raise ValueError("allowed_origins entry is not a URL") from exc
    if url.scheme not in ("http", "https") or not url.host:
        raise ValueError("allowed_origins entries must be absolute http(s) origins")
    if url.path not in ("", "/") or url.query or url.fragment:
        raise ValueError("allowed_origins entries must not carry a path, query or fragment")
    return resource_origin(str(url))


def _has_cap(policy: Any) -> bool:
    config = _coerce_config(policy)
    return config.max_per_call_usd is not None or config.daily_limit_usd is not None


class AdapterCore:
    """Request guard plus client for one adapter tool instance."""

    def __init__(
        self,
        payment_signer: Any = None,
        *,
        client: HardenedX402Client | None = None,
        allowed_origins: Iterable[str] | None = None,
        allowed_methods: Iterable[str] | None = None,
        client_options: dict[str, Any] | None = None,
    ) -> None:
        options = dict(client_options or {})
        if isinstance(allowed_origins, str):
            raise TypeError("allowed_origins must be an iterable of origins, not a string")
        self._origins: frozenset[str] | None = (
            frozenset(_canonical_origin(o) for o in allowed_origins)
            if allowed_origins is not None
            else None
        )
        if self._origins is not None and not self._origins:
            raise ValueError("allowed_origins is empty; no request could be made")
        self._methods = frozenset(m.upper() for m in (allowed_methods or DEFAULT_ALLOWED_METHODS))
        if client is not None:
            if payment_signer is not None or options:
                raise ValueError(
                    "pass either a prebuilt client= or a payment_signer with client options"
                )
            self.client = client
            self._guarded = False
            return
        if payment_signer is None:
            raise ValueError("payment_signer is required unless client= is given")
        if self._origins is None and not _has_cap(options.get("policy")):
            raise ValueError(
                "refusing an unbounded payment tool: pass allowed_origins=, a prebuilt "
                "client=, or a policy with max_per_call_usd or daily_limit_usd"
            )
        self._guarded = self._origins is None and options.get("httpx_client") is None
        if self._guarded:
            options["httpx_client"] = httpx.AsyncClient(
                timeout=30.0,
                follow_redirects=False,
                trust_env=False,
                transport=GuardedTransport(),
            )
        self.client = HardenedX402Client(payment_signer=payment_signer, **options)

    def check(self, method: str, url: str) -> str:
        """Return the upper-cased method if the request may be sent, else raise.

        The error message never echoes the URL: it came from the model and may
        carry injected content or personal data.
        """
        verb = str(method).upper()
        if verb not in self._methods:
            raise X402PaymentError("HTTP method not allowed for this payment tool")
        try:
            target = httpx.URL(str(url))
        except httpx.InvalidURL as exc:
            raise X402PaymentError("URL is not valid") from exc
        if target.scheme not in ("http", "https") or not target.host:
            raise X402PaymentError("URL must be absolute http(s)")
        if self._origins is not None:
            if resource_origin(str(target)) not in self._origins:
                raise X402PaymentError("URL origin is not in allowed_origins")
            return verb
        if target.scheme != "https":
            raise X402PaymentError("only https URLs are allowed without allowed_origins")
        if ip_is_blocked(target.host):
            raise X402PaymentError("URL points to a non-public address")
        return verb

    async def fetch(self, url: str, method: str = "GET") -> str:
        """Check the request, send it through the hardened client, return the body."""
        verb = self.check(method, url)
        try:
            response = await self.client.request(verb, str(url))
        except BlockedDestinationError as exc:
            raise X402PaymentError(f"Request refused: {exc}") from None
        return response.text

    async def aclose(self) -> None:
        await self.client.aclose()
