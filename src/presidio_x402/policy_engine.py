# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Spending policy enforcement for x402 payment requests.

Blocks or throttles payments before execution based on configurable per-agent,
per-endpoint, and per-time-window budget limits.

Usage::

    engine = PolicyEngine(PolicyConfig(
        max_per_call_usd=0.05,
        daily_limit_usd=2.00,
        per_endpoint={"https://premium-api.io": 0.50},
        agent_id="agent-v1",
    ))
    engine.check_and_record(resource_url="https://api.example.com/data", amount_usd=0.02)
    # raises PolicyViolationError if any limit is exceeded
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit

import httpx

from .exceptions import PolicyViolationError

logger = logging.getLogger("presidio_x402.policy_engine")


def _decimal_usd(value: float | int | str | Decimal, field_name: str) -> Decimal:
    try:
        amount = Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"{field_name} must be a finite non-negative USD amount") from exc
    if not amount.is_finite() or amount < 0:
        raise ValueError(f"{field_name} must be a finite non-negative USD amount")
    return amount


@dataclass
class PolicyConfig:
    """Spending policy configuration.

    All monetary values are in USD (converted from token amounts using
    the network's current rate at payment time — callers must pass
    ``amount_usd`` to :meth:`PolicyEngine.check_and_record`).
    """

    max_per_call_usd: float | None = None
    """Block any single payment whose amount exceeds this value."""

    daily_limit_usd: float | None = None
    """Block a payment that would push 24-hour aggregate spend over this value."""

    per_endpoint: dict[str, float] = field(default_factory=dict)
    """Per-endpoint-prefix daily limits: ``{url_prefix: limit_usd}``.

    Prefixes must be ``http(s)://host[:port][/path]``. :class:`PolicyEngine`
    stores them canonicalised (lower-case scheme and host, IDNA host, default
    port and trailing ``/`` dropped) and raises ``ValueError`` for a prefix
    with no scheme or host, userinfo, a query or a fragment: such a key could
    never match a request, so its cap would silently not apply.
    """

    max_quote_increase_ratio: float | None = None
    """Block a quote that exceeds the *reference quote* for the same route by
    more than this fraction (``0.5`` → block above 1.5× the reference).

    The reference is the first quote observed for a route and moves **down**
    freely (a cheaper quote becomes the new reference) but never up on its own:
    an increase within the ratio is paid, not adopted. Without that ratchet
    stop, a server could raise its price by just under the ratio on every call
    and walk the reference to any level. A route is the redacted URL without
    query or fragment, so per-user identifiers in query strings or path
    segments collapse onto one route. ``None`` (default) disables the check.
    """

    window_seconds: int = 86_400
    """Time window for aggregate limits (default: 24 hours)."""

    agent_id: str | None = None
    """Optional agent identifier, embedded in audit events."""

    @classmethod
    def from_dict(cls, data: dict) -> PolicyConfig:
        """Build a PolicyConfig from a plain dict (TOML-friendly)."""
        return cls(
            max_per_call_usd=data.get("max_per_call_usd"),
            daily_limit_usd=data.get("daily_limit_usd"),
            per_endpoint=data.get("per_endpoint", {}),
            max_quote_increase_ratio=data.get("max_quote_increase_ratio"),
            window_seconds=data.get("window_seconds", 86_400),
            agent_id=data.get("agent_id"),
        )


def _coerce_config(config: PolicyConfig | dict | None) -> PolicyConfig:
    if config is None:
        return PolicyConfig()
    if isinstance(config, dict):
        return PolicyConfig.from_dict(config)
    return config


def _canonical_config(config: PolicyConfig) -> PolicyConfig:
    """Validate *config* and return a copy whose ``per_endpoint`` keys are canonical.

    Parse, don't validate: every per-endpoint key is reduced once, here, to the
    exact form :func:`url_match_key` derives from a request URL. A key that can
    never equal such a form (bare hostname, no scheme, userinfo, query,
    fragment) is refused, because the old behaviour was to keep it and silently
    never apply its cap (N2 / C03).
    """
    if config.max_per_call_usd is not None:
        _decimal_usd(config.max_per_call_usd, "max_per_call_usd")
    if config.daily_limit_usd is not None:
        _decimal_usd(config.daily_limit_usd, "daily_limit_usd")
    if config.max_quote_increase_ratio is not None:
        _decimal_usd(config.max_quote_increase_ratio, "max_quote_increase_ratio")
    return replace(config, per_endpoint=canonical_per_endpoint(config.per_endpoint))


def canonical_per_endpoint(per_endpoint: object) -> dict[str, float]:
    """``{url_prefix: limit_usd}`` with every prefix canonical; ``ValueError`` otherwise.

    Two keys that canonicalise to the same prefix are refused rather than
    merged: picking either cap would silently override the operator's other
    statement.
    """
    if not isinstance(per_endpoint, Mapping):
        raise ValueError("per_endpoint must be a mapping of URL prefix to USD limit")
    out: dict[str, float] = {}
    for index, (key, limit) in enumerate(per_endpoint.items()):
        where = f"per_endpoint key #{index}"
        canonical = canonical_endpoint_key(key, where=where)
        _decimal_usd(limit, f"per_endpoint value for key #{index}")
        if canonical in out:
            raise ValueError(f"{where} duplicates an earlier key after canonicalisation")
        out[canonical] = limit
    return out


_DEFAULT_PORTS = {"http": 80, "https": 443}


def url_match_key(url: object) -> tuple[str, str, str] | None:
    """``(scheme, netloc, path)`` of an http(s) URL as every key matcher sees it, or ``None``.

    Scheme and host lower-cased, host IDNA-encoded (``raw_host``), default port
    dropped, userinfo, query and fragment discarded, trailing ``/`` stripped
    from the path. Request URLs and operator keys both pass through here, so a
    spelling difference (``HTTPS://API.Foo.com:443/``) cannot move a request
    out from under its cap or allowlist. ``None`` for anything that is not an
    http(s) URL with a host: such a value never matches anything.
    """
    if not isinstance(url, str):
        return None
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):
        return None
    if parsed.scheme not in _DEFAULT_PORTS or not parsed.raw_host:
        return None
    host = parsed.raw_host.decode("ascii").lower()
    if ":" in host:
        host = f"[{host}]"  # IPv6 literal
    port = parsed.port
    netloc = host if port in (None, _DEFAULT_PORTS[parsed.scheme]) else f"{host}:{port}"
    path = parsed.raw_path.split(b"?", 1)[0].decode("ascii").rstrip("/")
    return parsed.scheme, netloc, path


def _key_defect(raw: object, *, allow_path: bool) -> str | None:
    """Why operator key *raw* can never match a request, or ``None`` if it can.

    Denials only. Messages describe the problem and never echo the key: a key
    with userinfo or a query string may carry a credential.
    """
    if not isinstance(raw, str):
        return "must be a string URL"
    if any(c.isspace() or not c.isprintable() for c in raw):
        return "must not contain whitespace or control characters"
    if "?" in raw:
        return "must not carry a query string"
    if "#" in raw:
        return "must not carry a fragment"
    try:
        parsed = httpx.URL(raw)
    except (httpx.InvalidURL, ValueError):
        return "is not a parseable URL"
    if parsed.scheme not in _DEFAULT_PORTS:
        return "needs an http:// or https:// scheme (a bare hostname never matches a request)"
    if not parsed.raw_host:
        return "has no host"
    if parsed.userinfo:
        return "must not carry userinfo (credentials)"
    if not allow_path and parsed.raw_path not in (b"", b"/"):
        return "must be an origin (scheme://host[:port]) without a path"
    return None


def canonical_endpoint_key(raw: object, *, where: str = "per_endpoint key") -> str:
    """Canonical ``scheme://host[:port][/path]`` for a per-endpoint key.

    ``ValueError`` if the key can never match a request URL.
    """
    return _canonical_key(raw, where=where, allow_path=True)


def canonical_origin_key(raw: object, *, where: str = "trusted_wallets key") -> str:
    """Canonical ``scheme://host[:port]`` for a per-origin key.

    ``ValueError`` if the key can never match a request origin.
    """
    return _canonical_key(raw, where=where, allow_path=False)


def _canonical_key(raw: object, *, where: str, allow_path: bool) -> str:
    defect = _key_defect(raw, allow_path=allow_path)
    parts = url_match_key(raw) if defect is None else None
    if parts is None:
        raise ValueError(f"{where} {defect or 'is not a parseable URL'}")
    scheme, netloc, path = parts
    return f"{scheme}://{netloc}{path}"


def quote_route(resource_url: str) -> str:
    """Route key for quote-drift tracking: scheme + host + path, no query/fragment.

    Called with the *post-redaction* URL on purpose. Redaction rewrites
    ``/user/alice@example.com/profile`` to ``/user/<EMAIL_ADDRESS>/profile``,
    so distinct per-user URLs of one priced route share a reference quote —
    and the key that lands in log and exception text is already PII-free.
    """
    u = urlsplit(resource_url)
    return f"{u.scheme}://{u.netloc}{u.path}"


class _SpendLedger:
    """Thread-safe rolling time-window spend ledger."""

    def __init__(self, window_seconds: int) -> None:
        self._window = window_seconds
        self._lock = threading.Lock()
        # List of (timestamp, amount_usd) pairs. Amounts are Decimal internally
        # so aggregate policy boundaries are not subject to binary float drift.
        self._entries: list[tuple[float, Decimal]] = []

    def _evict_stale(self, now: float) -> None:
        cutoff = now - self._window
        self._entries = [(ts, amt) for ts, amt in self._entries if ts >= cutoff]

    def _total_decimal(self) -> Decimal:
        now = time.monotonic()
        with self._lock:
            self._evict_stale(now)
            return sum((amt for _, amt in self._entries), Decimal("0"))

    def total(self) -> float:
        return float(self._total_decimal())

    def record(self, amount_usd: Decimal) -> None:
        now = time.monotonic()
        with self._lock:
            self._evict_stale(now)
            self._entries.append((now, amount_usd))

    def release(self, amount_usd: Decimal) -> bool:
        """Reverse a single previously recorded *amount_usd* entry.

        Removes the most-recent entry matching the amount (the one just
        recorded). Returns True if an entry was removed. Used for compensating
        rollback when a recorded spend is later denied or fails to settle.
        """
        with self._lock:
            for i in range(len(self._entries) - 1, -1, -1):
                if self._entries[i][1] == amount_usd:
                    del self._entries[i]
                    return True
        return False

    def would_exceed(self, amount_usd: Decimal, limit_usd: Decimal) -> bool:
        return self._total_decimal() + amount_usd > limit_usd

    def reset(self) -> None:
        with self._lock:
            self._entries.clear()

    def reconfigure_window(self, window_seconds: int) -> None:
        now = time.monotonic()
        with self._lock:
            self._window = window_seconds
            self._evict_stale(now)


def _endpoint_prefix_matches(prefix: str, url: str) -> bool:
    """True if *url* falls under per-endpoint *prefix* on a host/path boundary.

    Both sides go through :func:`url_match_key`, so they are compared in one
    canonical form. Requires an exact (scheme, host[:port]) match and, when the
    prefix carries a path, alignment on a ``/`` segment boundary. This prevents
    prefix-confusion bypasses where a sibling host or path merely shares a
    leading substring with a trusted prefix (F-01, 2026-06-03). Strict: a side
    that is not an http(s) URL with a host matches nothing; no scheme is guessed
    for a bare hostname.
    """
    p = url_match_key(prefix)
    u = url_match_key(url)
    if p is None or u is None or p[:2] != u[:2]:
        return False
    base, path = p[2], u[2]
    return base == "" or path == base or path.startswith(base + "/")


class PolicyEngine:
    """Enforces spending policy for x402 payments.

    Parameters
    ----------
    config:
        A :class:`PolicyConfig` or a plain dict (automatically converted).
    """

    def __init__(self, config: PolicyConfig | dict | None = None) -> None:
        config = _canonical_config(_coerce_config(config))
        self.config = config
        self._global_ledger = _SpendLedger(config.window_seconds)
        self._endpoint_ledgers: dict[str, _SpendLedger] = {}
        # Reference quote per route (quote-drift baseline). Written only under
        # _check_lock; in-process like the spend ledgers.
        self._reference_quotes: dict[str, Decimal] = {}
        self._ledger_lock = threading.Lock()
        # Serialises the check+record phase to prevent TOCTOU races where two
        # concurrent callers both pass would_exceed() then both record, pushing
        # aggregate spend over the configured limit.
        self._check_lock = threading.Lock()

    def update_config(self, config: PolicyConfig | dict | None) -> PolicyConfig:
        """Atomically replace the active policy configuration.

        Existing spend ledgers are preserved so a tighter limit immediately
        applies to the current rolling window. Changing ``window_seconds``
        updates the active ledgers and evicts entries that are stale under the
        new window.
        """
        new_config = _canonical_config(_coerce_config(config))
        with self._check_lock:
            self.config = new_config
            self._global_ledger.reconfigure_window(new_config.window_seconds)
            with self._ledger_lock:
                for ledger in self._endpoint_ledgers.values():
                    ledger.reconfigure_window(new_config.window_seconds)
        logger.info("PolicyEngine config hot-reloaded")
        return new_config

    def _get_endpoint_ledger(self, prefix: str) -> _SpendLedger:
        with self._ledger_lock:
            if prefix not in self._endpoint_ledgers:
                self._endpoint_ledgers[prefix] = _SpendLedger(self.config.window_seconds)
            return self._endpoint_ledgers[prefix]

    def _matching_endpoint_prefix(self, resource_url: str) -> str | None:
        """Return the longest matching per_endpoint prefix, or None.

        Matching is boundary-aware: the prefix and the URL must share the same
        scheme and host exactly, and any prefix path must align on a ``/``
        boundary. A raw ``startswith`` (the prior implementation) let a hostile
        origin whose hostname merely *begins with* a trusted prefix — e.g.
        ``https://api.example.com.attacker.com`` against a configured
        ``https://api.example.com`` — inherit that endpoint's budget
        (CWE-697 / F-01, 2026-06-03). Candidates are tried longest-first so the
        most specific configured prefix wins.
        """
        candidates = sorted(self.config.per_endpoint.keys(), key=len, reverse=True)
        for prefix in candidates:
            if _endpoint_prefix_matches(prefix, resource_url):
                return prefix
        return None

    def check_and_record(
        self,
        *,
        resource_url: str,
        amount_usd: float,
    ) -> None:
        """Check all policy limits and record the spend if all pass.

        Raises :class:`~presidio_x402.exceptions.PolicyViolationError` if any
        limit would be exceeded. If all checks pass, the amount is recorded in
        the spend ledger.

        Parameters
        ----------
        resource_url:
            The URL being paid for (post-redaction is fine; only used for
            per-endpoint matching).
        amount_usd:
            The payment amount in USD.
        """
        amount_dec = _decimal_usd(amount_usd, "amount_usd")

        # All config reads and aggregate recording are performed under one lock.
        # This keeps runtime policy hot-reloads coherent with in-flight checks
        # and preserves the original TOCTOU protection for aggregate ledgers.
        with self._check_lock:
            # 1. Per-call limit
            if self.config.max_per_call_usd is not None:
                max_per_call_dec = _decimal_usd(self.config.max_per_call_usd, "max_per_call_usd")
            else:
                max_per_call_dec = None
            if max_per_call_dec is not None and amount_dec > max_per_call_dec:
                # Host only: callers should pass the post-redaction URL, but a caller
                # that skips redaction must not get raw path or query PII into logs.
                logger.warning(
                    "Policy violation: per-call limit %.4f USD, requested %.4f USD for host %s",
                    self.config.max_per_call_usd,
                    amount_usd,
                    urlsplit(resource_url).hostname or "?",
                )
                raise PolicyViolationError(
                    f"Payment of ${amount_usd:.4f} exceeds per-call limit of "
                    f"${self.config.max_per_call_usd:.4f}",
                    amount_usd=amount_usd,
                    limit_usd=self.config.max_per_call_usd,
                    reason="per_call",
                )

            # 2. Global aggregate limit
            if self.config.daily_limit_usd is not None:
                daily_limit_dec = _decimal_usd(self.config.daily_limit_usd, "daily_limit_usd")
            else:
                daily_limit_dec = None
            if daily_limit_dec is not None and self._global_ledger.would_exceed(
                amount_dec, daily_limit_dec
            ):
                current = self._global_ledger.total()
                logger.warning(
                    "Policy violation: global limit %.2f USD, current %.4f + %.4f",
                    self.config.daily_limit_usd,
                    current,
                    amount_usd,
                )
                raise PolicyViolationError(
                    f"Payment would push aggregate spend (${current:.4f} + ${amount_usd:.4f}) "
                    f"over global limit of ${self.config.daily_limit_usd:.2f}",
                    amount_usd=amount_usd,
                    limit_usd=self.config.daily_limit_usd,
                    reason="daily_limit",
                )

            # 3. Per-endpoint limit
            prefix = self._matching_endpoint_prefix(resource_url)
            if prefix is not None:
                ep_limit = self.config.per_endpoint[prefix]
                ep_limit_dec = _decimal_usd(ep_limit, f"per_endpoint[{prefix!r}]")
                ep_ledger = self._get_endpoint_ledger(prefix)
                if ep_ledger.would_exceed(amount_dec, ep_limit_dec):
                    current = ep_ledger.total()
                    logger.warning(
                        "Policy violation: endpoint limit %.2f USD for %s, current %.4f + %.4f",
                        ep_limit,
                        prefix,
                        current,
                        amount_usd,
                    )
                    raise PolicyViolationError(
                        f"Payment would push endpoint spend for {prefix!r} "
                        f"(${current:.4f} + ${amount_usd:.4f}) over limit of ${ep_limit:.2f}",
                        amount_usd=amount_usd,
                        limit_usd=ep_limit,
                        reason="per_endpoint",
                    )

            # 4. Quote drift against the route's reference quote
            route = self._check_quote_drift(resource_url, amount_dec, amount_usd)

            # All checks passed — record atomically within the same lock acquisition
            self._global_ledger.record(amount_dec)
            if prefix is not None:
                self._get_endpoint_ledger(prefix).record(amount_dec)
            if route is not None:
                self._adopt_reference_quote(route, amount_dec)

        logger.debug("Policy check passed: %.4f USD for %s", amount_usd, resource_url)

    def _check_quote_drift(
        self, resource_url: str, amount_dec: Decimal, amount_usd: float
    ) -> str | None:
        """Raise if *amount_dec* exceeds the route's reference quote by more than
        ``max_quote_increase_ratio``. Returns the route key when the check is
        configured (so the caller can adopt the quote), else ``None``.
        Caller holds ``_check_lock``.
        """
        if self.config.max_quote_increase_ratio is None:
            return None
        ratio_dec = _decimal_usd(self.config.max_quote_increase_ratio, "max_quote_increase_ratio")
        route = quote_route(resource_url)
        reference = self._reference_quotes.get(route)
        if reference is None:
            return route
        ceiling = reference * (Decimal(1) + ratio_dec)
        if amount_dec > ceiling:
            logger.warning(
                "Policy violation: quote %.4f USD for %s exceeds reference %.4f USD "
                "by more than %s",
                amount_usd,
                route,
                reference,
                self.config.max_quote_increase_ratio,
            )
            raise PolicyViolationError(
                f"Quote of ${amount_usd:.4f} for {route!r} exceeds the reference quote of "
                f"${reference:.4f} by more than {self.config.max_quote_increase_ratio} "
                f"(ceiling ${ceiling:.4f})",
                amount_usd=amount_usd,
                limit_usd=float(ceiling),
                reason="quote_drift",
            )
        return route

    def _adopt_reference_quote(self, route: str, amount_dec: Decimal) -> None:
        """First sight, or cheaper: adopt. Dearer-within-ratio: pay, don't adopt.
        Caller holds ``_check_lock``."""
        reference = self._reference_quotes.get(route)
        if reference is None or amount_dec < reference:
            self._reference_quotes[route] = amount_dec

    def refund(self, *, resource_url: str, amount_usd: float) -> None:
        """Reverse a spend recorded by :meth:`check_and_record`.

        Compensating rollback for a payment that passed policy but was then
        denied (MPA) or failed to sign, so the ledger only reflects payments
        that actually committed (F-03). Mirrors the global + per-endpoint
        recording done at check time, under the same serialisation lock. A
        no-op if the entry has already aged out of the window.
        """
        amount_dec = _decimal_usd(amount_usd, "amount_usd")
        with self._check_lock:
            self._global_ledger.release(amount_dec)
            prefix = self._matching_endpoint_prefix(resource_url)
            if prefix is not None:
                self._get_endpoint_ledger(prefix).release(amount_dec)

    def reference_quote(self, resource_url: str) -> float | None:
        """The reference quote (USD) currently held for *resource_url*'s route."""
        with self._check_lock:
            ref = self._reference_quotes.get(quote_route(resource_url))
        return None if ref is None else float(ref)

    def set_reference_quote(self, resource_url: str, amount_usd: float) -> None:
        """Explicitly (re)base the reference quote for a route — the operator
        accepting a price increase larger than the configured ratio."""
        amount_dec = _decimal_usd(amount_usd, "amount_usd")
        with self._check_lock:
            self._reference_quotes[quote_route(resource_url)] = amount_dec

    def reset(self) -> None:
        """Reset all spend ledgers and reference quotes (useful in tests)."""
        with self._check_lock:
            self._reference_quotes.clear()
            self._global_ledger.reset()
            with self._ledger_lock:
                for ledger in self._endpoint_ledgers.values():
                    ledger.reset()
