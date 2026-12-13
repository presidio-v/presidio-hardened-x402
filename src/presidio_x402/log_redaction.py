# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Sink-level secret redaction for the ``presidio_x402`` logger.

The gateway, audit log, replay guard, and MPA engine all emit structured log
events, and integrator code logs through child loggers of ``presidio_x402``.
Manual redaction at individual call sites is insufficient: a single ``logger``
call that interpolates a wallet key, bearer token, or signed ``X-PAYMENT`` token
would leak it to whatever sink the deployment has configured (stdout, files, a
SIEM forwarder).

This module installs a :class:`logging.Filter` on the ``presidio_x402`` logger at
package import time so the "secrets never reach the log sink" guarantee is
enforced for *every* record on that logger and its children — not just the calls
that remember to redact. This mirrors the family pattern established in
``presidio_angellist.hardening`` (family audit recommendation R2, 2026-06-06).

Two paths carry the filter. It sits on every namespace logger that exists at
install time, and on a handler placed first on the ``presidio_x402`` logger. Every
record from a child logger propagates through that handler before it reaches the
root handlers, so a child logger created *after* import (a lazily imported module,
a logger made inside a function) is scrubbed too. The filter also scrubs formatted
exception tracebacks and stack info, where exception messages tend to carry the
very values the message text was careful to leave out.

Limits: a child logger created after import that has its own handler, or
``propagate=False``, emits before the namespace handler sees the record; call
:func:`install_log_redaction` again after creating it. ``logging.config.dictConfig``
that configures ``presidio_x402`` replaces its handlers; call it again afterwards.

Note: this does **not** touch the tamper-evident audit trail. ``audit_log`` writes
JSON-L through its own file/stream writers, not through the ``logging`` module, so
the HMAC chain and payment records are unaffected.
"""

from __future__ import annotations

import logging
import re

# The PII filter's linear-time email scanner: a plain email regex over log text is
# quadratic on long local-part runs (GHSA-g42v-7x68-5c4x), and log lines can carry
# attacker-supplied strings.
from .pii_filter import _EmailScanner

# Each tuple is ``(pattern, replacement)``. Patterns keep a non-secret prefix in a
# capture group so the redacted line still says *what kind* of secret was scrubbed,
# which keeps logs useful for debugging without exposing the value.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Generic provider API keys (Stripe-style, Anthropic-style).
    (re.compile(r"(sk_(?:live|test)_)[A-Za-z0-9]+"), r"\1***REDACTED***"),
    (re.compile(r"(sk-ant-)[A-Za-z0-9\-_]+"), r"\1***REDACTED***"),
    # Auth headers / query params.
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1***REDACTED***"),
    (re.compile(r"(access_token=)[^&\s]+"), r"\1***REDACTED***"),
    (re.compile(r"(api_key=)[^&\s]+"), r"\1***REDACTED***"),
    (re.compile(r"(Authorization:\s*)[^\r\n]+", re.IGNORECASE), r"\1***REDACTED***"),
    # x402-specific: EVM/SVM private keys and HMAC key/signature material are
    # 32-byte hex (optionally 0x-prefixed). Wallet *addresses* are 20-byte
    # (40 hex) and are intentionally not matched here — they are pseudo-public
    # and appear in allowlists and audit records by design.
    (re.compile(r"\b(0x)?[0-9a-fA-F]{64}\b"), r"\g<1>***REDACTED***"),
]


_EMAIL_SCANNER = _EmailScanner()
_EMAIL_REPLACEMENT = "***REDACTED-EMAIL***"
# Renders exception tracebacks exactly as the stdlib default formatter would.
_EXC_FORMATTER = logging.Formatter()


def _redact_emails(text: str) -> str:
    parts: list[str] = []
    pos = 0
    for match in _EMAIL_SCANNER.finditer(text):
        parts.append(text[pos : match.start()])
        parts.append(_EMAIL_REPLACEMENT)
        pos = match.end()
    parts.append(text[pos:])
    return "".join(parts)


class SecretRedactor:
    """Scrubs secret-shaped substrings and email addresses from text before it reaches a sink."""

    def redact(self, text: str) -> str:
        for pattern, replacement in _SECRET_PATTERNS:
            text = pattern.sub(replacement, text)
        return _redact_emails(text)


class RedactingFilter(logging.Filter):
    """A ``logging.Filter`` that scrubs secrets from every record at the sink.

    Installed on the ``presidio_x402`` loggers at import time. The filter renders
    the record (applying any ``%``-args), redacts the resulting message, stores it
    back on ``record.msg`` and clears ``record.args`` so downstream handlers only
    ever format already-redacted text. The traceback is rendered into
    ``record.exc_text`` and redacted, and ``record.exc_info`` is cleared, so a
    handler that formats the exception object itself cannot bypass the scrub.
    """

    def __init__(self, redactor: SecretRedactor | None = None) -> None:
        super().__init__()
        self._redactor = redactor or SecretRedactor()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            # Never let logging crash a payment, and never pass unrendered args on
            # unscrubbed: a broken format string still drops its arguments.
            message = f"<unrenderable log message: {record.msg!s}>"
        record.msg = self._redactor.redact(message)
        record.args = None
        self._scrub_exception(record)
        return True

    def _scrub_exception(self, record: logging.LogRecord) -> None:
        # Threat: exception messages ("no account for alice@example.com", a
        # provider error echoing a key) bypass message redaction via the traceback.
        if record.exc_info and not record.exc_text:
            record.exc_text = _EXC_FORMATTER.formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = self._redactor.redact(record.exc_text)
        record.exc_info = None
        if record.stack_info:
            record.stack_info = self._redactor.redact(record.stack_info)


class _NamespaceRedactingHandler(logging.Handler):
    """First handler on ``presidio_x402``: scrubs every record propagating through it.

    Its filter mutates the shared record in place, so the root handlers that run
    after it only see redacted text. Being a handler, it would also suppress the
    stdlib ``lastResort`` output an application with no logging configured relies
    on (the import-time ERROR about missing keys, for one); ``emit`` restores that
    by forwarding to ``lastResort`` when it is the only handler on the path.
    """

    def emit(self, record: logging.LogRecord) -> None:
        if self._other_handler_on_path(record.name):
            return
        last_resort = logging.lastResort
        if last_resort is not None and record.levelno >= last_resort.level:
            last_resort.handle(record)

    def _other_handler_on_path(self, name: str) -> bool:
        current: logging.Logger | None = logging.getLogger(name)
        while current is not None:
            if any(not isinstance(h, _NamespaceRedactingHandler) for h in current.handlers):
                return True
            if not current.propagate:
                return False
            current = current.parent
        return False


_NAMESPACE = "presidio_x402"


def _namespace_loggers() -> list[logging.Logger]:
    """The ``presidio_x402`` logger plus every existing logger beneath it.

    A ``logging.Filter`` attached to a parent logger is **not** applied to records
    emitted by child loggers — filters only run on the logger the record
    originates from (and on handlers along the propagation path). The library logs
    through per-module child loggers (``presidio_x402.gateway`` etc.), so the
    filter must be attached to each of them individually. All module loggers
    already exist by the time this runs because ``__init__`` imports every
    submodule before calling :func:`install_log_redaction`.
    """
    loggers = [logging.getLogger(_NAMESPACE)]
    manager = loggers[0].manager
    prefix = _NAMESPACE + "."
    for name in list(manager.loggerDict):
        if name.startswith(prefix):
            loggers.append(logging.getLogger(name))
    return loggers


def _install_namespace_handler(flt: RedactingFilter) -> None:
    root = logging.getLogger(_NAMESPACE)
    handler = next((h for h in root.handlers if isinstance(h, _NamespaceRedactingHandler)), None)
    if handler is None:
        handler = _NamespaceRedactingHandler()
    else:
        root.removeHandler(handler)
    if not any(isinstance(f, RedactingFilter) for f in handler.filters):
        handler.addFilter(flt)
    # First in the list: a handler the application put on this logger must not
    # format the record before it is scrubbed.
    root.handlers.insert(0, handler)


def install_log_redaction(redactor: SecretRedactor | None = None) -> RedactingFilter:
    """Attach a :class:`RedactingFilter` to every ``presidio_x402`` logger and handler path.

    Idempotent and re-runnable: a single filter instance is shared across the
    namespace, a logger that already carries it is skipped, and the namespace
    handler is moved back to the front rather than duplicated. Child loggers
    created later are covered through the namespace handler; calling this again
    also attaches the filter to them directly. Returns the active filter.
    """
    loggers = _namespace_loggers()
    flt: RedactingFilter | None = None
    for logger in loggers:
        for existing in logger.filters:
            if isinstance(existing, RedactingFilter):
                flt = existing
                break
        if flt is not None:
            break
    if flt is None:
        flt = RedactingFilter(redactor)
    for logger in loggers:
        if not any(isinstance(f, RedactingFilter) for f in logger.filters):
            logger.addFilter(flt)
    _install_namespace_handler(flt)
    return flt
