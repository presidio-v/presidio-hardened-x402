# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Enterprise-tier remote audit sinks (v0.6.0).

The base writers in :mod:`presidio_x402.audit_log` (``Null``/``Stream``/``File``)
keep audit records local. Production deployments usually need them in a central
store too — object storage for retention, or a SIEM for alerting. These sinks are
:class:`~presidio_x402._types.AuditWriter` implementations that batch records and
ship them to S3, Splunk HEC, or Datadog Logs.

Design invariants
-----------------
* **Never break the payment path.** ``write()`` only appends to an in-memory
  buffer; the network ship happens in ``flush()`` (or when a batch fills). A ship
  failure is logged and the batch is *retained* for the next flush — it never
  propagates out of ``write()``. (:class:`~presidio_x402.audit_log.AuditLog`
  re-raises writer errors, so a raising remote sink would abort a payment.)
* **Bounded memory.** The retained buffer is capped (``max_buffer``); on overflow
  the oldest records are dropped with an ERROR rather than growing without limit
  (adversary chain-03, audit-OOM). Local durability should be provided by also
  writing to a :class:`~presidio_x402.audit_log.FileAuditWriter` — see
  :class:`MultiAuditWriter`.
* **Bounded requests, isolated poison.** A flush ships the buffer in batches
  bounded by record count *and* serialised bytes, so a backlog retained across an
  outage never turns into one request the remote must reject. A record the remote
  rejects even on its own, while it accepts other batches, is dropped with an ERROR
  that names its size but never its content; it cannot block the records behind it.
* **TLS or nothing.** Every sink refuses a plaintext endpoint and an injected
  client whose certificate verification is off or cannot be confirmed (audit
  records and sink credentials would cross the network unauthenticated). The only
  way past this is ``allow_insecure_endpoint_for_testing=True``, which logs a
  WARNING on every construction and exists for local test stacks.
* **Injectable transport.** Every sink accepts a pre-built client so deployments
  control credentials/timeouts and tests need no network. When omitted, the
  client is lazily constructed (``boto3`` for S3 is an optional dependency).

Example::

    from presidio_x402.audit_log import AuditLog, FileAuditWriter
    from presidio_x402.audit_sinks import MultiAuditWriter, S3AuditWriter

    log = AuditLog(writer=MultiAuditWriter(
        FileAuditWriter("/var/log/x402-audit.jsonl"),   # local durability
        S3AuditWriter(bucket="acme-audit", key_prefix="x402/"),  # central retention
    ))
"""

from __future__ import annotations

import json
import logging
import ssl
import threading
import uuid
from collections import deque
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlparse

from .audit_log import _event_to_dict

if TYPE_CHECKING:
    from ._types import AuditEvent, AuditWriter

logger = logging.getLogger("presidio_x402.audit_sinks")

_DEFAULT_BATCH = 100
_DEFAULT_MAX_BUFFER = 10_000
# Under the smallest common intake limit (Splunk HEC's classic 1 MB request cap)
# with room for the per-record envelope each sink adds.
_DEFAULT_MAX_BATCH_BYTES = 512 * 1024
_HTTP_TIMEOUT_S = 10.0
# Consecutive records failing alone, with no successful ship in between, that we
# read as "the remote is down" rather than "these records are poison".
_OUTAGE_LONE_FAILURES = 2
_INSECURE_FLAG = "allow_insecure_endpoint_for_testing"


def _https_problem(url: str | None, *, field_name: str) -> str | None:
    """Why ``url`` is not an acceptable TLS endpoint, or ``None`` when it is."""
    parsed = urlparse(url or "")
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return f"{field_name} must be an https:// URL"
    return None


def _enforce_tls(problems: list[str | None], *, sink: str, allow_insecure: bool) -> None:
    """Refuse a sink whose transport is not verified TLS, unless the caller opted out.

    Threat: audit records (and the sink's bearer credential) sent over plaintext or
    to an unauthenticated peer can be read or rewritten in transit, defeating the
    point of shipping them off-box.
    """
    found = [p for p in problems if p is not None]
    if allow_insecure:
        logger.warning(
            "%s: %s=True, TLS checks on this audit sink are OFF (%s); never use this "
            "outside a local test stack",
            sink,
            _INSECURE_FLAG,
            "; ".join(found) or "no problem detected",
        )
        return
    if found:
        raise ValueError(
            f"{sink}: "
            + "; ".join(found)
            + f" (pass {_INSECURE_FLAG}=True only for a local test stack)"
        )


def _httpx_transport_verifies(transport: Any) -> bool:
    """True only for an ``httpx.HTTPTransport`` whose pool verifies certificates and host.

    httpx has no public "verify" attribute, so this reads the ``SSLContext`` the
    connection pool holds (``_pool._ssl_context``, present on httpx 0.27-0.28). Any
    other transport, or a layout we do not recognise, counts as unverified.
    """
    import httpx

    if not isinstance(transport, httpx.HTTPTransport):
        return False
    ctx = getattr(getattr(transport, "_pool", None), "_ssl_context", None)
    if not isinstance(ctx, ssl.SSLContext):
        return False
    return ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def _httpx_client_problem(client: Any) -> str | None:
    """Why an HTTP client cannot be trusted to verify TLS, or ``None`` if it can."""
    import httpx

    if not isinstance(client, httpx.Client):
        return "client is not an httpx.Client, so its TLS verification cannot be confirmed"
    # A mount whose value is None routes to the default transport (httpx semantics).
    mounted = [t for t in getattr(client, "_mounts", {}).values() if t is not None]
    transports = [getattr(client, "_transport", None), *mounted]
    if not all(_httpx_transport_verifies(t) for t in transports):
        return (
            "client does not verify TLS certificates "
            "(verification turned off, or a transport we cannot inspect)"
        )
    return None


def _s3_client_problem(client: Any) -> str | None:
    """Why a boto3 S3 client is not a verified-TLS client, or ``None`` if it is.

    ``meta.endpoint_url`` is public botocore API. botocore exposes the verify setting
    only as ``_endpoint.http_session._verify`` (``True``, a CA-bundle path, or
    ``False``); anything else means we are not looking at a botocore client.
    """
    unknown = "client is not a botocore S3 client, so its TLS verification cannot be confirmed"
    meta = getattr(client, "meta", None)
    session = getattr(getattr(client, "_endpoint", None), "http_session", None)
    if meta is None or session is None:
        return unknown
    problem = _https_problem(getattr(meta, "endpoint_url", None), field_name="S3 endpoint_url")
    if problem is not None:
        return problem
    verify = getattr(session, "_verify", None)
    if verify is False:
        return "S3 client was built with TLS verification disabled"
    if verify is True or (isinstance(verify, str) and verify):
        return None
    return unknown


def _require_hostname_component(value: str, *, field_name: str) -> None:
    if not value or any(ch in value for ch in "/:@?#\\"):
        raise ValueError(f"{field_name} must be a hostname, not a URL")
    labels = value.split(".")
    if any(not label or not all(c.isalnum() or c == "-" for c in label) for label in labels):
        raise ValueError(f"{field_name} must be a valid hostname component")


class _HttpClient(Protocol):
    """Minimal structural type for the injectable HTTP transport (httpx-compatible)."""

    def post(self, url: str, **kwargs: Any) -> Any:
        pass


class _BatchingSink:
    """Shared batching/buffering machinery for remote :class:`AuditWriter` sinks.

    Subclasses implement :meth:`_ship`, which must raise on failure; the base turns
    that into a retained-and-logged batch rather than a propagated exception.
    """

    def __init__(
        self,
        *,
        batch_size: int = _DEFAULT_BATCH,
        max_buffer: int = _DEFAULT_MAX_BUFFER,
        max_batch_bytes: int = _DEFAULT_MAX_BATCH_BYTES,
    ):
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if max_buffer < batch_size:
            raise ValueError("max_buffer must be >= batch_size")
        if max_batch_bytes < 1:
            raise ValueError("max_batch_bytes must be >= 1")
        self._batch_size = batch_size
        self._max_buffer = max_buffer
        self._max_batch_bytes = max_batch_bytes
        self._buffer: list[dict] = []
        self._lock = threading.Lock()

    # -- AuditWriter interface ------------------------------------------------

    def write(self, event: AuditEvent) -> None:
        flush_now = False
        with self._lock:
            self._buffer.append(_event_to_dict(event))
            if len(self._buffer) >= self._batch_size:
                flush_now = True
        if flush_now:
            self.flush()

    def flush(self) -> None:
        with self._lock:
            if not self._buffer:
                return
            pending = self._buffer
            self._buffer = []
            # Never propagate into the payment path: _drain swallows ship errors and
            # hands back what must be retained for the next flush.
            retained = self._drain(pending)
            self._buffer = retained + self._buffer
            self._cap_buffer()

    # -- batching internals ---------------------------------------------------

    def _chunks(self, records: list[dict]) -> list[list[dict]]:
        """Split ``records`` into batches bounded by count and serialised bytes.

        Threat: a backlog retained across an outage, shipped as one request, can
        exceed the remote's size limit and be rejected forever. A record larger
        than the byte bound travels alone so the remote can judge it by itself.
        """
        chunks: list[list[dict]] = []
        current: list[dict] = []
        size = 0
        for record in records:
            record_size = len(json.dumps(record, default=str).encode("utf-8"))
            full = len(current) >= self._batch_size or size + record_size > self._max_batch_bytes
            if current and full:
                chunks.append(current)
                current, size = [], 0
            current.append(record)
            size += record_size
        if current:
            chunks.append(current)
        return chunks

    def _try_ship(self, batch: list[dict]) -> bool:
        try:
            self._ship(batch)
        except Exception:
            # Ship errors are expected (outage, rejection); log and let _drain decide.
            logger.warning(
                "%s: ship of %d record(s) failed", type(self).__name__, len(batch), exc_info=True
            )
            return False
        return True

    def _drain(self, pending: list[dict]) -> list[dict]:
        """Ship ``pending`` and return the records to retain, in their original order.

        A failing batch is bisected until the record that fails alone is found, so
        one record the remote rejects cannot hold back the rest (batch poisoning).
        Two records failing alone in a row with no success between them reads as an
        outage: stop probing and retain everything not yet shipped.
        """
        queue: deque[list[dict]] = deque(self._chunks(pending))
        suspects: list[tuple[dict, int]] = []
        successes = 0
        lone_failures = 0
        while queue:
            batch = queue.popleft()
            if self._try_ship(batch):
                successes += 1
                lone_failures = 0
                continue
            if len(batch) > 1:
                mid = len(batch) // 2
                queue.appendleft(batch[mid:])
                queue.appendleft(batch[:mid])
                continue
            suspects.append((batch[0], successes))
            lone_failures += 1
            if lone_failures >= _OUTAGE_LONE_FAILURES:
                rest = [record for chunk in queue for record in chunk]
                return [record for record, _ in suspects] + rest
        return self._settle_suspects(suspects, successes)

    def _settle_suspects(self, suspects: list[tuple[dict, int]], successes: int) -> list[dict]:
        """Retry each record that failed alone; drop it only when it is proven poison.

        Proven poison: it failed alone twice and the remote accepted another batch
        after its first failure, so the remote is up and rejects this record. A
        record without that proof is retained (the remote may have just gone down).
        """
        retained: list[dict] = []
        for record, successes_before in suspects:
            if self._try_ship([record]):
                continue
            if successes > successes_before:
                self._drop_poison(record)
            else:
                retained.append(record)
        return retained

    def _drop_poison(self, record: dict) -> None:
        # The log line names the size only: the record body may carry exactly the
        # payment metadata the audit trail exists to protect.
        logger.error(
            "%s: dropped 1 audit record (%d bytes) the remote rejects on its own while "
            "accepting other batches; check the local audit file for it",
            type(self).__name__,
            len(json.dumps(record, default=str).encode("utf-8")),
        )

    def _cap_buffer(self) -> None:
        # Bound the buffer so a sustained outage cannot OOM (adversary chain-03).
        if len(self._buffer) <= self._max_buffer:
            return
        dropped = len(self._buffer) - self._max_buffer
        self._buffer = self._buffer[-self._max_buffer :]
        logger.error(
            "%s: buffer over %d, dropped %d oldest audit record(s)",
            type(self).__name__,
            self._max_buffer,
            dropped,
        )

    # -- subclass hook --------------------------------------------------------

    def _ship(self, batch: list[dict]) -> None:  # pragma: no cover - abstract
        raise NotImplementedError


def _jsonl(batch: list[dict]) -> str:
    return "\n".join(json.dumps(d, default=str) for d in batch)


class S3AuditWriter(_BatchingSink):
    """Ships batched audit records to S3 as newline-delimited JSON objects.

    One object per flushed batch, keyed ``<key_prefix><utc-iso>-<uuid>.jsonl``.
    Pass a ``client`` (a boto3 S3 client) to control credentials/region; when
    omitted, ``boto3`` is imported lazily (optional extra ``[audit-s3]``). The
    client must use an ``https://`` endpoint with certificate verification on.
    """

    def __init__(
        self,
        bucket: str,
        *,
        key_prefix: str = "x402-audit/",
        client: Any | None = None,
        batch_size: int = _DEFAULT_BATCH,
        max_buffer: int = _DEFAULT_MAX_BUFFER,
        max_batch_bytes: int = _DEFAULT_MAX_BATCH_BYTES,
        allow_insecure_endpoint_for_testing: bool = False,
    ) -> None:
        super().__init__(
            batch_size=batch_size, max_buffer=max_buffer, max_batch_bytes=max_batch_bytes
        )
        self._bucket = bucket
        self._key_prefix = key_prefix
        if client is None:
            try:
                import boto3
            except ImportError as exc:
                raise ImportError(
                    "S3AuditWriter needs boto3: pip install 'presidio-hardened-x402[audit-s3]' "
                    "(or pass an explicit client=)"
                ) from exc
            client = boto3.client("s3")
        # Checked on the default client too: AWS_ENDPOINT_URL* can point it at http://.
        _enforce_tls(
            [_s3_client_problem(client)],
            sink=type(self).__name__,
            allow_insecure=allow_insecure_endpoint_for_testing,
        )
        self._client = client

    def _ship(self, batch: list[dict]) -> None:
        ts = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%S")
        key = f"{self._key_prefix}{ts}-{uuid.uuid4().hex}.jsonl"
        self._client.put_object(Bucket=self._bucket, Key=key, Body=_jsonl(batch).encode("utf-8"))


class SplunkAuditWriter(_BatchingSink):
    """Ships batched audit records to a Splunk HTTP Event Collector (HEC) endpoint.

    ``client`` is an ``httpx.Client`` (injectable for timeout/tests; it must verify
    TLS); when omitted one is created lazily. Each record is wrapped as
    ``{"event": ...}`` per HEC, sent newline-delimited in one request per batch.
    """

    def __init__(
        self,
        hec_url: str,
        token: str,
        *,
        client: _HttpClient | None = None,
        batch_size: int = _DEFAULT_BATCH,
        max_buffer: int = _DEFAULT_MAX_BUFFER,
        max_batch_bytes: int = _DEFAULT_MAX_BATCH_BYTES,
        allow_insecure_endpoint_for_testing: bool = False,
    ) -> None:
        super().__init__(
            batch_size=batch_size, max_buffer=max_buffer, max_batch_bytes=max_batch_bytes
        )
        if client is None:
            import httpx

            client = httpx.Client(timeout=_HTTP_TIMEOUT_S)
        _enforce_tls(
            [_https_problem(hec_url, field_name="hec_url"), _httpx_client_problem(client)],
            sink=type(self).__name__,
            allow_insecure=allow_insecure_endpoint_for_testing,
        )
        self._url = hec_url
        self._headers = {"Authorization": f"Splunk {token}"}
        self._client = client

    def _ship(self, batch: list[dict]) -> None:
        body = "\n".join(json.dumps({"event": d}, default=str) for d in batch)
        # No redirects: a 3xx could carry the token and records to another origin.
        resp = self._client.post(
            self._url,
            content=body,
            headers=self._headers,
            timeout=_HTTP_TIMEOUT_S,
            follow_redirects=False,
        )
        resp.raise_for_status()


class DatadogAuditWriter(_BatchingSink):
    """Ships batched audit records to the Datadog Logs intake API.

    ``client`` is an ``httpx.Client`` (injectable; it must verify TLS); ``site``
    selects the Datadog region (e.g. ``datadoghq.eu``). One JSON-array request per
    batch.
    """

    def __init__(
        self,
        api_key: str,
        *,
        site: str = "datadoghq.com",
        source: str = "presidio-x402",
        service: str = "x402-audit",
        client: _HttpClient | None = None,
        batch_size: int = _DEFAULT_BATCH,
        max_buffer: int = _DEFAULT_MAX_BUFFER,
        max_batch_bytes: int = _DEFAULT_MAX_BATCH_BYTES,
        allow_insecure_endpoint_for_testing: bool = False,
    ) -> None:
        super().__init__(
            batch_size=batch_size, max_buffer=max_buffer, max_batch_bytes=max_batch_bytes
        )
        _require_hostname_component(site, field_name="site")
        if client is None:
            import httpx

            client = httpx.Client(timeout=_HTTP_TIMEOUT_S)
        _enforce_tls(
            [_httpx_client_problem(client)],
            sink=type(self).__name__,
            allow_insecure=allow_insecure_endpoint_for_testing,
        )
        self._url = f"https://http-intake.logs.{site}/api/v2/logs"
        self._headers = {"DD-API-KEY": api_key}
        self._source = source
        self._service = service
        self._client = client

    def _ship(self, batch: list[dict]) -> None:
        payload = [
            {
                "ddsource": self._source,
                "service": self._service,
                "message": json.dumps(d, default=str),
            }
            for d in batch
        ]
        # No redirects: a 3xx could carry the API key and records to another origin.
        resp = self._client.post(
            self._url,
            json=payload,
            headers=self._headers,
            timeout=_HTTP_TIMEOUT_S,
            follow_redirects=False,
        )
        resp.raise_for_status()


class MultiAuditWriter:
    """Fan-out :class:`AuditWriter` — writes each event to several sinks.

    The intended enterprise pattern: a local :class:`FileAuditWriter` for durable,
    fsync-backed capture *and* a remote sink for central retention/alerting. A
    failure in one writer is logged and does not stop the others or the payment.
    """

    def __init__(self, *writers: AuditWriter) -> None:
        if not writers:
            raise ValueError("MultiAuditWriter needs at least one writer")
        self._writers = writers

    def write(self, event: AuditEvent) -> None:
        for w in self._writers:
            try:
                w.write(event)
            except Exception:
                logger.exception("MultiAuditWriter: writer %r failed", type(w).__name__)

    def flush(self) -> None:
        for w in self._writers:
            try:
                flush = getattr(w, "flush", None)
                if callable(flush):
                    flush()
            except Exception:
                logger.exception("MultiAuditWriter: flush of %r failed", type(w).__name__)
