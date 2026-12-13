"""v0.6.0 hardening: remote audit sinks (S3 / Splunk / Datadog) + fan-out.

Transports are injected fakes — no network, no boto3/httpx clients constructed.
Covers batching, flush of a partial batch, fail-safe retention (a ship failure
never propagates into the payment path), bounded-buffer drop, and fan-out.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from types import SimpleNamespace

import httpx
import pytest

from presidio_x402._types import AuditEvent
from presidio_x402.audit_sinks import (
    DatadogAuditWriter,
    MultiAuditWriter,
    S3AuditWriter,
    SplunkAuditWriter,
)


def _event(i: int = 0) -> AuditEvent:
    return AuditEvent(
        timestamp=datetime.now(tz=UTC),
        event_type="PAYMENT_ALLOWED",
        resource_url=f"https://api.example.com/v1/data/{i}",
        amount_usd=0.01,
        network="base-sepolia",
        agent_id="test-agent",
        outcome="allowed",
    )


# The fakes below are not TLS clients, so the sinks refuse them unless the
# test-stack opt-out is passed (see the C11 tests further down).
INSECURE = {"allow_insecure_endpoint_for_testing": True}

# --- fakes -----------------------------------------------------------------


class FakeS3:
    def __init__(self):
        self.puts: list[dict] = []

    def put_object(self, *, Bucket, Key, Body):  # noqa: N803 - boto3 PascalCase kwargs
        self.puts.append({"Bucket": Bucket, "Key": Key, "Body": Body})


class FakeResp:
    def __init__(self, ok=True):
        self._ok = ok

    def raise_for_status(self):
        if not self._ok:
            raise RuntimeError("HTTP error")


class FakeHttp:
    def __init__(self, ok=True):
        self.ok = ok
        self.calls: list[dict] = []

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return FakeResp(self.ok)


# --- S3 --------------------------------------------------------------------


def test_s3_ships_on_full_batch_as_jsonl():
    s3 = FakeS3()
    w = S3AuditWriter(bucket="b", key_prefix="x402/", client=s3, batch_size=3, **INSECURE)
    for i in range(3):
        w.write(_event(i))
    assert len(s3.puts) == 1
    body = s3.puts[0]["Body"].decode("utf-8")
    assert len(body.splitlines()) == 3
    assert s3.puts[0]["Key"].startswith("x402/") and s3.puts[0]["Key"].endswith(".jsonl")
    # each line is a valid audit dict
    assert all(json.loads(line)["event_type"] == "PAYMENT_ALLOWED" for line in body.splitlines())


def test_s3_flush_ships_partial_batch():
    s3 = FakeS3()
    w = S3AuditWriter(bucket="b", client=s3, batch_size=100, **INSECURE)
    w.write(_event())
    assert s3.puts == []  # below batch size, nothing shipped yet
    w.flush()
    assert len(s3.puts) == 1


# --- Splunk / Datadog ------------------------------------------------------


def test_splunk_posts_hec_events_with_auth():
    http = FakeHttp()
    w = SplunkAuditWriter(
        "https://hec:8088/services/collector", "TOKEN", client=http, batch_size=2, **INSECURE
    )
    w.write(_event(0))
    w.write(_event(1))
    assert len(http.calls) == 1
    call = http.calls[0]
    assert call["headers"]["Authorization"] == "Splunk TOKEN"
    lines = call["content"].splitlines()
    assert len(lines) == 2 and all("event" in json.loads(line) for line in lines)


def test_splunk_rejects_plaintext_hec_url():
    with pytest.raises(ValueError, match="https://"):
        SplunkAuditWriter("http://hec:8088/services/collector", "TOKEN", client=FakeHttp())


def test_datadog_posts_json_array_with_site_and_key():
    http = FakeHttp()
    w = DatadogAuditWriter("DDKEY", site="datadoghq.eu", client=http, batch_size=1, **INSECURE)
    w.write(_event())
    call = http.calls[0]
    assert "datadoghq.eu" in call["url"]
    assert call["headers"]["DD-API-KEY"] == "DDKEY"
    assert isinstance(call["json"], list) and call["json"][0]["ddsource"] == "presidio-x402"


def test_datadog_rejects_site_url_injection():
    with pytest.raises(ValueError, match="hostname"):
        DatadogAuditWriter("DDKEY", site="datadoghq.com@evil.example", client=FakeHttp())


# --- fail-safe + bounded buffer --------------------------------------------


def test_ship_failure_is_retained_not_raised():
    http = FakeHttp(ok=False)
    w = SplunkAuditWriter("https://hec/x", "T", client=http, batch_size=1, **INSECURE)
    # write triggers a flush that fails — must NOT raise into the caller
    w.write(_event())
    assert len(w._buffer) == 1  # retained for retry
    # transport recovers; next flush drains the buffer
    http.ok = True
    w.flush()
    assert w._buffer == []


def test_bounded_buffer_drops_oldest_under_sustained_failure():
    http = FakeHttp(ok=False)
    w = SplunkAuditWriter(
        "https://hec/x", "T", client=http, batch_size=1, max_buffer=2, **INSECURE
    )
    for i in range(5):
        w.write(_event(i))
    assert len(w._buffer) <= 2  # capped despite 5 writes, never raised


# --- fan-out ---------------------------------------------------------------


def test_multi_writer_fans_out_and_isolates_failure():
    s3 = FakeS3()
    good = S3AuditWriter(bucket="b", client=s3, batch_size=1, **INSECURE)

    class Raising:
        def write(self, event):
            raise RuntimeError("boom")

        def flush(self):
            raise RuntimeError("boom")

    multi = MultiAuditWriter(Raising(), good)
    multi.write(_event())  # raising writer must not stop the good one
    multi.flush()
    assert len(s3.puts) == 1


def test_multi_writer_requires_at_least_one():
    with pytest.raises(ValueError):
        MultiAuditWriter()


# --- C11: TLS on audit sinks -------------------------------------------------


def _botocore_shaped(endpoint_url: str, verify) -> SimpleNamespace:
    """A stand-in exposing exactly the botocore attributes the S3 check reads."""
    return SimpleNamespace(
        meta=SimpleNamespace(endpoint_url=endpoint_url),
        _endpoint=SimpleNamespace(http_session=SimpleNamespace(_verify=verify)),
        put_object=FakeS3().put_object,
    )


def test_s3_rejects_plaintext_endpoint():
    with pytest.raises(ValueError, match="https://"):
        S3AuditWriter(bucket="b", client=_botocore_shaped("http://minio:9000", True))


def test_s3_rejects_client_with_verify_disabled():
    with pytest.raises(ValueError, match="verification disabled"):
        S3AuditWriter(bucket="b", client=_botocore_shaped("https://s3.amazonaws.com", False))


def test_s3_rejects_client_whose_tls_cannot_be_confirmed():
    with pytest.raises(ValueError, match="cannot be confirmed"):
        S3AuditWriter(bucket="b", client=FakeS3())


@pytest.mark.parametrize("verify", [True, "/etc/ssl/cert.pem"])
def test_s3_accepts_verified_https_client(verify):
    S3AuditWriter(bucket="b", client=_botocore_shaped("https://s3.amazonaws.com", verify))


def _unverified_client() -> httpx.Client:
    # Deliberately insecure: the sinks must refuse exactly this client.
    return httpx.Client(verify=False)  # noqa: S501


def test_httpx_client_with_verify_false_is_rejected():
    with pytest.raises(ValueError, match="does not verify TLS"):
        SplunkAuditWriter("https://hec/x", "T", client=_unverified_client())
    with pytest.raises(ValueError, match="does not verify TLS"):
        DatadogAuditWriter("K", client=_unverified_client())


def test_httpx_client_with_unverified_mount_is_rejected():
    client = httpx.Client(mounts={"https://": httpx.HTTPTransport(verify=False)})
    with pytest.raises(ValueError, match="does not verify TLS"):
        SplunkAuditWriter("https://hec/x", "T", client=client)


def test_httpx_client_with_custom_transport_is_rejected():
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    with pytest.raises(ValueError, match="does not verify TLS"):
        DatadogAuditWriter("K", client=client)


def test_non_httpx_client_is_rejected():
    with pytest.raises(ValueError, match="cannot be confirmed"):
        SplunkAuditWriter("https://hec/x", "T", client=FakeHttp())


def test_verifying_httpx_clients_are_accepted():
    SplunkAuditWriter("https://hec/x", "T", client=httpx.Client(timeout=5.0))
    DatadogAuditWriter("K")  # default client


def test_insecure_opt_out_allows_local_stack_and_warns(caplog):
    with caplog.at_level(logging.WARNING, logger="presidio_x402.audit_sinks"):
        w = SplunkAuditWriter(
            "http://localhost:8088/x", "T", client=_unverified_client(), **INSECURE
        )
    assert w is not None
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "allow_insecure_endpoint_for_testing=True" in text
    assert "hec_url must be an https:// URL" in text


def test_http_post_sets_timeout_and_refuses_redirects():
    http = FakeHttp()
    w = SplunkAuditWriter("https://hec/x", "T", client=http, batch_size=1, **INSECURE)
    w.write(_event())
    assert http.calls[0]["timeout"] > 0
    assert http.calls[0]["follow_redirects"] is False


# --- batch poisoning ---------------------------------------------------------

_POISON_MARKER = "poison-" + "x" * 4000


def _poison_event() -> AuditEvent:
    e = _event(0)
    return AuditEvent(
        timestamp=e.timestamp,
        event_type=e.event_type,
        resource_url=f"https://api.example.com/{_POISON_MARKER}",
        amount_usd=e.amount_usd,
        network=e.network,
        agent_id=e.agent_id,
        outcome=e.outcome,
    )


class PickyHec:
    """A remote that rejects any batch containing an oversized record (HTTP 413)."""

    def __init__(self, limit: int = 2000, down: bool = False):
        self.limit = limit
        self.down = down
        self.shipped: list[str] = []
        self.requests = 0

    def post(self, url, **kwargs):
        self.requests += 1
        lines = kwargs["content"].splitlines()
        rejected = self.down or any(len(line) > self.limit for line in lines)
        if not rejected:
            self.shipped.extend(lines)
        return FakeResp(not rejected)


def test_one_rejected_record_does_not_block_the_rest(caplog):
    remote = PickyHec()
    w = SplunkAuditWriter(
        "https://hec/x", "T", client=remote, batch_size=10, max_buffer=50, **INSECURE
    )
    with caplog.at_level(logging.ERROR, logger="presidio_x402.audit_sinks"):
        w.write(_poison_event())
        for i in range(1, 25):
            w.write(_event(i))
        w.flush()
    # Before the fix nothing shipped until max_buffer overflow evicted the poison.
    assert len(remote.shipped) == 24
    assert w._buffer == []
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert any("dropped 1 audit record" in m for m in errors)
    # The drop event never carries the record body.
    assert all(_POISON_MARKER not in m for m in errors)


def test_outage_retains_everything_with_bounded_probing():
    remote = PickyHec(down=True)
    w = SplunkAuditWriter(
        "https://hec/x", "T", client=remote, batch_size=8, max_buffer=1000, **INSECURE
    )
    for i in range(7):
        w.write(_event(i))
    w.flush()
    assert len(w._buffer) == 7  # nothing dropped as "poison" while the remote is down
    assert remote.requests <= 8  # bisection stops after two lone failures
    remote.down = False
    w.flush()
    assert w._buffer == [] and len(remote.shipped) == 7


def test_transient_lone_failure_is_retried_not_dropped():
    class FlakyOnce(FakeHttp):
        def post(self, url, **kwargs):
            self.calls.append(kwargs)
            return FakeResp(len(self.calls) != 1)

    http = FlakyOnce()
    w = SplunkAuditWriter("https://hec/x", "T", client=http, batch_size=1, **INSECURE)
    w.write(_event())
    assert w._buffer == []
    assert len(http.calls) == 2  # failed once alone, retried, shipped


def test_retained_backlog_ships_in_bounded_batches():
    http = FakeHttp(ok=False)
    w = SplunkAuditWriter(
        "https://hec/x", "T", client=http, batch_size=5, max_buffer=100, **INSECURE
    )
    for i in range(23):
        w.write(_event(i))
    http.ok, http.calls = True, []
    w.flush()
    assert w._buffer == []
    assert all(len(c["content"].splitlines()) <= 5 for c in http.calls)


def test_batches_are_bounded_by_bytes():
    http = FakeHttp()
    w = SplunkAuditWriter(
        "https://hec/x", "T", client=http, batch_size=100, max_batch_bytes=600, **INSECURE
    )
    for i in range(10):
        w.write(_event(i))
    w.flush()
    assert len(http.calls) > 1
    assert sum(len(c["content"].splitlines()) for c in http.calls) == 10


def test_max_batch_bytes_must_be_positive():
    with pytest.raises(ValueError, match="max_batch_bytes"):
        SplunkAuditWriter("https://hec/x", "T", client=FakeHttp(), max_batch_bytes=0, **INSECURE)
