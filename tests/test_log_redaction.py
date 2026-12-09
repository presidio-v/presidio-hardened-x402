"""Tests for sink-level secret redaction on the presidio_x402 logger (R2)."""

from __future__ import annotations

import logging

import pytest

from presidio_x402.log_redaction import (
    RedactingFilter,
    SecretRedactor,
    install_log_redaction,
)


class TestSecretRedactor:
    def setup_method(self):
        self.r = SecretRedactor()

    @pytest.mark.parametrize(
        ("raw", "must_not_contain", "must_contain"),
        [
            ("key=sk_live_abcDEF123456", "sk_live_abcDEF123456", "sk_live_"),
            ("anthropic sk-ant-api03-XyZ_-99", "XyZ_-99", "sk-ant-"),
            ("token Bearer abc.def.ghi end", "abc.def.ghi", "Bearer ***REDACTED***"),
            ("Authorization: Bearer abc.def.ghi", "abc.def.ghi", "Authorization: ***REDACTED***"),
            ("url?access_token=tok123&x=1", "tok123", "access_token="),
            ("url?api_key=KKK999&y=2", "KKK999", "api_key="),
            (
                # EVM private key / HMAC material: 32-byte hex (0x-prefixed)
                "signing with 0x" + "a" * 64,
                "0x" + "a" * 64,
                "0x***REDACTED***",
            ),
            (
                # bare 64-hex (e.g. a chain key dump)
                "chain_key=" + "b" * 64,
                "b" * 64,
                "***REDACTED***",
            ),
        ],
    )
    def test_redacts_secret_shapes(self, raw, must_not_contain, must_contain):
        out = self.r.redact(raw)
        assert must_not_contain not in out
        assert must_contain in out

    def test_wallet_address_not_redacted(self):
        # 20-byte (40 hex) addresses are pseudo-public and must survive.
        addr = "0x" + "c" * 40
        assert addr in self.r.redact(f"pay_to={addr}")

    def test_clean_text_unchanged(self):
        msg = "payment ok amount=0.01 USDC to base-sepolia"
        assert self.r.redact(msg) == msg


class TestInstallLogRedaction:
    def test_idempotent_single_filter_per_logger(self):
        install_log_redaction()
        before = [
            f for f in logging.getLogger("presidio_x402").filters if isinstance(f, RedactingFilter)
        ]
        install_log_redaction()
        after = [
            f for f in logging.getLogger("presidio_x402").filters if isinstance(f, RedactingFilter)
        ]
        assert len(before) == 1
        assert len(after) == 1

    def test_installed_at_import_on_parent(self):
        # importing presidio_x402 (done at module load) installs the filter
        filters = logging.getLogger("presidio_x402").filters
        assert any(isinstance(f, RedactingFilter) for f in filters)

    def test_covers_child_loggers(self):
        # A filter on the parent does not cover child records; install must attach
        # to each namespace logger. gateway logs through presidio_x402.gateway.
        child = logging.getLogger("presidio_x402.gateway")
        assert any(isinstance(f, RedactingFilter) for f in child.filters)

    def test_child_logger_record_is_redacted(self, caplog):
        install_log_redaction()
        child = logging.getLogger("presidio_x402.gateway")
        with caplog.at_level(logging.INFO, logger="presidio_x402.gateway"):
            child.info("leaked Bearer %s now", "abc.def.ghi")
        joined = " ".join(r.getMessage() for r in caplog.records)
        assert "abc.def.ghi" not in joined
        assert "Bearer ***REDACTED***" in joined

    def test_newly_created_child_logger_covered_after_reinstall(self):
        logging.getLogger("presidio_x402.brand_new_child")
        install_log_redaction()
        child = logging.getLogger("presidio_x402.brand_new_child")
        assert any(isinstance(f, RedactingFilter) for f in child.filters)


class TestLateLoggersAndExceptions:
    """C12: loggers created after import and exception text are scrubbed too."""

    def test_email_redacted(self):
        out = SecretRedactor().redact("no account for alice.smith+x@example.com here")
        assert "alice.smith+x@example.com" not in out
        assert "***REDACTED-EMAIL***" in out

    def test_logger_created_after_import_is_redacted_without_reinstall(self, caplog):
        late = logging.getLogger("presidio_x402.created_after_import_c12")
        assert not late.filters  # no per-logger filter: only the namespace path covers it
        with caplog.at_level(logging.INFO, logger="presidio_x402"):
            late.info("leaked Bearer %s now", "abc.def.ghi")
        assert "abc.def.ghi" not in caplog.text
        assert "Bearer ***REDACTED***" in caplog.text

    def test_lazy_capability_enforcer_logger_is_redacted(self, caplog):
        lazy = logging.getLogger("presidio_x402.capability_enforcer")
        with caplog.at_level(logging.ERROR, logger="presidio_x402"):
            lazy.error("verifier said sk_live_abcDEF123456")
        assert "abcDEF123456" not in caplog.text

    def test_exception_traceback_is_scrubbed(self, caplog):
        late = logging.getLogger("presidio_x402.created_after_import_exc")
        with caplog.at_level(logging.ERROR, logger="presidio_x402"):
            try:
                raise ValueError("no wallet for alice@example.com, key 0x" + "d" * 64)
            except ValueError:
                late.exception("lookup failed")
        assert "lookup failed" in caplog.text
        assert "ValueError" in caplog.text  # the traceback itself survives
        assert "alice@example.com" not in caplog.text
        assert "d" * 64 not in caplog.text
        assert "***REDACTED-EMAIL***" in caplog.text
        record = caplog.records[-1]
        assert record.exc_info is None  # no raw exception left for a handler to re-render

    def test_namespace_handler_is_first_and_single(self):
        install_log_redaction()
        install_log_redaction()
        handlers = logging.getLogger("presidio_x402").handlers
        redacting = [h for h in handlers if any(isinstance(f, RedactingFilter) for f in h.filters)]
        assert len(redacting) == 1
        assert handlers[0] is redacting[0]

    def test_last_resort_output_preserved_and_redacted(self, monkeypatch):
        # An application with no logging configured must still see ERRORs on stderr
        # (the stdlib lastResort), and they must be scrubbed.
        import io

        stream = io.StringIO()
        monkeypatch.setattr(logging, "lastResort", logging.StreamHandler(stream))
        monkeypatch.setattr(logging.getLogger(), "handlers", [])
        logging.getLogger("presidio_x402.created_after_import_lr").error("contact bob@example.com")
        assert "contact ***REDACTED-EMAIL***" in stream.getvalue()
        assert "bob@example.com" not in stream.getvalue()

    def test_unrenderable_message_drops_args(self):
        record = logging.LogRecord(
            "presidio_x402.x", logging.INFO, __file__, 1, "%d %d", ("sk_live_abc123",), None
        )
        RedactingFilter().filter(record)
        assert record.args is None
        assert "sk_live_abc123" not in record.getMessage()
