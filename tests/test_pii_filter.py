"""Tests for PIIFilter — PII detection and redaction in payment metadata."""

from __future__ import annotations

import sys
import time
import types

import pytest

from presidio_x402.exceptions import X402PaymentError
from presidio_x402.pii_filter import PIIFilter


class TestPIIFilterRegexMode:
    """Tests for regex-mode PII detection (default, zero-setup)."""

    def setup_method(self):
        self.filt = PIIFilter(mode="regex")

    # ------------------------------------------------------------------
    # Email detection
    # ------------------------------------------------------------------
    def test_detects_email_in_plain_string(self):
        _, entities = self.filt.scan_and_redact("Contact alice@example.com for details")
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_redacts_email_in_resource_url(self):
        redacted, entities = self.filt.scan_and_redact(
            "https://api.example.com/user/alice@example.com/data"
        )
        assert "alice@example.com" not in redacted
        assert "<REDACTED>" in redacted
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_email_pattern_is_linear_on_long_runs(self):
        # GHSA-g42v-7x68-5c4x: a long run of local-part characters with no "@" was
        # quadratic (32 KB: 2.5 s). 256 KB would take minutes; now milliseconds.
        long_run = "a" * (1 << 18)
        start = time.perf_counter()
        redacted, entities = self.filt.scan_and_redact(long_run)
        assert time.perf_counter() - start < 2.0
        assert redacted == long_run and not entities

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("mail x.y+tag@example.co.uk now", ["x.y+tag@example.co.uk"]),
            ("a@b.cc,d@e.ff", ["a@b.cc", "d@e.ff"]),
            ("<bob_1@mail.example.org>", ["bob_1@mail.example.org"]),
            ("x" * 5000 + "@example.com", ["x" * 5000 + "@example.com"]),
        ],
    )
    def test_email_matches_are_unchanged_by_the_anchor(self, text, expected):
        _, entities = self.filt.scan_and_redact(text)
        found = [e.original_text for e in entities if e.entity_type == "EMAIL_ADDRESS"]
        assert found == expected

    def test_email_original_text_preserved_in_entity_result(self):
        _, entities = self.filt.scan_and_redact("user@test.org")
        assert entities[0].original_text == "user@test.org"

    # ------------------------------------------------------------------
    # SSN detection
    # ------------------------------------------------------------------
    def test_detects_us_ssn_with_dashes(self):
        _, entities = self.filt.scan_and_redact("SSN: 123-45-6789")
        assert any(e.entity_type == "US_SSN" for e in entities)

    def test_detects_us_ssn_without_dashes(self):
        _, entities = self.filt.scan_and_redact("ssn=123456789 query")
        assert any(e.entity_type == "US_SSN" for e in entities)

    def test_does_not_detect_invalid_ssn_000(self):
        _, entities = self.filt.scan_and_redact("000-00-0000")
        # 000-xx-xxxx is invalid SSN prefix
        ssn_entities = [e for e in entities if e.entity_type == "US_SSN"]
        assert len(ssn_entities) == 0

    # ------------------------------------------------------------------
    # Credit card detection
    # ------------------------------------------------------------------
    def test_detects_visa_card_number(self):
        _, entities = self.filt.scan_and_redact("card=4111111111111111")
        assert any(e.entity_type == "CREDIT_CARD" for e in entities)

    def test_detects_visa_card_number_with_dashes_in_url(self):
        redacted, entities = self.filt.scan_and_redact(
            "https://pay.example/checkout?card=4111-1111-1111-1111"
        )
        assert "4111-1111-1111-1111" not in redacted
        assert "<REDACTED>" in redacted
        assert any(e.entity_type == "CREDIT_CARD" for e in entities)

    def test_detects_card_number_with_spaces(self):
        redacted, entities = self.filt.scan_and_redact("card 5500 0055 5555 5559")
        assert "5500 0055 5555 5559" not in redacted
        assert any(e.entity_type == "CREDIT_CARD" for e in entities)

    def test_detects_card_number_with_unicode_hyphens_after_normalisation(self):
        redacted, entities = self.filt.scan_and_redact("card=4111\u20111111\u20111111\u20111111")
        assert "4111-1111-1111-1111" not in redacted
        assert any(e.entity_type == "CREDIT_CARD" for e in entities)

    def test_detects_mastercard_number(self):
        _, entities = self.filt.scan_and_redact("5500005555555559")
        assert any(e.entity_type == "CREDIT_CARD" for e in entities)

    # ------------------------------------------------------------------
    # Phone number detection
    # ------------------------------------------------------------------
    def test_detects_us_phone_with_dashes(self):
        _, entities = self.filt.scan_and_redact("Call 415-555-1234 now")
        assert any(e.entity_type == "PHONE_NUMBER" for e in entities)

    def test_detects_us_phone_with_parens(self):
        _, entities = self.filt.scan_and_redact("(415) 555-1234")
        assert any(e.entity_type == "PHONE_NUMBER" for e in entities)

    # ------------------------------------------------------------------
    # No false positives
    # ------------------------------------------------------------------
    def test_clean_url_no_entities(self):
        _, entities = self.filt.scan_and_redact("https://api.example.com/v1/resource")
        assert entities == []

    def test_empty_string_returns_empty(self):
        redacted, entities = self.filt.scan_and_redact("")
        assert redacted == ""
        assert entities == []

    def test_none_safe_string_passthrough(self):
        # No entities in a typical resource URL without PII
        _, entities = self.filt.scan_and_redact("https://payments.example.com/items/42")
        assert entities == []

    # ------------------------------------------------------------------
    # Entity filtering
    # ------------------------------------------------------------------
    def test_entity_filter_limits_detection(self):
        filt = PIIFilter(mode="regex", entities=["EMAIL_ADDRESS"])
        text = "email@example.com and SSN 123-45-6789"
        _, entities = filt.scan_and_redact(text)
        types = {e.entity_type for e in entities}
        assert "EMAIL_ADDRESS" in types
        assert "US_SSN" not in types

    def test_entity_filter_empty_list_finds_nothing(self):
        filt = PIIFilter(mode="regex", entities=[])
        _, entities = filt.scan_and_redact("alice@example.com 123-45-6789")
        assert entities == []

    # ------------------------------------------------------------------
    # Overlapping match handling
    # ------------------------------------------------------------------
    def test_overlapping_matches_deduplicated(self):
        # A string that could match multiple patterns should not double-redact
        text = "alice@example.com"
        redacted, entities = self.filt.scan_and_redact(text)
        assert redacted.count("<") == 1

    # ------------------------------------------------------------------
    # scan_payment_fields
    # ------------------------------------------------------------------
    def test_scan_payment_fields_returns_four_tuple(self):
        result = self.filt.scan_payment_fields(
            resource_url="https://api.example.com/user/alice@example.com",
            description="Data for alice@example.com",
            reason="user=alice@example.com",
        )
        clean_url, clean_desc, clean_reason, all_entities = result
        assert "alice@example.com" not in clean_url
        assert "alice@example.com" not in clean_desc
        assert "alice@example.com" not in clean_reason
        assert len(all_entities) == 3

    def test_scan_payment_fields_redacts_separated_cards_in_all_primary_fields(self):
        clean_url, clean_desc, clean_reason, entities = self.filt.scan_payment_fields(
            resource_url="https://pay.example?card=4111-1111-1111-1111",
            description="use 5500 0055 5555 5559",
            reason="fallback card 3714-496353-98431",
        )
        assert "4111-1111-1111-1111" not in clean_url
        assert "5500 0055 5555 5559" not in clean_desc
        assert "3714-496353-98431" not in clean_reason
        assert sum(1 for e in entities if e.entity_type == "CREDIT_CARD") == 3

    def test_scan_payment_fields_clean_input_unchanged(self):
        clean_url, clean_desc, clean_reason, entities = self.filt.scan_payment_fields(
            resource_url="https://api.example.com/items/42",
            description="Item access",
            reason="API call",
        )
        assert clean_url == "https://api.example.com/items/42"
        assert clean_desc == "Item access"
        assert clean_reason == "API call"
        assert entities == []

    # ------------------------------------------------------------------
    # Custom redaction template
    # ------------------------------------------------------------------
    def test_custom_redaction_template(self):
        filt = PIIFilter(mode="regex", redaction_template="[REDACTED:{entity_type}]")
        redacted, _ = filt.scan_and_redact("alice@example.com")
        assert "[REDACTED:EMAIL_ADDRESS]" in redacted

    # ------------------------------------------------------------------
    # NLP mode branch behavior (dependency-free fakes)
    # ------------------------------------------------------------------
    def test_nlp_scan_uses_analyzer_results_and_custom_operator(self, monkeypatch):
        class FakeOperatorConfig:
            def __init__(self, operator_name, params):
                self.operator_name = operator_name
                self.params = params

        monkeypatch.setitem(
            sys.modules,
            "presidio_anonymizer.entities",
            types.SimpleNamespace(OperatorConfig=FakeOperatorConfig),
        )

        class Finding:
            entity_type = "EMAIL_ADDRESS"
            start = 8
            end = 25
            score = 0.9

        class LowConfidenceFinding:
            entity_type = "PHONE_NUMBER"
            start = 0
            end = 7
            score = 0.1

        class FakeAnalyzer:
            def analyze(self, *, text, entities, language):
                assert text == "Contact alice@example.com"
                assert entities == ["EMAIL_ADDRESS"]
                assert language == "en"
                return [Finding(), LowConfidenceFinding()]

        class FakeAnonymizer:
            def anonymize(self, *, text, analyzer_results, operators):
                assert len(analyzer_results) == 1
                cfg = operators["EMAIL_ADDRESS"]
                assert cfg.operator_name == "replace"
                assert cfg.params == {"new_value": "[EMAIL_ADDRESS]"}
                return types.SimpleNamespace(
                    text=text.replace("alice@example.com", "[EMAIL_ADDRESS]")
                )

        filt = PIIFilter(
            mode="regex",
            entities=["EMAIL_ADDRESS"],
            redaction_template="[{entity_type}]",
            min_score=0.5,
        )
        filt.mode = "nlp"
        filt._analyzer = FakeAnalyzer()
        filt._anonymizer = FakeAnonymizer()

        redacted, entities = filt.scan_and_redact("Contact alice@example.com")

        assert redacted == "Contact [EMAIL_ADDRESS]"
        assert len(entities) == 1
        assert entities[0].entity_type == "EMAIL_ADDRESS"
        assert entities[0].original_text == "alice@example.com"

    def test_nlp_mode_registers_structural_recognizers(self, monkeypatch):
        # Regression: NLP mode must be a SUPERSET of regex mode. Presidio's predefined
        # US_SSN/PHONE recognizers score plain dashed patterns ~0.05 (below min_score),
        # so without registering our high-confidence structural recognizers the *paid*
        # NLP tier silently misses SSNs and phone numbers the free regex tier catches.
        from presidio_x402.pii_filter import _REGEX_PATTERNS, _STRUCTURAL_NLP_SCORE

        registered = []

        class FakePattern:
            def __init__(self, *, name, regex, score):
                self.name, self.regex, self.score = name, regex, score

        class FakePatternRecognizer:
            def __init__(self, *, supported_entity, name, patterns):
                self.supported_entity = supported_entity
                self.patterns = patterns

        class FakeRegistry:
            def add_recognizer(self, rec):
                registered.append(rec)

        class FakeAnalyzer:
            def __init__(self):
                self.registry = FakeRegistry()

        monkeypatch.setitem(
            sys.modules,
            "presidio_analyzer",
            types.SimpleNamespace(
                AnalyzerEngine=FakeAnalyzer,
                Pattern=FakePattern,
                PatternRecognizer=FakePatternRecognizer,
            ),
        )
        monkeypatch.setitem(
            sys.modules,
            "presidio_anonymizer",
            types.SimpleNamespace(AnonymizerEngine=object),
        )

        PIIFilter(mode="nlp")

        got = {r.supported_entity: r.patterns[0].score for r in registered}
        expected = {name for name, _ in _REGEX_PATTERNS}
        assert expected <= set(got), f"missing structural recognizers: {expected - set(got)}"
        # the two the bare AnalyzerEngine specifically dropped
        assert "US_SSN" in got and "PHONE_NUMBER" in got
        assert all(score == _STRUCTURAL_NLP_SCORE for score in got.values())

    def test_nlp_scan_returns_original_text_when_all_results_below_threshold(self, monkeypatch):
        class FakeOperatorConfig:
            def __init__(self, operator_name, params):
                self.operator_name = operator_name
                self.params = params

        monkeypatch.setitem(
            sys.modules,
            "presidio_anonymizer.entities",
            types.SimpleNamespace(OperatorConfig=FakeOperatorConfig),
        )

        class LowConfidenceFinding:
            entity_type = "EMAIL_ADDRESS"
            start = 8
            end = 25
            score = 0.1

        class FakeAnalyzer:
            def analyze(self, *, text, entities, language):  # noqa: ARG002
                return [LowConfidenceFinding()]

        class FakeAnonymizer:
            def anonymize(self, **kwargs):  # pragma: no cover - should not be called
                raise AssertionError("anonymizer should not run without accepted findings")

        filt = PIIFilter(mode="regex", min_score=0.5)
        filt.mode = "nlp"
        filt._analyzer = FakeAnalyzer()
        filt._anonymizer = FakeAnonymizer()

        redacted, entities = filt.scan_and_redact("Contact alice@example.com")

        assert redacted == "Contact alice@example.com"
        assert entities == []

    # ------------------------------------------------------------------
    # scan_dict — recursive PII scan over arbitrary JSON data
    # (closes F-A 2026-05-03 — extra field bypassed REQ-1 PII scanner)
    # ------------------------------------------------------------------
    def test_scan_dict_redacts_string_values(self):
        clean, entities = self.filt.scan_dict({"user_id": "alice@example.com", "tier": "gold"})
        assert "alice@example.com" not in str(clean)
        assert clean["tier"] == "gold"
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_scan_dict_redacts_pii_in_keys(self):
        """F2 (2026-06-07): PII embedded as a dict key is detected and redacted.

        A hostile 402 server can place PII in a key (e.g. {"alice@example.com": ...}).
        The key must be scanned, not copied verbatim, so it cannot reach MPA webhooks
        or the audit log unredacted.
        """
        clean, entities = self.filt.scan_dict({"alice@example.com": "ignored_value"})
        assert "alice@example.com" not in str(clean)
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_scan_dict_redacts_pii_in_nested_keys(self):
        clean, entities = self.filt.scan_dict({"outer": {"bob@example.com": "v"}})
        assert "bob@example.com" not in str(clean)
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_scan_dict_recurses_nested_dicts_and_lists(self):
        clean, entities = self.filt.scan_dict(
            {
                "contacts": [
                    {"email": "alice@example.com"},
                    {"email": "bob@example.com"},
                ],
            }
        )
        assert "alice@example.com" not in str(clean)
        assert "bob@example.com" not in str(clean)
        assert sum(1 for e in entities if e.entity_type == "EMAIL_ADDRESS") == 2

    def test_scan_dict_preserves_non_string_primitives(self):
        clean, entities = self.filt.scan_dict(
            {"amount_cents": 100, "active": True, "ratio": 0.5, "missing": None}
        )
        assert clean == {"amount_cents": 100, "active": True, "ratio": 0.5, "missing": None}
        assert entities == []

    def test_scan_dict_empty(self):
        clean, entities = self.filt.scan_dict({})
        assert clean == {}
        assert entities == []

    def test_scan_dict_rejects_excessive_nesting(self):
        """F-04 (2026-06-03): deeply nested data raises a structured payment
        error rather than an uncaught RecursionError."""
        deep: object = "leaf"
        for _ in range(200):
            deep = {"k": deep}
        with pytest.raises(X402PaymentError, match="nesting exceeds maximum depth"):
            self.filt.scan_dict(deep)

    def test_scan_dict_allows_reasonable_nesting(self):
        # A modestly nested structure is still scanned normally.
        nested = {"a": {"b": {"c": ["alice@example.com"]}}}
        clean, entities = self.filt.scan_dict(nested)
        assert entities and entities[0].entity_type == "EMAIL_ADDRESS"
        assert clean["a"]["b"]["c"][0] != "alice@example.com"

    # ------------------------------------------------------------------
    # NLP mode import error
    # ------------------------------------------------------------------
    def test_nlp_mode_import_error_without_spacy(self, monkeypatch):
        """NLP mode raises ImportError with helpful message if Presidio NLP is unavailable."""
        import builtins

        real_import = builtins.__import__

        def mock_import(name, *args, **kwargs):
            if name in ("presidio_analyzer", "presidio_anonymizer"):
                raise ImportError("mocked: not installed")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", mock_import)
        with pytest.raises(ImportError, match="NLP mode requires"):
            PIIFilter(mode="nlp")


class TestPercentEncodingBypass:
    """Percent-encoded PII evaded the filter through v0.11.0.

    `_normalise` closed the Unicode evasion paths (homoglyphs, zero-width
    characters, non-ASCII hyphens) but did no percent-decoding, so
    `alice.martin%40example.com` — the ordinary way an address appears inside a
    URL — never reached the email pattern in a form it could match. Measured by
    `experiments/surface_form_probe.py`: 0 of 6 encoded forms detected, both
    unencoded controls detected.
    """

    def setup_method(self):
        self.filt = PIIFilter(mode="regex")

    # ------------------------------------------------------------------
    # The probe cases
    # ------------------------------------------------------------------
    @pytest.mark.parametrize(
        "url",
        [
            "https://api.example.com/users/alice.martin@example.com/exports",
            "https://api.example.com/records?user=alice.martin@example.com",
            "https://api.example.com/users/alice.martin%40example.com/exports",
            "https://api.example.com/records?user=alice.martin%40example.com",
            "https://api.example.com/users/alice%2Emartin%40example%2Ecom/exports",
            "https://api.example.com/users/alice.martin%2540example.com/exports",
            "mailto:alice.martin%40example.com",
            "https://api.example.com/users/alice.martin%2Bapi%40example.com/exports",
        ],
    )
    def test_encoded_address_is_detected_and_redacted(self, url):
        redacted, entities = self.filt.scan_and_redact(url)
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)
        assert "example.com/exports" not in redacted.replace("api.example.com", "")
        assert "alice" not in redacted

    def test_lowercase_escapes_are_decoded_too(self):
        _, entities = self.filt.scan_and_redact("https://x.test/u/alice.martin%40example.com")
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_encoded_ssn_is_detected(self):
        redacted, entities = self.filt.scan_and_redact("https://x.test/q?ssn=123%2D45%2D6789")
        assert any(e.entity_type == "US_SSN" for e in entities)
        assert "123" not in redacted

    # ------------------------------------------------------------------
    # Caller bytes are preserved — decoding is for matching only
    # ------------------------------------------------------------------
    def test_benign_escapes_are_returned_unchanged(self):
        """`%2F` is not `/`: rewriting escapes would change URL semantics."""
        url = "https://api.example.com/a%2Fb/search?q=hello%20world"
        redacted, entities = self.filt.scan_and_redact(url)
        assert redacted == url
        assert entities == []

    def test_redaction_replaces_the_encoded_span_in_the_original(self):
        url = "https://x.test/u/alice.martin%40example.com/exports"
        redacted, entities = self.filt.scan_and_redact(url)
        assert redacted == "https://x.test/u/<REDACTED>/exports"
        (hit,) = [e for e in entities if e.entity_type == "EMAIL_ADDRESS"]
        # Spans index the caller's string, so the reported original text is the
        # encoded form the caller actually sent.
        assert url[hit.start : hit.end] == hit.original_text == "alice.martin%40example.com"

    def test_unencoded_input_is_unaffected(self):
        url = "https://x.test/u/alice@example.com/exports"
        redacted, entities = self.filt.scan_and_redact(url)
        assert redacted == "https://x.test/u/<REDACTED>/exports"
        assert [(e.start, e.end) for e in entities] == [(17, 34)]
        assert url[17:34] == "alice@example.com"

    # ------------------------------------------------------------------
    # Malformed input must not raise — the filter is fail-closed on exceptions,
    # so a decode error would block an otherwise legitimate payment.
    # ------------------------------------------------------------------
    @pytest.mark.parametrize(
        "url",
        [
            "https://x.test/p?a=100%25",
            "https://x.test/p?a=%zz",
            "https://x.test/p?a=%",
            "https://x.test/p?a=%4",
            "https://x.test/%",
            "%%%%",
        ],
    )
    def test_malformed_escapes_pass_through_without_raising(self, url):
        redacted, _ = self.filt.scan_and_redact(url)
        assert isinstance(redacted, str)

    def test_malformed_escape_around_encoded_pii_still_catches_it(self):
        _, entities = self.filt.scan_and_redact("https://x.test/%zz/alice%40example.com/%")
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    # ------------------------------------------------------------------
    # The decode depth is a hard cap, not "decode until stable"
    # ------------------------------------------------------------------
    def test_double_encoding_is_within_the_cap(self):
        _, entities = self.filt.scan_and_redact("https://x.test/u/alice%2540example.com")
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_triple_encoding_is_beyond_the_cap(self):
        """Documents the bound. Unbounded decoding would let a short hostile
        input amplify inside the normaliser; two rounds is the accepted trade.
        """
        from presidio_x402.pii_filter import _MAX_DECODE_ROUNDS

        assert _MAX_DECODE_ROUNDS == 2
        _, entities = self.filt.scan_and_redact("https://x.test/u/alice%252540example.com")
        assert not any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_decoding_terminates_on_escape_free_input(self):
        from presidio_x402.pii_filter import _decode_for_matching

        assert _decode_for_matching("https://x.test/plain/path") is None
        assert _decode_for_matching("") is None

    # ------------------------------------------------------------------
    # Index map
    # ------------------------------------------------------------------
    def test_index_map_is_monotone_and_bounded(self):
        from presidio_x402.pii_filter import _decode_for_matching

        for text in (
            "a%40b",
            "%2Emartin%40example%2Ecom",
            "caf%C3%A9@example.com",
            "%2540",
            "%zz%40x",
            "%E2%82%AC100 to alice%40example.com",
        ):
            decoded = _decode_for_matching(text)
            assert decoded is not None, text
            body, index_map = decoded
            assert len(index_map) == len(body) + 1
            assert index_map[-1] == len(text)
            assert all(a <= b for a, b in zip(index_map, index_map[1:], strict=False)), text
            assert all(0 <= o <= len(text) for o in index_map), text

    def test_multibyte_escapes_do_not_break_the_span(self):
        """A multi-byte UTF-8 sequence decodes to fewer characters than it had
        escapes; the span must still cover the encoded bytes in the original.
        """
        url = "https://x.test/caf%C3%A9/alice%40example.com"
        redacted, entities = self.filt.scan_and_redact(url)
        (hit,) = [e for e in entities if e.entity_type == "EMAIL_ADDRESS"]
        assert url[hit.start : hit.end] == "alice%40example.com"
        assert redacted == "https://x.test/caf%C3%A9/<REDACTED>"

    def test_invalid_utf8_escapes_fall_back_without_raising(self):
        from presidio_x402.pii_filter import _decode_for_matching

        decoded = _decode_for_matching("%FF%FEalice%40example.com")
        assert decoded is not None
        assert "@" in decoded[0]

    # ------------------------------------------------------------------
    # scan_dict inherits the fix
    # ------------------------------------------------------------------
    def test_scan_dict_catches_encoded_pii(self):
        clean, entities = self.filt.scan_dict({"resource": "https://x.test/u/alice%40example.com"})
        assert "alice" not in str(clean)
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    # ------------------------------------------------------------------
    # NLP mode routes the decoded scan through the analyzer too
    # ------------------------------------------------------------------
    def test_nlp_mode_remaps_decoded_findings_to_original_offsets(self, monkeypatch):
        class FakeOperatorConfig:
            def __init__(self, operator_name, params):
                self.operator_name = operator_name
                self.params = params

        class FakeRecognizerResult:
            def __init__(self, *, entity_type, start, end, score):
                self.entity_type = entity_type
                self.start = start
                self.end = end
                self.score = score

        monkeypatch.setitem(
            sys.modules,
            "presidio_anonymizer.entities",
            types.SimpleNamespace(OperatorConfig=FakeOperatorConfig),
        )
        monkeypatch.setitem(
            sys.modules,
            "presidio_analyzer",
            types.SimpleNamespace(RecognizerResult=FakeRecognizerResult),
        )

        url = "https://x.test/u/alice%40example.com"
        decoded_url = "https://x.test/u/alice@example.com"

        class FakeAnalyzer:
            def analyze(self, *, text, entities, language):  # noqa: ARG002
                if text != decoded_url:
                    return []
                start = decoded_url.index("alice")
                return [
                    FakeRecognizerResult(
                        entity_type="EMAIL_ADDRESS",
                        start=start,
                        end=len(decoded_url),
                        score=0.9,
                    )
                ]

        seen: dict = {}

        class FakeAnonymizer:
            def anonymize(self, *, text, analyzer_results, operators):
                seen["text"] = text
                seen["results"] = analyzer_results
                seen["operators"] = operators
                return types.SimpleNamespace(text="redacted")

        filt = PIIFilter(mode="regex", min_score=0.5)
        filt.mode = "nlp"
        filt._analyzer = FakeAnalyzer()
        filt._anonymizer = FakeAnonymizer()

        redacted, entities = filt.scan_and_redact(url)

        assert redacted == "redacted"
        # The anonymizer runs against the caller's own bytes, not the decode.
        assert seen["text"] == url
        (hit,) = entities
        assert hit.entity_type == "EMAIL_ADDRESS"
        assert url[hit.start : hit.end] == "alice%40example.com"

    def test_nlp_mode_does_not_duplicate_a_finding_present_in_both_scans(self, monkeypatch):
        class FakeOperatorConfig:
            def __init__(self, operator_name, params):
                self.operator_name = operator_name
                self.params = params

        class FakeRecognizerResult:
            def __init__(self, *, entity_type, start, end, score):
                self.entity_type = entity_type
                self.start = start
                self.end = end
                self.score = score

        monkeypatch.setitem(
            sys.modules,
            "presidio_anonymizer.entities",
            types.SimpleNamespace(OperatorConfig=FakeOperatorConfig),
        )
        monkeypatch.setitem(
            sys.modules,
            "presidio_analyzer",
            types.SimpleNamespace(RecognizerResult=FakeRecognizerResult),
        )

        # Trailing "%20" decodes to a space, so the decoded string keeps the same
        # offsets for the leading URL entity both scans report.
        class FakeAnalyzer:
            def analyze(self, *, text, entities, language):  # noqa: ARG002
                return [FakeRecognizerResult(entity_type="URL", start=0, end=14, score=0.8)]

        class FakeAnonymizer:
            def anonymize(self, *, text, analyzer_results, operators):  # noqa: ARG002
                return types.SimpleNamespace(text="redacted")

        filt = PIIFilter(mode="regex", min_score=0.5)
        filt.mode = "nlp"
        filt._analyzer = FakeAnalyzer()
        filt._anonymizer = FakeAnonymizer()

        _, entities = filt.scan_and_redact("https://x.test/a%20b")
        assert len(entities) == 1


class TestCharRefBypass:
    """HTML character references must not carry PII past the filter.

    Same contract as percent-encoding: decode for matching only, map spans back,
    return the caller's own bytes. Found in backlog validation 2026-10-09 (F384).
    """

    def setup_method(self):
        self.filt = PIIFilter(mode="regex")

    @pytest.mark.parametrize(
        "text",
        [
            "mail alice&#64;example.com",
            "mail alice&#x40;example.com",
            "mail alice&#X40;example.com",
            "mail alice&commat;example.com",
            "https://x.test/u/alice&#64;example&#46;com/pay",
            "https://x.test/u/alice&amp;#64;example.com",  # double-encoded
            "https://x.test/u/alice%26%2364%3Bexample.com",  # percent-encoded reference
        ],
    )
    def test_encoded_address_is_detected_and_redacted(self, text):
        redacted, entities = self.filt.scan_and_redact(text)
        assert any(e.entity_type == "EMAIL_ADDRESS" for e in entities)
        assert "alice" not in redacted

    def test_redaction_covers_the_reference_in_the_original(self):
        redacted, entities = self.filt.scan_and_redact("u=alice&#64;example.com&x=1")
        assert redacted == "u=<REDACTED>&x=1"
        (email,) = [e for e in entities if e.entity_type == "EMAIL_ADDRESS"]
        assert email.original_text == "alice&#64;example.com"

    @pytest.mark.parametrize(
        "text",
        [
            "a=1&amp;b=2",
            "Tom &amp; Jerry",
            "price &lt; 5 &gt; 3",
            "x&#0;y",  # NUL is not a scalar value
            "x&#xD800;y",  # surrogate
            "x&#1114112;y",  # above U+10FFFF
            "x&notarealentity;y",
            "x&#64y",  # unterminated
        ],
    )
    def test_benign_or_invalid_references_pass_through_unchanged(self, text):
        redacted, entities = self.filt.scan_and_redact(text)
        assert redacted == text
        assert entities == []

    def test_triple_encoding_is_beyond_the_cap(self):
        _, entities = self.filt.scan_and_redact("alice&amp;amp;#64;example.com")
        assert not any(e.entity_type == "EMAIL_ADDRESS" for e in entities)

    def test_index_map_is_monotone_and_bounded(self):
        from presidio_x402.pii_filter import _decode_for_matching

        text = "&lt;alice&#64;ex%41mple.com&gt;&amp;#64;"
        decoded = _decode_for_matching(text)
        assert decoded is not None
        decoded_text, index_map = decoded
        assert len(index_map) == len(decoded_text) + 1
        assert index_map[-1] == len(text)
        assert all(a <= b for a, b in zip(index_map, index_map[1:], strict=False))
        assert all(0 <= i <= len(text) for i in index_map)

    def test_reference_free_input_skips_decoding(self):
        from presidio_x402.pii_filter import _decode_for_matching

        assert _decode_for_matching("https://x.test/plain/path?a=1&b=2") is None


class TestNormaliseAfterDecode:
    """Audit 2026-11-01 #8: decoded text was matched without normalisation.

    The caller's text is normalised once, then decoded. Through v0.16.0 the
    decoded output was not normalised again, so PII that only becomes matchable
    after normalisation (an escaped fullwidth ``@``, zero-width space, non-ASCII
    hyphen or Cyrillic homoglyph) passed. Every case below returned no entities
    on v0.16.0.
    """

    def setup_method(self):
        self.filt = PIIFilter(mode="regex")

    @pytest.mark.parametrize(
        ("text", "entity", "span"),
        [
            # percent-escaped U+FF20 FULLWIDTH COMMERCIAL AT
            (
                "https://x.test/u?e=alice%EF%BC%A0example.com",
                "EMAIL_ADDRESS",
                "alice%EF%BC%A0example.com",
            ),
            # character reference for U+FF20
            ("https://x.test/u?e=alice&#xFF20;example.com", "EMAIL_ADDRESS", None),
            # percent-escaped U+200B ZERO WIDTH SPACE inside an SSN
            ("https://x.test/?ssn=123-45%E2%80%8B-6789", "US_SSN", "123-45%E2%80%8B-6789"),
            # percent-escaped U+2011 NON-BREAKING HYPHEN as an SSN separator
            ("https://x.test/?ssn=123%E2%80%9145-6789", "US_SSN", "123%E2%80%9145-6789"),
            # percent-escaped Cyrillic 'а' in the domain
            ("https://x.test/?e=alice@ex%D0%B0mple.com", "EMAIL_ADDRESS", None),
            # zero-width space splitting a card number
            ("card 4111%E2%80%8B1111 1111 1111", "CREDIT_CARD", "4111%E2%80%8B1111 1111 1111"),
        ],
    )
    def test_pii_hidden_behind_encoded_normalisable_chars_is_caught(self, text, entity, span):
        redacted, entities = self.filt.scan_and_redact(text)
        hits = [e for e in entities if e.entity_type == entity]
        assert len(hits) == 1, (text, entities)
        (hit,) = hits
        assert text[hit.start : hit.end] == hit.original_text
        if span is not None:
            assert hit.original_text == span
        assert redacted == text[: hit.start] + "<REDACTED>" + text[hit.end :]

    def test_benign_encoded_fullwidth_text_is_returned_unchanged(self):
        text = "https://x.test/caf%EF%BD%85/menu"  # fullwidth 'e', no PII
        assert self.filt.scan_and_redact(text) == (text, [])

    def test_index_map_stays_monotone_and_bounded_through_normalisation(self):
        from presidio_x402.pii_filter import _decode_for_matching

        for text in (
            "alice%EF%BC%A0example.com",
            "%E2%80%8B%E2%80%8B",
            "%EF%AC%81rm",  # U+FB01 LATIN SMALL LIGATURE FI expands to two chars
            "e%CC%81%40x",  # combining acute composes with its starter
            "&#xFF20;&#x200B;",
        ):
            decoded = _decode_for_matching(text)
            assert decoded is not None, text
            body, index_map = decoded
            assert len(index_map) == len(body) + 1
            assert index_map[-1] == len(text)
            assert all(a <= b for a, b in zip(index_map, index_map[1:], strict=False)), text

    def test_match_ending_inside_an_expansion_covers_the_whole_source(self):
        """``ﬁ`` (one escape run) normalises to ``fi``; a match that ends after
        ``f`` must still redact the whole escape run, never leave a tail."""
        from presidio_x402.pii_filter import _decode_for_matching, _map_span

        text = "x%EF%AC%81y"
        body, index_map = _decode_for_matching(text)
        assert body == "xfiy"
        assert _map_span(index_map, 1, 2) == (1, len(text) - 1)  # 'f' -> whole run
        assert _map_span(index_map, 0, 1) == (0, 1)
