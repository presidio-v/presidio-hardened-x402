# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""PII detection and redaction for x402 payment metadata.

Scans payment metadata fields (resource URL, description, reason) using either:
  - ``regex`` mode: fast structural PII detection (emails, SSNs, credit cards,
    phone numbers, IBANs) — zero-setup, no NLP model required
  - ``nlp`` mode: full Presidio NER pipeline (PERSON, ORG, location, etc.) —
    requires ``presidio-hardened-x402[nlp]`` and a downloaded spaCy model

Usage::

    filt = PIIFilter(mode="regex", entities=["EMAIL_ADDRESS", "US_SSN"])
    redacted_url, entities = filt.scan_and_redact("https://api.example.com/user/alice@example.com")
    # redacted_url: "https://api.example.com/user/<REDACTED>"

    # To include entity type in the placeholder (for audit-only pipelines):
    filt = PIIFilter(mode="regex", redaction_template="<{entity_type}>")
"""

from __future__ import annotations

import html.entities
import logging
import re
import unicodedata
from dataclasses import dataclass
from typing import Literal

from .exceptions import X402PaymentError

logger = logging.getLogger("presidio_x402.pii_filter")

REDACTED_TEMPLATE = "<REDACTED>"

# Maximum nesting depth for scan_dict over the untrusted `extra` field. Deeper
# structures are rejected to prevent a RecursionError DoS (F-04). 32 is far above
# any legitimate x402 `extra` payload.
_MAX_SCAN_DEPTH = 32

# Invisible codepoints are stripped before matching: every Unicode format character
# (general category Cf). That covers zero-width space/non-joiner/joiner, byte-order
# mark, soft hyphen and word joiner, and also the BiDi embeddings, overrides and
# isolates (U+202A-U+202E, U+2066-U+2069) and the tag characters (U+E0001-U+E007F).
# A fixed list missed the BiDi controls, which split an address so that no fragment
# matched; the category test closes that class rather than one codepoint at a time.


def _is_invisible(c: str) -> bool:
    return unicodedata.category(c) == "Cf"


# Cyrillic → ASCII homoglyph map. Manual (no external dep) coverage of the
# Latin-lookalike Cyrillic letters commonly used in evasion.
_HOMOGLYPH_FOLD = str.maketrans(
    {
        "а": "a",
        "А": "A",
        "е": "e",
        "Е": "E",
        "о": "o",
        "О": "O",
        "р": "p",
        "Р": "P",
        "с": "c",
        "С": "C",
        "х": "x",
        "Х": "X",
        "у": "y",
        "У": "Y",
        "і": "i",
        "І": "I",
        "ј": "j",
        "Ј": "J",
        "ѕ": "s",
        "Ѕ": "S",
        "к": "k",
        "К": "K",
        "н": "H",
        "М": "M",
        "Т": "T",
        "В": "B",
    }
)

# Hyphen-like characters folded to ASCII hyphen-minus.
_HYPHEN_FOLD = str.maketrans(
    {
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
        "\ufe58": "-",
        "\ufe63": "-",
        "\uff0d": "-",
    }
)


# Maximum number of decoding rounds applied before matching. Each round decodes
# percent-escapes, then HTML character references. One round recovers ordinary
# escapes (``%40`` or ``&#64;`` → ``@``); two recover double-encoded ones
# (``%2540`` → ``%40`` → ``@``, ``&amp;#64;`` → ``&#64;`` → ``@``). The cap is
# hard rather than "decode until stable" — unbounded iteration would turn the
# decoder into an amplification vector on hostile input.
_MAX_DECODE_ROUNDS = 2

# A well-formed percent escape. Used as a cheap presence test so input without
# escapes — the common case — skips the decoding pass entirely.
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

# An HTML character reference: decimal (``&#64;``), hex (``&#x40;``) or named
# (``&commat;``). Metadata that passed through an HTML or XML layer carries these,
# and ``alice&#64;example.com`` reaches the email pattern in no form it can match.
# Only terminated references are decoded; a bare ``&`` or an unknown name is
# copied through verbatim.
_CHAR_REF = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")


def _normalise(text: str) -> str:
    """Canonicalise *text* to foil regex-evasion via Unicode encoding tricks.

    Steps: NFKC → strip invisible codepoints → fold Cyrillic homoglyphs and
    hyphen-like characters to ASCII equivalents.

    Percent- and character-reference decoding are deliberately *not* among these
    steps: the result of ``_normalise`` is returned to the caller, and decoding
    there would rewrite benign escapes and change URL semantics (``%2F`` is not
    ``/``, ``&amp;`` is not ``&`` in markup). Both are handled separately by
    :func:`_decode_for_matching`, whose output is used for matching only.
    """
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if not _is_invisible(c))
    text = text.translate(_HOMOGLYPH_FOLD)
    text = text.translate(_HYPHEN_FOLD)
    return text


def _normalise_with_map(text: str) -> tuple[str, list[int]]:
    """:func:`_normalise` with an index map in the format of :func:`_decode_percent_once`.

    Threat: decoding runs after the caller's text was normalised, so a decoded
    fullwidth ``＠``, an escaped zero-width space or a non-ASCII hyphen reached the
    patterns un-normalised and PII hidden that way passed. Each decode pass's
    output is normalised again here, with a map so redaction still lands on the
    caller's offsets.

    Normalisation runs per segment (a starter plus its combining marks), and
    every character a segment yields maps to the segment's first offset. NFKC
    composes only within such a segment, and the other steps are per-character,
    so this matches whole-string :func:`_normalise` for anything the patterns
    can match (ASCII digits, letters, ``@``, hyphens).
    """
    out: list[str] = []
    index_map: list[int] = []
    n = len(text)
    i = 0
    while i < n:
        j = i + 1
        while j < n and unicodedata.combining(text[j]):
            j += 1
        for ch in _normalise(text[i:j]):
            out.append(ch)
            index_map.append(i)
        i = j
    index_map.append(n)
    return "".join(out), index_map


def _decode_percent_once(text: str) -> tuple[str, list[int]]:
    """Apply one round of percent-decoding, returning the result and an index map.

    ``index_map[i]`` is the offset in *text* at which decoded character ``i``
    originates, and ``index_map[len(decoded)] == len(text)``. A decoded span
    ``[a, b)`` therefore maps back to ``[index_map[a], index_map[b])``.

    Malformed escapes (``%zz``, a trailing ``%``) are copied through verbatim
    rather than raising: the filter is fail-closed on exceptions, so a decode
    error would block an otherwise legitimate payment.
    """
    out: list[str] = []
    index_map: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        if (
            text[i] == "%"
            and i + 2 < n
            and text[i + 1] in _HEX_DIGITS
            and text[i + 2] in _HEX_DIGITS
        ):
            # Consume the maximal run of consecutive escapes: percent-encoding
            # encodes bytes, so one non-ASCII character can span several of them.
            starts: list[int] = []
            raw = bytearray()
            j = i
            while (
                j + 2 < n
                and text[j] == "%"
                and text[j + 1] in _HEX_DIGITS
                and text[j + 2] in _HEX_DIGITS
            ):
                raw.append(int(text[j + 1 : j + 3], 16))
                starts.append(j)
                j += 3
            try:
                run = raw.decode("utf-8")
            except UnicodeDecodeError:
                run = raw.decode("latin-1")
            last = len(starts) - 1
            for k, ch in enumerate(run):
                out.append(ch)
                # Exact for single-byte escapes. A multi-byte sequence decodes to
                # fewer characters than it had escapes; clamping keeps the map
                # monotone and keeps every mapped span inside the run.
                index_map.append(starts[k if k <= last else last])
            i = j
        else:
            out.append(text[i])
            index_map.append(i)
            i += 1
    index_map.append(n)
    return "".join(out), index_map


def _char_ref_value(ref: str) -> str | None:
    """Return the text a character reference such as ``&#64;`` stands for.

    ``None`` for an unknown name or a codepoint that is not a valid scalar value
    (zero, a surrogate, or above U+10FFFF); the caller then keeps the reference.
    """
    body = ref[1:-1]
    if body.startswith(("#x", "#X")):
        codepoint = int(body[2:], 16)
    elif body.startswith("#"):
        codepoint = int(body[1:])
    else:
        return html.entities.html5.get(body + ";")
    if codepoint == 0 or codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
        return None
    return chr(codepoint)


def _decode_char_refs_once(text: str) -> tuple[str, list[int]]:
    """Decode HTML character references once, with the same index map as
    :func:`_decode_percent_once`.

    Every character a reference expands to maps to the reference's ``&``, so a
    match that covers the decoded character covers the whole reference in *text*.
    """
    out: list[str] = []
    index_map: list[int] = []
    pos = 0
    for m in _CHAR_REF.finditer(text):
        value = _char_ref_value(m.group(0))
        if value is None:
            continue
        for i in range(pos, m.start()):
            out.append(text[i])
            index_map.append(i)
        for ch in value:
            out.append(ch)
            index_map.append(m.start())
        pos = m.end()
    for i in range(pos, len(text)):
        out.append(text[i])
        index_map.append(i)
    index_map.append(len(text))
    return "".join(out), index_map


def _has_encoding(text: str) -> bool:
    return bool(_PERCENT_ESCAPE.search(text) or _CHAR_REF.search(text))


def _apply_step(new_text: str, step: list[int], index_map: list[int]) -> tuple[str, list[int]]:
    """Compose one pass's map (new offsets -> previous text) back to the original."""
    return new_text, [index_map[offset] for offset in step]


def _map_span(index_map: list[int], start: int, end: int) -> tuple[int, int]:
    """Map a decoded match ``[start, end)`` back to original offsets.

    The end maps to the first original offset past the last matched character's
    source, not to ``index_map[end]``: when one source unit expands to several
    characters (``ﬁ`` -> ``fi``, a multi-byte escape run), a match ending inside
    the expansion must still cover the whole unit, or redaction leaves a tail.
    """
    if end <= start:
        return index_map[start], index_map[start]
    last = index_map[end - 1]
    k = end
    while index_map[k] == last:
        k += 1  # index_map[-1] is len(original) > last, so this terminates
    return index_map[start], index_map[k]


def _decode_for_matching(text: str) -> tuple[str, list[int]] | None:
    """Decode percent-escapes and HTML character references in *text* for
    matching, with a span map back to *text*.

    Returns ``None`` when *text* carries neither encoding, or when decoding
    leaves it unchanged, so the caller can skip the second scan entirely.
    Otherwise returns ``(decoded, index_map)`` — see :func:`_decode_percent_once`
    for the map's meaning. Each round runs the percent pass and then the
    character-reference pass, so a percent-encoded reference (``%26%2364%3B``)
    is recovered in one round.
    """
    if not _has_encoding(text):
        return None

    decoded = text
    index_map = list(range(len(text) + 1))
    for _ in range(_MAX_DECODE_ROUNDS):
        before = decoded
        for decode_once in (_decode_percent_once, _decode_char_refs_once):
            candidate, step = decode_once(decoded)
            if candidate != decoded:
                decoded, index_map = _apply_step(candidate, step, index_map)
                # Decoded text is new text: normalise it as the input was.
                if _normalise(decoded) != decoded:
                    decoded, index_map = _apply_step(*_normalise_with_map(decoded), index_map)
        if decoded == before or not _has_encoding(decoded):
            break

    if decoded == text:
        return None
    return decoded, index_map


# ---------------------------------------------------------------------------
# Regex-mode PII patterns
# Ordered: most specific first to avoid overlapping matches.
# All digit classes are ASCII-only ([0-9]) to avoid false positives on
# Unicode decimal-digit codepoints (Arabic-Indic, Devanagari, etc.).
# ---------------------------------------------------------------------------
_CC_SEP = r"[-\s]?"


def _cc_tail(n: int) -> str:
    """Match *n* ASCII card digits, each optionally preceded by a common separator."""
    return rf"(?:{_CC_SEP}[0-9]){{{n}}}"


# The email pattern. Run as a regex, it retries at every position of a long run of
# local-part characters without "@", which is quadratic (GHSA-g42v-7x68-5c4x: 32 KB took
# 2.5 s). The 0.14.1 fix anchored it with a lookbehind; that was linear but missed an address
# that directly follows another one through a local-part character
# ("a@b.cc+victim@example.com", GHSA-9pcv-26m2-4ch8). The scanner below
# finds exactly the matches of this regex, left to right, in linear time.
EMAIL_PATTERN = r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"
# What the local-part class matches under IGNORECASE, including the four non-ASCII characters
# that case-fold into [a-zA-Z]: U+0130, U+0131, U+017F and U+212A.
_LOCAL = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-\u0130\u0131\u017f\u212a"
)
_DOMAIN = re.compile(r"[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", re.IGNORECASE)


class _EmailMatch:
    __slots__ = ("_end", "_start", "string")

    def __init__(self, string: str, start: int, end: int):
        self.string, self._start, self._end = string, start, end

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def span(self) -> tuple[int, int]:
        return self._start, self._end

    def group(self) -> str:
        return self.string[self._start : self._end]


class _EmailScanner:
    """``finditer`` with the matches of ``EMAIL_PATTERN`` (IGNORECASE), in linear time.

    A match of the regex starting at s needs the run of local-part characters containing s to
    end right before an "@" and a domain to follow it. So the leftmost match uses the first "@"
    whose domain matches, and starts at the beginning of its run, but not before the end of the
    previous match. Runs between two "@" are disjoint and a domain contains no "@", so every
    character is looked at a bounded number of times.
    """

    pattern = EMAIL_PATTERN
    flags = re.IGNORECASE

    def finditer(self, text: str):
        pos = 0
        at = text.find("@")
        while at != -1:
            start = at
            while start > pos and text[start - 1] in _LOCAL:
                start -= 1
            domain = _DOMAIN.match(text, at + 1) if start < at else None
            if domain is not None:
                yield _EmailMatch(text, start, domain.end())
                pos = domain.end()
                at = text.find("@", pos)
            else:
                at = text.find("@", at + 1)


_REGEX_PATTERNS: list[tuple[str, re.Pattern[str] | _EmailScanner]] = [
    # Structural: emails. Same matches as EMAIL_PATTERN, found in linear time (see
    # _EmailScanner).
    (
        "EMAIL_ADDRESS",
        _EmailScanner(),
    ),
    # Structural: US SSNs (with or without dashes)
    (
        "US_SSN",
        re.compile(r"\b(?!000|666|9[0-9]{2})[0-9]{3}[-\s]?(?!00)[0-9]{2}[-\s]?(?!0000)[0-9]{4}\b"),
    ),
    # Structural: credit/debit card numbers (13–19 digit, major networks)
    (
        "CREDIT_CARD",
        re.compile(
            r"(?<![0-9])(?:"
            r"4"
            + _cc_tail(12)
            + rf"(?:{_CC_SEP}[0-9]){{0,6}}"
            + r"|5[1-5]"
            + _cc_tail(14)
            + r"|3[47]"
            + _cc_tail(13)
            + r"|3(?:0[0-5]|[68][0-9])"
            + _cc_tail(11)
            + r"|6(?:011|5[0-9]{2})"
            + _cc_tail(12)
            + r"|(?:2131|1800|35[0-9]{3})"
            + _cc_tail(11)
            + r")(?![-\s]?[0-9])"
        ),
    ),
    # Structural: US phone numbers. The area code is matched as a whole unit —
    # either ``(NNN)`` or ``NNN`` followed by a separator — so the span includes the
    # leading ``(`` / ``+1`` instead of starting mid-number (a leading ``\b`` with an
    # optional ``\(?`` truncated ``(415) 555-0182`` to ``415) 555-0182``, mis-aligning
    # the redaction span). Digit lookarounds replace ``\b`` so the parens don't break it.
    (
        "PHONE_NUMBER",
        re.compile(
            r"(?<![0-9])(?:\+?1[-.\s]?)?"
            r"(?:\([0-9]{3}\)[-.\s]?|[0-9]{3}[-.\s])"
            r"[0-9]{3}[-.\s][0-9]{4}(?![0-9])"
        ),
    ),
    # Structural: IBAN (EU bank accounts)
    (
        "IBAN_CODE",
        re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}(?:[A-Z0-9]{0,16})\b"),
    ),
    # Structural: IPv4 addresses (common in resource URLs, may be PII in some contexts)
    (
        "IP_ADDRESS",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        ),
    ),
]

# ---------------------------------------------------------------------------
# Provisioning-metadata entity types (v0.7.0, SLO payment broker).
#
# Infrastructure capacity-upgrade requests carry sensitive *workload context* —
# what the agent runs, how its data is classified, what it queries — which must
# not leak to a third-party compute provider when the SLO broker pays for an
# upgrade. These are heuristic, higher-false-positive patterns, so they are
# **opt-in**: not in the default active set, only matched when a caller selects
# them via ``entities=`` (e.g. ``PIIFilter(entities=list(PROVISIONING_ENTITIES))``).
# ---------------------------------------------------------------------------
PROVISIONING_ENTITIES: tuple[str, ...] = (
    "WORKLOAD_CLASS",
    "DATA_CLASSIFICATION",
    "QUERY_PATTERN",
)

_PROVISIONING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Data-classification banners — the markers you least want a compute provider
    # to see attached to a workload.
    (
        "DATA_CLASSIFICATION",
        re.compile(
            r"\b(?:TOP[\s\-]?SECRET|SECRET|CONFIDENTIAL|RESTRICTED|CLASSIFIED|"
            r"CUI|PII|PHI|PCI(?:[\s\-]?DSS)?|INTERNAL[\s\-]?ONLY)\b",
            re.IGNORECASE,
        ),
    ),
    # Workload descriptors that reveal what the agent is actually running.
    (
        "WORKLOAD_CLASS",
        re.compile(
            r"\b(?:ml[\s\-]?training|model[\s\-]?(?:training|inference)|"
            r"fraud[\s\-]?detection|risk[\s\-]?scoring|key[\s\-]?management|"
            r"kyc|aml|genomics?|biometrics?)\b",
            re.IGNORECASE,
        ),
    ),
    # Query/access-pattern fragments (SQL verb bounded to a nearby clause keyword;
    # the {0,120} bound prevents catastrophic backtracking on hostile input).
    (
        "QUERY_PATTERN",
        re.compile(
            r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,120}?\b(?:FROM|INTO|SET|WHERE)\b",
            re.IGNORECASE,
        ),
    ),
]

# Lookup pool for opt-in selection: structural defaults + provisioning entities.
_ALL_PATTERNS: list[tuple[str, re.Pattern[str]]] = _REGEX_PATTERNS + _PROVISIONING_PATTERNS
#: Every entity name regex mode can detect.
_REGEX_ENTITY_NAMES: frozenset[str] = frozenset(name for name, _ in _ALL_PATTERNS)

# Confidence assigned to our structural pattern recognizers when they augment the
# spaCy NER in NLP mode. High, because these are validated structural patterns —
# and crucially *above* any reasonable ``min_score`` so that SSNs/phones are not
# silently dropped (Presidio's predefined US_SSN/PHONE recognizers score plain
# dashed patterns ~0.05). Kept below 1.0 (the regex-mode certainty) to leave NER
# room and signal "pattern, not validated value".
_STRUCTURAL_NLP_SCORE = 0.85


@dataclass
class EntityResult:
    """A single detected PII entity."""

    entity_type: str
    start: int
    end: int
    score: float
    original_text: str


class PIIFilter:
    """Scans and redacts PII from x402 payment metadata strings.

    Parameters
    ----------
    mode:
        ``"regex"`` (default) — pattern-based, zero-setup, covers structural PII.
        ``"nlp"`` — full Presidio analyzer with spaCy NER; covers free-text PII
        (PERSON, ORG, LOCATION) in addition to structural patterns. Requires
        ``pip install presidio-hardened-x402[nlp]`` and a downloaded spaCy model.
    entities:
        List of Presidio entity type strings to detect. ``None`` → detect all
        supported types for the chosen mode.
    redaction_template:
        Format string for redacted values. Default: ``"<{entity_type}>"``.
    """

    def __init__(
        self,
        *,
        mode: Literal["regex", "nlp"] = "regex",
        entities: list[str] | None = None,
        redaction_template: str = REDACTED_TEMPLATE,
        min_score: float = 0.5,
    ) -> None:
        self.mode = mode
        self.entities = set(entities) if entities is not None else None
        #: Requested entities this filter cannot detect (regex mode only): names,
        #: organisations and locations need ``mode="nlp"``. Never silently dropped:
        #: the constructor warns, and the client refuses them when it screens locally.
        self.unsupported_entities: frozenset[str] = frozenset()
        if mode == "regex" and self.entities is not None:
            self.unsupported_entities = frozenset(self.entities - _REGEX_ENTITY_NAMES)
            if self.unsupported_entities:
                logger.warning(
                    "PIIFilter regex mode cannot detect %s; these entities are NOT redacted. "
                    "Use mode='nlp' for names, organisations and locations.",
                    ", ".join(sorted(self.unsupported_entities)),
                )
        self.redaction_template = redaction_template
        self.min_score = min_score
        self._analyzer = None
        self._anonymizer = None

        if mode == "nlp":
            self._init_presidio_nlp()

    def _init_presidio_nlp(self) -> None:
        try:
            from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
            from presidio_anonymizer import AnonymizerEngine

            self._analyzer = AnalyzerEngine()
            # NLP mode must be a SUPERSET of regex mode: register our high-confidence
            # structural recognizers alongside the spaCy NER. Without this, the *paid*
            # NLP tier silently misses SSNs and phone numbers that the free regex tier
            # catches, because Presidio's predefined US_SSN/PHONE recognizers score
            # plain dashed patterns ~0.05 — below ``min_score``. (See _STRUCTURAL_NLP_SCORE.)
            for _name, _compiled in _REGEX_PATTERNS:
                _rx = _compiled.pattern
                if _compiled.flags & re.IGNORECASE:
                    _rx = "(?i)" + _rx
                self._analyzer.registry.add_recognizer(
                    PatternRecognizer(
                        supported_entity=_name,
                        name=f"PresidioHardenedStructural-{_name}",
                        patterns=[
                            Pattern(
                                name=f"{_name} (structural)",
                                regex=_rx,
                                score=_STRUCTURAL_NLP_SCORE,
                            )
                        ],
                    )
                )
            self._anonymizer = AnonymizerEngine()
            logger.debug("PIIFilter initialized in NLP mode (NER + structural recognizers)")
        except ImportError as exc:
            raise ImportError(
                "NLP mode requires: pip install presidio-hardened-x402[nlp] "
                "and python -m spacy download en_core_web_lg"
            ) from exc

    def _active_patterns(self) -> list[tuple[str, re.Pattern[str]]]:
        # Default (entities=None) keeps the structural set only — provisioning
        # entities are opt-in to avoid false positives on ordinary metadata. When
        # a caller names entities, select from the full pool so they can enable
        # WORKLOAD_CLASS / DATA_CLASSIFICATION / QUERY_PATTERN explicitly.
        if self.entities is None:
            return _REGEX_PATTERNS
        return [(name, pat) for name, pat in _ALL_PATTERNS if name in self.entities]

    def scan_and_redact(self, text: str) -> tuple[str, list[EntityResult]]:
        """Scan *text* for PII, redact matches, and return ``(redacted_text, results)``.

        Parameters
        ----------
        text:
            The string to scan (resource URL, description, or reason field).

        Returns
        -------
        tuple[str, list[EntityResult]]
            The redacted string and a list of detected entities (with original positions).
        """
        if not text:
            return text, []

        # Canonicalise before matching — closes Unicode regex-evasion paths
        # (homoglyphs, zero-width chars, non-ASCII hyphens). Output is the
        # normalised form so downstream callers see a clean, canonical string.
        text = _normalise(text)

        # Encoding is the other evasion path: `alice%40example.com` (the likely
        # one for a resource URL) and `alice&#64;example.com` (metadata that
        # passed through an HTML layer) never reach the email pattern in a form
        # it can match. Match against a bounded decode, then map the spans back,
        # so redaction still happens on — and returns — the caller's own bytes.
        decoded = _decode_for_matching(text)

        if self.mode == "nlp" and self._analyzer is not None:
            return self._scan_nlp(text, decoded)
        return self._scan_regex(text, decoded)

    def _scan_regex(
        self, text: str, decoded: tuple[str, list[int]] | None = None
    ) -> tuple[str, list[EntityResult]]:
        # (entity_type, start, end), all in `text` coordinates. Direct matches are
        # collected first so that the dedupe below keeps the historical
        # pattern-order tie-break; decoded matches only ever fill gaps.
        spans: list[tuple[str, int, int]] = []
        for entity_type, pattern in self._active_patterns():
            for m in pattern.finditer(text):
                spans.append((entity_type, m.start(), m.end()))

        if decoded is not None:
            decoded_text, index_map = decoded
            for entity_type, pattern in self._active_patterns():
                for m in pattern.finditer(decoded_text):
                    start, end = _map_span(index_map, m.start(), m.end())
                    if end > start:
                        spans.append((entity_type, start, end))

        # Sort by start position, preserving insertion order on ties; for
        # overlapping matches keep the first one.
        ordered = sorted(enumerate(spans), key=lambda t: (t[1][1], t[0]))
        deduplicated: list[tuple[str, int, int]] = []
        last_end = -1
        for _rank, (entity_type, start, end) in ordered:
            if start >= last_end:
                deduplicated.append((entity_type, start, end))
                last_end = end

        results: list[EntityResult] = []
        redacted = text
        # Track offset shifts as substitutions change string length
        offset = 0
        for entity_type, start, end in deduplicated:
            replacement = self.redaction_template.format(entity_type=entity_type)
            results.append(
                EntityResult(
                    entity_type=entity_type,
                    start=start,
                    end=end,
                    score=1.0,
                    original_text=text[start:end],
                )
            )
            redacted = redacted[: start + offset] + replacement + redacted[end + offset :]
            offset += len(replacement) - (end - start)

        return redacted, results

    def _scan_nlp(
        self, text: str, decoded: tuple[str, list[int]] | None = None
    ) -> tuple[str, list[EntityResult]]:
        from presidio_analyzer import RecognizerResult
        from presidio_anonymizer.entities import OperatorConfig

        entities_to_analyze = list(self.entities) if self.entities else None
        analyzer_results = self._analyzer.analyze(
            text=text,
            entities=entities_to_analyze,
            language="en",
        )
        # Filter by minimum confidence score
        analyzer_results = [r for r in analyzer_results if r.score >= self.min_score]

        if decoded is not None:
            decoded_text, index_map = decoded
            seen = {(r.entity_type, r.start, r.end) for r in analyzer_results}
            for r in self._analyzer.analyze(
                text=decoded_text,
                entities=entities_to_analyze,
                language="en",
            ):
                if r.score < self.min_score:
                    continue
                start, end = _map_span(index_map, r.start, r.end)
                if end <= start or (r.entity_type, start, end) in seen:
                    continue
                seen.add((r.entity_type, start, end))
                # The anonymizer resolves the remaining overlaps (a URL entity
                # spanning the whole string against the address inside it) the
                # same way it already does for unencoded input.
                analyzer_results.append(
                    RecognizerResult(
                        entity_type=r.entity_type, start=start, end=end, score=r.score
                    )
                )

        entity_results = [
            EntityResult(
                entity_type=r.entity_type,
                start=r.start,
                end=r.end,
                score=r.score,
                original_text=text[r.start : r.end],
            )
            for r in analyzer_results
        ]

        if not analyzer_results:
            return text, []

        # Build per-entity-type operator config for custom template
        operators = {
            r.entity_type: OperatorConfig(
                "replace",
                {"new_value": self.redaction_template.format(entity_type=r.entity_type)},
            )
            for r in analyzer_results
        }
        anonymized = self._anonymizer.anonymize(
            text=text,
            analyzer_results=analyzer_results,
            operators=operators,
        )
        return anonymized.text, entity_results

    def scan_payment_fields(
        self,
        resource_url: str,
        description: str,
        reason: str,
    ) -> tuple[str, str, str, list[EntityResult]]:
        """Scan and redact all three metadata fields.

        Returns ``(clean_url, clean_description, clean_reason, all_entities)``.
        """
        clean_url, url_entities = self.scan_and_redact(resource_url)
        clean_desc, desc_entities = self.scan_and_redact(description)
        clean_reason, reason_entities = self.scan_and_redact(reason)
        all_entities = url_entities + desc_entities + reason_entities

        if all_entities:
            types = [e.entity_type for e in all_entities]
            logger.warning(
                "PII detected in x402 payment metadata: %s",
                ", ".join(sorted(set(types))),
            )

        return clean_url, clean_desc, clean_reason, all_entities

    def scan_fields(self, fields: dict[str, str]) -> tuple[dict[str, str], list[EntityResult]]:
        """Scan and redact an arbitrary mapping of named string fields.

        Rail-agnostic generalisation of :meth:`scan_payment_fields` (v0.5.0
        binding-layer refactor): bindings for rails whose metadata fields differ
        from x402's ``(resource_url, description, reason)`` triple pass their
        own field mapping. Returns ``(redacted_fields, all_entities)`` with the
        same keys in the same order.
        """
        redacted: dict[str, str] = {}
        all_entities: list[EntityResult] = []
        for name, value in fields.items():
            clean, entities = self.scan_and_redact(value)
            redacted[name] = clean
            all_entities.extend(entities)
        if all_entities:
            types = [e.entity_type for e in all_entities]
            logger.warning(
                "PII detected in payment metadata fields (%s): %s",
                ", ".join(fields),
                ", ".join(sorted(set(types))),
            )
        return redacted, all_entities

    def scan_dict(self, data: object) -> tuple[object, list[EntityResult]]:
        """Recursively scan and redact string values in arbitrary JSON-shaped data.

        Used for the ``extra`` field of :class:`PaymentDetails`, which is server-
        controlled JSON that must be treated as untrusted. Dicts and lists are
        traversed; strings are passed through :meth:`scan_and_redact`; all other
        primitives (int, float, bool, None) are returned unchanged.

        Returns ``(redacted_data, entities)``. ``redacted_data`` is a new
        container of the same shape as the input.

        Raises :class:`~presidio_x402.exceptions.X402PaymentError` if the nesting
        depth exceeds ``_MAX_SCAN_DEPTH``. A malicious 402 server could otherwise
        send a deeply nested ``extra`` payload that exhausts the interpreter
        recursion limit and surfaces as an uncaught ``RecursionError`` rather
        than a structured payment error (F-04, 2026-06-03).
        """
        return self._scan_dict(data, _depth=0)

    def _scan_dict(self, data: object, _depth: int) -> tuple[object, list[EntityResult]]:
        if _depth > _MAX_SCAN_DEPTH:
            raise X402PaymentError(
                f"payment metadata 'extra' nesting exceeds maximum depth of {_MAX_SCAN_DEPTH}"
            )
        if isinstance(data, str):
            return self.scan_and_redact(data)
        if isinstance(data, dict):
            redacted_dict: dict[object, object] = {}
            entities: list[EntityResult] = []
            for k, v in data.items():
                # Scan string keys too: a server can embed PII as a dict key
                # (e.g. {"alice@example.com": ...}), which would otherwise be
                # copied verbatim into the redacted output and reach MPA webhooks
                # and the audit log unredacted (F2, 2026-06-07).
                clean_k, k_entities = self.scan_and_redact(k) if isinstance(k, str) else (k, [])
                clean_v, v_entities = self._scan_dict(v, _depth + 1)
                redacted_dict[clean_k] = clean_v
                entities.extend(k_entities)
                entities.extend(v_entities)
            return redacted_dict, entities
        if isinstance(data, list):
            redacted_list: list[object] = []
            entities = []
            for item in data:
                clean_item, item_entities = self._scan_dict(item, _depth + 1)
                redacted_list.append(clean_item)
                entities.extend(item_entities)
            return redacted_list, entities
        return data, []
