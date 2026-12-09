"""Tests for the paper's reproducibility tooling (corpus pools, scorers, claim gate)."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from corpus import pools
from corpus.generate import generate_corpus
from experiments.bootstrap_ci import (
    _aggregate,
    case_bootstrap_from_outcomes,
    cluster_bootstrap_from_outcomes,
    per_sample_counts_from_outcomes,
)
from experiments.type_agnostic import TypeAgnosticCounts, bounds_from_typed_counts

ROOT = Path(__file__).resolve().parent.parent
# corpus.jsonl as archived at IEEE DataPort (doi:10.21227/kpsz-nq73).
DEFAULT_CORPUS_SHA256 = "66389111c2038f03bc7fc67aaae9171faf6524c873e4fb7ea0f491567b885a51"


def _sha(samples) -> str:
    text = "".join(json.dumps(s.to_dict()) + "\n" for s in samples)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.fixture(scope="module")
def default_corpus():
    return generate_corpus()


@pytest.fixture(scope="module")
def large_corpus():
    return generate_corpus(pool="large")


def test_default_corpus_is_byte_identical_to_archive(default_corpus):
    assert _sha(default_corpus) == DEFAULT_CORPUS_SHA256
    assert _sha(generate_corpus(pool="default")) == DEFAULT_CORPUS_SHA256


def test_large_pool_keeps_structure_and_changes_values(default_corpus, large_corpus):
    assert len(large_corpus) == len(default_corpus)
    changed = 0
    for d, g in zip(default_corpus, large_corpus, strict=True):
        assert (d.id, d.category, d.pii_positive) == (g.id, g.category, g.pii_positive)
        assert [(x.field, x.entity_type, x.surface_form) for x in d.labels] == [
            (x.field, x.entity_type, x.surface_form) for x in g.labels
        ]
        for lbl in g.labels:
            assert getattr(g, lbl.field)[lbl.start : lbl.end] == lbl.original_text
        changed += sum(
            a.original_text != b.original_text for a, b in zip(d.labels, g.labels, strict=True)
        )
    assert changed > 800  # of 875 labels
    assert _sha(large_corpus) != DEFAULT_CORPUS_SHA256


def test_unknown_pool_rejected():
    with pytest.raises(ValueError):
        generate_corpus(n=10, pool="huge")


def test_large_pool_values_are_well_formed():
    pool = pools.large_pool()
    for form, values in pool["CREDIT_CARD"].items():
        assert len(values) == pools.POOL_SIZE
        for v in values:
            assert pools.luhn_valid(v), (form, v)
            assert len(v) == (15 if form == "amex" else 16)
    lengths = {"de": 22, "gb": 22, "fr": 27, "nl": 18, "es": 24}
    for form, values in pool["IBAN_CODE"].items():
        for v in values:
            assert pools.iban_valid(v), v
            assert v[:2].lower() == form and len(v) == lengths[form]
    ssn = re.compile(r"^(?!000|666|9)\d{3}([- ]?)(?!00)\d{2}\1(?!0000)\d{4}$")
    for values in pool["US_SSN"].values():
        assert all(ssn.match(v) for v in values)
    for values in pool["PHONE_NUMBER"].values():
        assert all("55501" in re.sub(r"\D", "", v) for v in values)
    assert len(pool["PERSON"]["first_only"]) == len(set(pools.GIVEN_NAMES))


def test_checksums_on_known_values():
    assert pools.luhn_valid("4111111111111111")
    assert not pools.luhn_valid("4111111111111112")
    assert pools.iban_valid("DE89370400440532013000")
    assert pools.iban_from_bban("GB", "NWBK60161331926819") == "GB29NWBK60161331926819"


def test_type_agnostic_scorer_hand_example():
    counts = TypeAgnosticCounts()
    gold = [
        ("resource_url", 10, 30, "EMAIL_ADDRESS"),
        ("description", 0, 10, "PERSON"),
        ("reason", 5, 9, "US_SSN"),
    ]
    preds = [
        ("resource_url", 12, 20, "USERNAME"),  # wrong type, overlaps: TP type-agnostic
        ("resource_url", 25, 40, "URL"),  # also overlaps the same gold span: precise
        ("description", 20, 25, "PERSON"),  # no overlap: false positive
        ("reason", 5, 9, "PHONE_NUMBER"),  # wrong type, exact span: TP
        ("description", 0, 10, "GIVENNAME"),  # unmapped label on the PERSON span: precise
    ]
    counts.add(gold, preds)
    d = counts.to_dict()
    assert (d["n_gold"], d["gold_recalled"]) == (3, 3)
    assert (d["n_pred"], d["pred_precise"]) == (5, 4)
    assert d["precision"] == 0.8 and d["recall"] == 1.0
    assert d["recall_by_gold_type"]["US_SSN"]["recalled"] == 1

    other_field = TypeAgnosticCounts()
    other_field.add([("reason", 0, 5, "PERSON")], [("description", 0, 5, "PERSON")])
    assert other_field.recall == 0.0 and other_field.precision == 0.0


def test_bounds_from_typed_counts():
    b = bounds_from_typed_counts(tp=8, fp=2, fn=4)
    assert b["precision"] == [0.8, 1.0]
    assert b["recall"] == [round(8 / 12, 4), round(10 / 12, 4)]


def _toy_outcomes():
    # (sample, entity, outcome, cluster)
    return [
        (0, "PERSON", "tp", "PERSON\x00A"),
        (1, "PERSON", "fn", "PERSON\x00A"),
        (1, "EMAIL_ADDRESS", "tp", "EMAIL_ADDRESS\x00e"),
        (2, "PERSON", "fn", "PERSON\x00B"),
        (3, "PERSON", "fp", "FP:PERSON\x00x"),
        (4, "US_SSN", "tp", "US_SSN\x00s"),
    ]


def test_case_bootstrap_matches_original_aggregation():
    outcomes, n = _toy_outcomes(), 6
    per_sample = per_sample_counts_from_outcomes(outcomes, n)
    res = case_bootstrap_from_outcomes(outcomes, n, n_bootstrap=200, seed=7)
    # Same draws through the original loop must give the same micro-F1 distribution.
    rng = np.random.default_rng(7)
    f1s = []
    for _ in range(200):
        totals = _aggregate(per_sample, rng.integers(0, n, size=n))
        tp = sum(t[0] for t in totals.values())
        fp = sum(t[1] for t in totals.values())
        fn = sum(t[2] for t in totals.values())
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        f1s.append(2 * p * r / (p + r) if p + r else 0.0)
    expected = [float(np.percentile(f1s, q)) for q in (2.5, 50, 97.5)]
    assert res["micro_f1"] == pytest.approx(expected)
    assert res["point"]["micro_precision"] == pytest.approx(3 / 4)
    assert res["point"]["micro_recall"] == pytest.approx(3 / 5)


def test_cluster_bootstrap_counts_clusters():
    res = cluster_bootstrap_from_outcomes(_toy_outcomes(), n_bootstrap=100, seed=1)
    assert res["n_units"] == 5
    assert res["clusters_per_stratum"]["PERSON"] == {
        "gold_literals": 2,
        "false_positive_strings": 1,
    }
    lo, _, hi = res["micro_recall"]
    assert 0.0 <= lo <= hi <= 1.0


def test_verify_claims_gate_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "verify_claims.py")],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-2000:]
    assert " 0 FAIL" in proc.stdout
