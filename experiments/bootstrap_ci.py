"""Bootstrap 95% confidence intervals for the recommended Presidio NLP config.

Approach: case-bootstrap over corpus samples. Run Presidio NLP once to collect
per-sample (per-entity) TP/FP/FN, then resample samples with replacement N times
and recompute micro-P/R/F1 + per-entity F1 from the aggregated counts.

This is the standard non-parametric CI procedure for classifier metrics; see
Wilson (1927) for the analytic alternative when only proportions are needed.

The case bootstrap treats the 875 labels as independent draws. They are not: the
default corpus fills them from a few dozen distinct literal values, so many labels are
the same string scored again. ``--cluster`` adds a *cluster* bootstrap that resamples
distinct literal values instead of samples (stratified by entity type; each gold label
belongs to the cluster of its literal, each false positive to the cluster of the string
it fired on), which is the interval to quote for generalisation beyond the pool.

Usage::

    python -m experiments.bootstrap_ci
    python -m experiments.bootstrap_ci --n-bootstrap 10000 --seed 42
    python -m experiments.bootstrap_ci --cluster   # adds the cluster bootstrap block
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from corpus.generate import CORPUS_DIR, load_corpus  # noqa: E402
from experiments.evaluate import _overlaps  # noqa: E402, PLC2701

RESULTS_DIR = Path(__file__).parent / "results"

ALL_ENTITIES = [
    "EMAIL_ADDRESS",
    "PERSON",
    "PHONE_NUMBER",
    "US_SSN",
    "CREDIT_CARD",
    "IBAN_CODE",
]


def _per_sample_counts(samples, pii_filter) -> list[dict[str, list[int]]]:
    """For each sample, return {entity_type: [tp, fp, fn]}.

    Mirrors evaluate_corpus's matching logic; partial-span overlap.
    """
    out = []
    for sample in samples:
        per_field = {"resource_url": [], "description": [], "reason": []}
        for fname, fval in (
            ("resource_url", sample.resource_url),
            ("description", sample.description),
            ("reason", sample.reason),
        ):
            if not fval:
                continue
            _, ents = pii_filter.scan_and_redact(fval)
            for e in ents:
                per_field[fname].append((e.entity_type, e.start, e.end))

        per_entity: dict[str, list[int]] = {et: [0, 0, 0] for et in ALL_ENTITIES}
        matched_preds: set = set()

        for gold in sample.labels:
            etype = gold.entity_type
            preds = per_field.get(gold.field, [])
            found = False
            for pe, ps, pe_end in preds:
                key = (gold.field, pe, ps, pe_end)
                if key in matched_preds:
                    continue
                if pe == etype and _overlaps(ps, pe_end, gold.start, gold.end):
                    per_entity.setdefault(etype, [0, 0, 0])[0] += 1
                    matched_preds.add(key)
                    found = True
                    break
            if not found:
                per_entity.setdefault(etype, [0, 0, 0])[2] += 1

        for fname, preds in per_field.items():
            for pe, ps, pe_end in preds:
                key = (fname, pe, ps, pe_end)
                if key not in matched_preds:
                    per_entity.setdefault(pe, [0, 0, 0])[1] += 1

        out.append(per_entity)
    return out


def _aggregate(per_sample: list[dict[str, list[int]]], indices: np.ndarray):
    """Sum per-sample counts at the given resample indices."""
    totals: dict[str, list[int]] = {et: [0, 0, 0] for et in ALL_ENTITIES}
    for i in indices:
        for et, (tp, fp, fn) in per_sample[i].items():
            if et not in totals:
                totals[et] = [0, 0, 0]
            totals[et][0] += tp
            totals[et][1] += fp
            totals[et][2] += fn
    return totals


def _f1(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return p, r, f1


# ---------------------------------------------------------------------------
# Per-label outcomes (shared by the case and cluster bootstraps)
# ---------------------------------------------------------------------------

_FIELDS = ("resource_url", "description", "reason")


def collect_outcomes(samples, pii_filter) -> list[tuple[int, str, str, str]]:
    """Score *pii_filter* on *samples*, one record per gold label or false positive.

    Returns ``(sample_index, entity_type, outcome, cluster_key)`` with outcome in
    ``tp`` / ``fp`` / ``fn``. Matching is identical to :func:`_per_sample_counts`
    (type agreement, partial-span overlap, each prediction used once). The cluster key
    is the gold literal for TP/FN and the matched string for FP.
    """
    out: list[tuple[int, str, str, str]] = []
    for i, sample in enumerate(samples):
        per_field: dict[str, list[tuple[str, int, int]]] = {f: [] for f in _FIELDS}
        for fname in _FIELDS:
            fval = getattr(sample, fname)
            if not fval:
                continue
            _, ents = pii_filter.scan_and_redact(fval)
            per_field[fname] = [(e.entity_type, e.start, e.end) for e in ents]

        matched: set = set()
        for gold in sample.labels:
            key = f"{gold.entity_type}\x00{gold.original_text}"
            outcome = "fn"
            for pe, ps, pe_end in per_field.get(gold.field, []):
                pkey = (gold.field, pe, ps, pe_end)
                if pkey in matched:
                    continue
                if pe == gold.entity_type and _overlaps(ps, pe_end, gold.start, gold.end):
                    matched.add(pkey)
                    outcome = "tp"
                    break
            out.append((i, gold.entity_type, outcome, key))

        for fname, preds in per_field.items():
            text = getattr(sample, fname)
            for pe, ps, pe_end in preds:
                if (fname, pe, ps, pe_end) not in matched:
                    out.append((i, pe, "fp", f"FP:{pe}\x00{text[ps:pe_end]}"))
    return out


_OUTCOME_COL = {"tp": 0, "fp": 1, "fn": 2}


def _types_of(outcomes) -> list[str]:
    extra = sorted({o[1] for o in outcomes} - set(ALL_ENTITIES))
    return ALL_ENTITIES + extra


def per_sample_counts_from_outcomes(outcomes, n_samples: int) -> list[dict[str, list[int]]]:
    """Rebuild :func:`_per_sample_counts`-shaped data from outcome records."""
    per = [{et: [0, 0, 0] for et in ALL_ENTITIES} for _ in range(n_samples)]
    for i, et, oc, _ in outcomes:
        per[i].setdefault(et, [0, 0, 0])[_OUTCOME_COL[oc]] += 1
    return per


def _metrics_from_totals(totals: np.ndarray, types: list[str]) -> dict:
    """totals: (..., n_types, 3) -> micro P/R/F1 and per-entity F1 arrays."""
    tp, fp, fn = totals[..., 0], totals[..., 1], totals[..., 2]
    with np.errstate(divide="ignore", invalid="ignore"):

        def prf(tp_, fp_, fn_):
            p = np.where(tp_ + fp_ > 0, tp_ / np.maximum(tp_ + fp_, 1), 0.0)
            r = np.where(tp_ + fn_ > 0, tp_ / np.maximum(tp_ + fn_, 1), 0.0)
            f = np.where(p + r > 0, 2 * p * r / np.where(p + r > 0, p + r, 1), 0.0)
            return p, r, f

        mp, mr, mf = prf(tp.sum(-1), fp.sum(-1), fn.sum(-1))
        _, _, ef = prf(tp, fp, fn)
    return {
        "micro_precision": mp,
        "micro_recall": mr,
        "micro_f1": mf,
        "per_entity_f1": {et: ef[..., j] for j, et in enumerate(types)},
    }


def _summarise(point: dict, boot: dict) -> dict:
    def ci(arr) -> list[float]:
        return [float(np.percentile(arr, q)) for q in (2.5, 50, 97.5)]

    return {
        "point": {
            "micro_precision": float(point["micro_precision"]),
            "micro_recall": float(point["micro_recall"]),
            "micro_f1": float(point["micro_f1"]),
            "per_entity_f1": {k: float(v) for k, v in point["per_entity_f1"].items()},
        },
        # [2.5th percentile, median, 97.5th percentile] of the bootstrap distribution
        "micro_precision": ci(boot["micro_precision"]),
        "micro_recall": ci(boot["micro_recall"]),
        "micro_f1": ci(boot["micro_f1"]),
        "per_entity_f1": {k: ci(v) for k, v in boot["per_entity_f1"].items()},
    }


def case_bootstrap_from_outcomes(
    outcomes, n_samples: int, *, n_bootstrap: int = 10000, seed: int = 42
) -> dict:
    """Case bootstrap over samples; the same draws as :func:`bootstrap` for one seed."""
    types = _types_of(outcomes)
    col = {et: j for j, et in enumerate(types)}
    mat = np.zeros((n_samples, len(types), 3), dtype=np.int64)
    for i, et, oc, _ in outcomes:
        mat[i, col[et], _OUTCOME_COL[oc]] += 1

    rng = np.random.default_rng(seed)
    totals = np.empty((n_bootstrap, len(types), 3), dtype=np.int64)
    for k in range(n_bootstrap):
        idx = rng.integers(0, n_samples, size=n_samples)
        w = np.bincount(idx, minlength=n_samples)
        totals[k] = np.tensordot(w, mat, axes=1)
    res = _summarise(_metrics_from_totals(mat.sum(0), types), _metrics_from_totals(totals, types))
    return {
        "kind": "case",
        "unit": "sample",
        "n_units": n_samples,
        "n_bootstrap": n_bootstrap,
        "seed": seed,
        **res,
    }


def cluster_bootstrap_from_outcomes(outcomes, *, n_bootstrap: int = 10000, seed: int = 42) -> dict:
    """Cluster bootstrap: resample distinct literal values, stratified by entity type.

    Each stratum (entity type) holds its gold-literal clusters plus the clusters of
    strings it fired on falsely; within a stratum, clusters are drawn with replacement
    as many times as the stratum has clusters. All outcomes of a drawn cluster enter
    the resample together.
    """
    types = _types_of(outcomes)
    col = {et: j for j, et in enumerate(types)}
    clusters: dict[str, dict[str, np.ndarray]] = {}
    for _, et, oc, key in outcomes:
        stratum = clusters.setdefault(et, {})
        if key not in stratum:
            stratum[key] = np.zeros((len(types), 3), dtype=np.int64)
        stratum[key][col[et], _OUTCOME_COL[oc]] += 1
    strata = {et: np.stack(list(c.values())) for et, c in sorted(clusters.items())}

    rng = np.random.default_rng(seed)
    totals = np.zeros((n_bootstrap, len(types), 3), dtype=np.int64)
    for k in range(n_bootstrap):
        for mat in strata.values():
            n = mat.shape[0]
            w = np.bincount(rng.integers(0, n, size=n), minlength=n)
            totals[k] += np.tensordot(w, mat, axes=1)
    full = sum(m.sum(0) for m in strata.values())
    res = _summarise(_metrics_from_totals(full, types), _metrics_from_totals(totals, types))
    return {
        "kind": "cluster",
        "unit": "distinct literal value, stratified by entity type",
        "n_units": int(sum(m.shape[0] for m in strata.values())),
        "clusters_per_stratum": {
            et: {
                "gold_literals": sum(1 for k in clusters[et] if not k.startswith("FP:")),
                "false_positive_strings": sum(1 for k in clusters[et] if k.startswith("FP:")),
            }
            for et in sorted(clusters)
        },
        "n_bootstrap": n_bootstrap,
        "seed": seed,
        **res,
    }


def bootstrap(
    samples,
    pii_filter,
    *,
    n_bootstrap: int = 10000,
    seed: int = 42,
) -> dict:
    print(f"  Running Presidio NLP over {len(samples)} samples...")
    per_sample = _per_sample_counts(samples, pii_filter)
    print(f"  Bootstrap-resampling {n_bootstrap} times (seed={seed})...")

    rng = np.random.default_rng(seed)
    n_samples = len(per_sample)

    micro_p = np.empty(n_bootstrap)
    micro_r = np.empty(n_bootstrap)
    micro_f1 = np.empty(n_bootstrap)
    per_entity_f1: dict[str, np.ndarray] = {et: np.empty(n_bootstrap) for et in ALL_ENTITIES}

    for k in range(n_bootstrap):
        idx = rng.integers(0, n_samples, size=n_samples)
        totals = _aggregate(per_sample, idx)
        tp = sum(t[0] for t in totals.values())
        fp = sum(t[1] for t in totals.values())
        fn = sum(t[2] for t in totals.values())
        p, r, f1 = _f1(tp, fp, fn)
        micro_p[k] = p
        micro_r[k] = r
        micro_f1[k] = f1
        for et in ALL_ENTITIES:
            tp, fp, fn = totals.get(et, (0, 0, 0))
            _, _, f1_e = _f1(tp, fp, fn)
            per_entity_f1[et][k] = f1_e

    def _ci(arr: np.ndarray) -> tuple[float, float, float]:
        return (
            float(np.percentile(arr, 2.5)),
            float(np.percentile(arr, 50)),
            float(np.percentile(arr, 97.5)),
        )

    return {
        "n_samples": n_samples,
        "n_bootstrap": n_bootstrap,
        "seed": seed,
        "micro_precision": _ci(micro_p),
        "micro_recall": _ci(micro_r),
        "micro_f1": _ci(micro_f1),
        "per_entity_f1": {et: _ci(per_entity_f1[et]) for et in ALL_ENTITIES},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap CIs for Presidio NLP")
    parser.add_argument("--corpus", type=Path, default=CORPUS_DIR / "corpus.jsonl")
    parser.add_argument("--n-bootstrap", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--min-score", type=float, default=0.5)  # recommended threshold
    parser.add_argument("--out", type=Path, default=RESULTS_DIR / "bootstrap_ci.json")
    parser.add_argument(
        "--cluster",
        action="store_true",
        help="Also run the cluster bootstrap over distinct literal values",
    )
    args = parser.parse_args()

    from presidio_x402.pii_filter import PIIFilter

    print(f"Loading corpus from {args.corpus}...")
    samples = load_corpus(args.corpus)
    print(f"  Loaded {len(samples)} samples.")

    print(f"Building PIIFilter(mode=nlp, all entities, min_score={args.min_score})...")
    f = PIIFilter(mode="nlp", entities=ALL_ENTITIES, min_score=args.min_score)

    result = bootstrap(samples, f, n_bootstrap=args.n_bootstrap, seed=args.seed)
    if args.cluster:
        outcomes = collect_outcomes(samples, f)
        result["cluster_bootstrap"] = cluster_bootstrap_from_outcomes(
            outcomes, n_bootstrap=args.n_bootstrap, seed=args.seed
        )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)

    print("\n=== 95% bootstrap CIs (Presidio NLP recommended config) ===")
    p_lo, p_med, p_hi = result["micro_precision"]
    r_lo, r_med, r_hi = result["micro_recall"]
    f_lo, f_med, f_hi = result["micro_f1"]
    print(f"  micro precision: {p_med:.3f}  [{p_lo:.3f}, {p_hi:.3f}]")
    print(f"  micro recall:    {r_med:.3f}  [{r_lo:.3f}, {r_hi:.3f}]")
    print(f"  micro F1:        {f_med:.3f}  [{f_lo:.3f}, {f_hi:.3f}]")
    print()
    print("  Per-entity F1:")
    for et in ALL_ENTITIES:
        lo, med, hi = result["per_entity_f1"][et]
        print(f"    {et:<16} {med:.3f}  [{lo:.3f}, {hi:.3f}]")
    if args.cluster:
        cb = result["cluster_bootstrap"]
        print("\n  Cluster bootstrap (distinct literal values):")
        for k in ("micro_precision", "micro_recall", "micro_f1"):
            lo, med, hi = cb[k]
            print(f"    {k:<16} {med:.3f}  [{lo:.3f}, {hi:.3f}]")
    print(f"\nResults written to {args.out}")


if __name__ == "__main__":
    main()
