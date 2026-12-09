"""Type-agnostic comparison of Presidio and Piiranha on the x402 corpus.

Scores each detector twice on the default seed-42 corpus -- with the paper's typed
partial-span scorer (``experiments/evaluate.py``) and with the type-agnostic scorer
(``experiments/type_agnostic.py``) -- and writes both to
``experiments/results/type_agnostic_comparison.json``.

The deposited transformer results (``baseline_eval.jsonl``) hold only aggregate counts,
not per-sample predictions, so the type-agnostic numbers cannot be recomputed from them.
This script therefore always records what the aggregates *bound*, and recomputes exactly
for whichever detectors can run:

- ``presidio_regex``: always (no model needed);
- ``presidio_nlp`` (``--with-nlp``): needs spaCy ``en_core_web_lg`` 3.8.0;
- ``piiranha`` (``--with-piiranha``): needs ``transformers`` + ``torch`` and the
  ``iiiorg/piiranha-v1-detect-personal-information`` weights. Scored both on the six
  mapped labels (type ignored) and on every Piiranha label, mapped or not (e.g. an email
  tagged USERNAME counts as located).

Per-sample predictions of every detector run are saved next to the results so later
rescoring never needs the models again.

Usage::

    python -m experiments.type_agnostic_comparison
    python -m experiments.type_agnostic_comparison --with-nlp --with-piiranha
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from corpus.generate import generate_corpus  # noqa: E402
from experiments.evaluate import evaluate_corpus  # noqa: E402
from experiments.run_sweep import ALL_ENTITY_TYPES  # noqa: E402
from experiments.type_agnostic import (  # noqa: E402
    TypeAgnosticCounts,
    bounds_from_typed_counts,
    gold_spans,
)

RESULTS_DIR = Path(__file__).parent / "results"
FIELDS = ("resource_url", "description", "reason")
ALL6 = set(ALL_ENTITY_TYPES)


def _predict(samples, scan) -> list[list[tuple[str, int, int, str, float]]]:
    """Run *scan(text) -> [(label, start, end, score)]* over every field of every sample."""
    out = []
    for s in samples:
        preds = []
        for f in FIELDS:
            text = getattr(s, f)
            if text:
                preds.extend((f, st, en, lab, sc) for lab, st, en, sc in scan(text))
        out.append(preds)
    return out


def _score(samples, preds, keep=None) -> dict:
    counts = TypeAgnosticCounts()
    for s, p in zip(samples, preds, strict=True):
        spans = [(f, st, en, lab) for f, st, en, lab, _ in p if keep is None or keep(lab)]
        counts.add(gold_spans(s), spans)
    return counts.to_dict()


def _save_preds(name: str, preds) -> str:
    path = RESULTS_DIR / f"type_agnostic_predictions_{name}.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for i, p in enumerate(preds):
            fh.write(json.dumps({"i": i, "preds": p}) + "\n")
    return str(path.relative_to(_ROOT))


def _typed_from_rows(rows) -> tuple[int, int, int]:
    return (
        sum(d["tp"] for d in rows),
        sum(d["fp"] for d in rows),
        sum(d["fn"] for d in rows),
    )


def aggregate_bounds() -> dict:
    """Bounds implied by the deposited aggregate results (no model run needed)."""
    out = {}
    v3 = [
        json.loads(x)
        for x in (RESULTS_DIR / "sweep_results_v3.jsonl").read_text().splitlines()
        if x.strip()
    ]
    nlp = next(
        r
        for r in v3
        if r["mode"] == "nlp" and set(r["entities"]) == ALL6 and abs(r["min_score"] - 0.5) < 1e-9
    )
    out["presidio_nlp_all6_min0.5"] = {
        "source": "experiments/results/sweep_results_v3.jsonl",
        **bounds_from_typed_counts(*_typed_from_rows(nlp["per_entity"])),
    }
    bc = json.loads((RESULTS_DIR / "baseline_comparison.json").read_text())
    pi = bc["best_piiranha"]
    out[f"piiranha_mapped_labels_min{pi['min_score']}"] = {
        "source": "experiments/results/baseline_comparison.json (best_piiranha)",
        "caveat": (
            "Covers only the six mapped Piiranha labels; predictions under unmapped "
            "labels (e.g. USERNAME on email addresses) were dropped before the "
            "aggregates were written and can only be scored by re-running the model."
        ),
        **bounds_from_typed_counts(*_typed_from_rows(pi["per_entity"])),
    }
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Type-agnostic detector comparison")
    parser.add_argument("--with-nlp", action="store_true")
    parser.add_argument("--with-piiranha", action="store_true")
    parser.add_argument("--nlp-min-score", type=float, default=0.5)
    parser.add_argument("--piiranha-min-score", type=float, default=0.4)
    parser.add_argument("--device", choices=["cpu", "cuda"], default="cpu")
    parser.add_argument("--out", type=Path, default=RESULTS_DIR / "type_agnostic_comparison.json")
    args = parser.parse_args()

    from presidio_x402.pii_filter import PIIFilter

    samples = generate_corpus()
    # The bounds and the "at most one gold span per field" premise rest on this.
    # An explicit raise, not assert: the premise must hold under python -O too.
    if any(len({g.field for g in s.labels}) != len(s.labels) for s in samples):
        raise ValueError("a field carries more than one gold span")

    result: dict = {
        "corpus": "seed-42 default pool, 2,000 samples, 875 gold spans",
        "definition": (
            "Type-agnostic: a gold span is recalled if any prediction in the same field "
            "overlaps it; a prediction is precise if it overlaps any gold span in the "
            "same field. Typed: experiments/evaluate.py (type must agree, partial overlap, "
            "one-to-one)."
        ),
        "bounds_from_deposited_aggregates": aggregate_bounds(),
        "detectors": {},
    }

    def presidio(mode: str, min_score: float | None):
        if mode == "nlp":
            filt = PIIFilter(mode="nlp", entities=ALL_ENTITY_TYPES, min_score=min_score)
        else:
            filt = PIIFilter(mode="regex", entities=ALL_ENTITY_TYPES)

        def scan(text):
            _, ents = filt.scan_and_redact(text)
            return [(e.entity_type, e.start, e.end, float(e.score)) for e in ents]

        return filt, scan

    runs = [("presidio_regex_all6", "regex", None)]
    if args.with_nlp:
        runs.append((f"presidio_nlp_all6_min{args.nlp_min_score}", "nlp", args.nlp_min_score))
    for name, mode, ms in runs:
        filt, scan = presidio(mode, ms)
        preds = _predict(samples, scan)
        typed = evaluate_corpus(samples, filt).to_dict()
        result["detectors"][name] = {
            "typed": {k: typed[k] for k in ("micro_precision", "micro_recall", "micro_f1")},
            "type_agnostic": _score(samples, preds),
            "predictions": _save_preds(name, preds),
        }

    if args.with_piiranha:
        from experiments.transformer_baseline.label_mapping import PIIRANHA_TO_X402
        from experiments.transformer_baseline.piiranha_filter import (
            PiiranhaFilter,
            _get_pipeline,  # noqa: PLC2701
        )

        pipe = _get_pipeline(PiiranhaFilter.MODEL_ID, args.device)
        ms = args.piiranha_min_score

        def scan_raw(text):
            return [
                (e["entity_group"], int(e["start"]), int(e["end"]), float(e["score"]))
                for e in pipe(text)
                if e["score"] >= ms
            ]

        preds = _predict(samples, scan_raw)
        name = f"piiranha_min{ms}"
        typed = evaluate_corpus(
            samples, PiiranhaFilter(min_score=ms, device=args.device, entities=ALL_ENTITY_TYPES)
        ).to_dict()
        result["detectors"][name] = {
            "typed": {k: typed[k] for k in ("micro_precision", "micro_recall", "micro_f1")},
            "type_agnostic_mapped_labels": _score(
                samples, preds, keep=lambda lab: lab in PIIRANHA_TO_X402
            ),
            "type_agnostic_all_labels": _score(samples, preds),
            "predictions": _save_preds(name, preds),
        }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    for name, b in result["bounds_from_deposited_aggregates"].items():
        print(f"{name:<34} bounds  P={b['precision']}  R={b['recall']}  F1={b['f1']}")
    for name, d in result["detectors"].items():
        t = d["typed"]
        print(
            f"{name:<34} typed   P={t['micro_precision']:.3f} R={t['micro_recall']:.3f} "
            f"F1={t['micro_f1']:.3f}"
        )
        for k in ("type_agnostic", "type_agnostic_mapped_labels", "type_agnostic_all_labels"):
            if k in d:
                a = d[k]
                print(
                    f"{'':<34} {k:<28} P={a['precision']:.3f} R={a['recall']:.3f} F1={a['f1']:.3f}"
                )
    print(f"\nResults written to {args.out}")


if __name__ == "__main__":
    main()
