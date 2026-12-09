"""Recommended configuration on the default vs. the enlarged literal pool.

Generates the seed-42 corpus twice -- default pool (the archived corpus) and
``--pool large`` (identical structure, diverse literal values) -- scores one PIIFilter
configuration on both, and reports point estimates with two 95% intervals each:

- case bootstrap: resample samples (what ``bootstrap_ci.py`` has always reported);
- cluster bootstrap: resample distinct literal values, stratified by entity type.

Results are merged into ``experiments/results/robustness_large_pool.json`` under a key
naming the configuration, so the NLP and regex runs can be added independently.

Usage::

    python -m experiments.robustness_large_pool                 # NLP, all six, 0.5
    python -m experiments.robustness_large_pool --mode regex    # regex, all six
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from corpus.generate import DEFAULT_SEED, generate_corpus  # noqa: E402
from experiments.bootstrap_ci import (  # noqa: E402
    ALL_ENTITIES,
    case_bootstrap_from_outcomes,
    cluster_bootstrap_from_outcomes,
    collect_outcomes,
)
from experiments.evaluate import evaluate_corpus  # noqa: E402

RESULTS_DIR = Path(__file__).parent / "results"


def _versions() -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for dist in ("presidio-hardened-x402", "presidio-analyzer", "spacy", "en_core_web_lg"):
        try:
            out[dist] = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            out[dist] = None
    return out


def run(mode: str, min_score: float, *, n_bootstrap: int, seed: int) -> dict:
    from presidio_x402.pii_filter import PIIFilter

    if mode == "nlp":
        pii_filter = PIIFilter(mode="nlp", entities=ALL_ENTITIES, min_score=min_score)
    else:
        pii_filter = PIIFilter(mode="regex", entities=ALL_ENTITIES)

    block: dict = {
        "config": {
            "mode": mode,
            "entities": sorted(ALL_ENTITIES),
            "min_score": min_score if mode == "nlp" else None,
            "overlap": "partial",
            "corpus_seed": DEFAULT_SEED,
            "n_samples": 2000,
        },
        "versions": _versions(),
        "pools": {},
    }
    for pool in ("default", "large"):
        samples = generate_corpus(seed=DEFAULT_SEED, pool=pool)
        report = evaluate_corpus(samples, pii_filter)
        outcomes = collect_outcomes(samples, pii_filter)
        block["pools"][pool] = {
            "point": report.to_dict(),
            "case_bootstrap": case_bootstrap_from_outcomes(
                outcomes, len(samples), n_bootstrap=n_bootstrap, seed=seed
            ),
            "cluster_bootstrap": cluster_bootstrap_from_outcomes(
                outcomes, n_bootstrap=n_bootstrap, seed=seed
            ),
        }
    return block


def main() -> None:
    parser = argparse.ArgumentParser(description="Default vs. enlarged literal pool")
    parser.add_argument("--mode", choices=["nlp", "regex"], default="nlp")
    parser.add_argument("--min-score", type=float, default=0.5)
    parser.add_argument("--n-bootstrap", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=Path, default=RESULTS_DIR / "robustness_large_pool.json")
    args = parser.parse_args()

    key = f"nlp_all6_min{args.min_score}" if args.mode == "nlp" else "regex_all6"
    block = run(args.mode, args.min_score, n_bootstrap=args.n_bootstrap, seed=args.seed)

    existing = json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() else {}
    existing[key] = block
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(existing, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"=== {key} ===")
    for pool, res in block["pools"].items():
        print(f"-- pool={pool}")
        for metric in ("micro_precision", "micro_recall", "micro_f1"):
            pt = res["point"][metric]
            c = res["case_bootstrap"][metric]
            k = res["cluster_bootstrap"][metric]
            print(
                f"   {metric:<16} {pt:.3f}  case [{c[0]:.3f}, {c[2]:.3f}]"
                f"  cluster [{k[0]:.3f}, {k[2]:.3f}]"
            )
        pe = {d["entity_type"]: d for d in res["point"]["per_entity"]}
        for et in ALL_ENTITIES:
            d = pe.get(et)
            if d:
                c = res["case_bootstrap"]["per_entity_f1"][et]
                k = res["cluster_bootstrap"]["per_entity_f1"][et]
                print(
                    f"     {et:<14} P={d['precision']:.3f} R={d['recall']:.3f} "
                    f"F1={d['f1']:.3f}  case [{c[0]:.3f}, {c[2]:.3f}]"
                    f"  cluster [{k[0]:.3f}, {k[2]:.3f}]"
                )
    print(f"\nResults written to {args.out}")


if __name__ == "__main__":
    main()
