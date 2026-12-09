"""PERSON recall by surface form and by field, on the default and enlarged pools.

Answers whether the per-form PERSON result (paper Table 9) holds when each form is
drawn from hundreds of names instead of one to five literals. Recommended
configuration: NLP mode, six types, ``min_score`` 0.5, partial-overlap matching of
same-type spans, as in ``experiments/evaluate.py``.

Usage::

    python -m experiments.person_forms_large_pool
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from corpus.generate import DEFAULT_SEED, generate_corpus  # noqa: E402
from experiments.robustness_large_pool import ALL_ENTITIES  # noqa: E402

OUT = Path(__file__).parent / "results" / "person_forms_large_pool.json"


def breakdown(samples, pii_filter) -> dict:
    by_form: dict = collections.defaultdict(lambda: [0, 0, set()])
    by_field: dict = collections.defaultdict(lambda: [0, 0])
    for s in samples:
        preds = {}
        for fname in ("resource_url", "description", "reason"):
            _, ents = pii_filter.scan_and_redact(getattr(s, fname) or "")
            preds[fname] = [(e.start, e.end) for e in ents if e.entity_type == "PERSON"]
        for lab in s.labels:
            if lab.entity_type != "PERSON":
                continue
            hit = any(a < lab.end and lab.start < b for a, b in preds[lab.field])
            f = by_form[lab.surface_form]
            f[0] += hit
            f[1] += 1
            f[2].add(lab.original_text)
            by_field[lab.field][0] += hit
            by_field[lab.field][1] += 1
    return {
        "by_form": {
            k: {
                "tp": v[0],
                "n": v[1],
                "recall": round(v[0] / v[1], 3),
                "distinct_literals": len(v[2]),
            }
            for k, v in sorted(by_form.items())
        },
        "by_field": {
            k: {"tp": v[0], "n": v[1], "recall": round(v[0] / v[1], 3)}
            for k, v in sorted(by_field.items())
        },
    }


def main() -> None:
    from presidio_x402.pii_filter import PIIFilter

    pii_filter = PIIFilter(mode="nlp", entities=ALL_ENTITIES, min_score=0.5)
    out = {"config": {"mode": "nlp", "min_score": 0.5, "seed": DEFAULT_SEED}}
    for pool in ("default", "large"):
        out[pool] = breakdown(generate_corpus(seed=DEFAULT_SEED, pool=pool), pii_filter)
    OUT.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
