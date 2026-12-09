"""Literal-pool sizes behind the synthetic corpus, per entity type.

For each entity type, reports how many distinct literal values and distinct surface-form
classes the generator can draw from, and how many of them the seed-42 corpus actually
uses, for both the default pool (the archived corpus) and the enlarged pool
(``--pool large``).

Usage::

    python -m experiments.corpus_pool_sizes
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from corpus import pools  # noqa: E402
from corpus.generate import DEFAULT_SEED, ENTITY_FORMS, generate_corpus  # noqa: E402

RESULTS_DIR = Path(__file__).parent / "results"


# Default-pool PERSON literals are five people rendered in several layouts; there is no
# mechanical way to fold "J.Smith" into "John Smith", so the identity map is explicit.
_PERSON_IDENTITY = {
    "John Smith": "john smith",
    "john-smith": "john smith",
    "john_smith": "john smith",
    "J.Smith": "john smith",
    "Maria Garcia": "maria garcia",
    "maria-garcia": "maria garcia",
    "Garcia,Maria": "maria garcia",
    "Wei Chen": "wei chen",
    "Aisha Patel": "aisha patel",
    "Aisha": "aisha patel",
    "Lars Eriksson": "lars eriksson",
}


def _identity(entity_type: str, text: str) -> str:
    """Collapse layout variants of one underlying value (separators, case, prefixes)."""
    if entity_type == "PERSON":
        return _PERSON_IDENTITY.get(text, text)
    if entity_type == "EMAIL_ADDRESS":
        return text.lower().removeprefix("mailto:")
    digits = "".join(ch for ch in text if ch.isalnum())
    if entity_type == "PHONE_NUMBER" and len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    return digits


def _usage(samples) -> dict[str, dict]:
    lits: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    forms: dict[str, set] = collections.defaultdict(set)
    for s in samples:
        for lbl in s.labels:
            lits[lbl.entity_type][lbl.original_text] += 1
            forms[lbl.entity_type].add(lbl.surface_form)
    return {
        et: {
            "labels": sum(c.values()),
            "distinct_literals_used": len(c),
            "distinct_classes_used": len(forms[et]),
            "max_labels_per_literal": max(c.values()),
        }
        for et, c in lits.items()
    }


def compute(seed: int = DEFAULT_SEED) -> dict:
    default_used = _usage(generate_corpus(seed=seed))
    large_used = _usage(generate_corpus(seed=seed, pool="large"))
    large = pools.large_pool()

    out: dict[str, dict] = {}
    for et, forms in ENTITY_FORMS.items():
        by_class: dict[str, set] = collections.defaultdict(set)
        for f in forms:
            by_class[f.name].add(f.text)
        out[et] = {
            "default_pool": {
                "distinct_literals": len({f.text for f in forms}),
                "distinct_underlying_values": len({_identity(et, f.text) for f in forms}),
                "distinct_surface_form_classes": len(by_class),
                "literals_per_class": {k: len(v) for k, v in sorted(by_class.items())},
                "corpus_seed42": default_used.get(et),
            },
            "large_pool": {
                "distinct_literals": len({v for vals in large[et].values() for v in vals}),
                "distinct_surface_form_classes": len(large[et]),
                "literals_per_class": {k: len(v) for k, v in sorted(large[et].items())},
                "corpus_seed42": large_used.get(et),
            },
        }
    return {
        "seed": seed,
        "note": (
            "distinct_literals counts exact strings (so 'John Smith' and 'john-smith' are "
            "two literals). The large pool keeps the default surface-form classes; "
            "corpus_seed42 gives what the 2,000-sample corpus actually draws."
        ),
        "large_pool_target_per_class": pools.POOL_SIZE,
        "by_entity_type": out,
        "large_pool_not_injected": {
            "IP_ADDRESS": len(large["IP_ADDRESS"]["ipv4"]),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Corpus literal-pool sizes")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--out", type=Path, default=RESULTS_DIR / "corpus_pool_sizes.json")
    args = parser.parse_args()

    result = compute(args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    print(
        f"{'Entity':<15} {'def lit':>7} {'def cls':>7} {'def used':>8} "
        f"{'lg lit':>7} {'lg used':>7} {'labels':>6}"
    )
    for et, d in result["by_entity_type"].items():
        dp, lp = d["default_pool"], d["large_pool"]
        print(
            f"{et:<15} {dp['distinct_literals']:>7} {dp['distinct_surface_form_classes']:>7} "
            f"{dp['corpus_seed42']['distinct_literals_used']:>8} "
            f"{lp['distinct_literals']:>7} {lp['corpus_seed42']['distinct_literals_used']:>7} "
            f"{dp['corpus_seed42']['labels']:>6}"
        )
    print(f"\nResults written to {args.out}")


if __name__ == "__main__":
    main()
