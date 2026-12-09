"""Figure: F1 against min_score, NLP mode, all six entity types.

Reads experiments/results/sweep_results_v3.jsonl and writes
experiments/results/fig_minscore_sweep.pdf. The four structural types
(EMAIL, IBAN, CC, SSN) score F1 = 1.0 at every threshold; they are drawn
with distinct markers and a small vertical offset, and labelled, so that
none hides beneath another.

Usage::

    .venv/bin/python -m experiments.fig_minscore
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = Path(__file__).resolve().parent / "results"
SIX = sorted(["EMAIL_ADDRESS", "PERSON", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD", "IBAN_CODE"])
LABEL = {
    "EMAIL_ADDRESS": "EMAIL",
    "IBAN_CODE": "IBAN",
    "CREDIT_CARD": "CC",
    "US_SSN": "SSN",
    "PHONE_NUMBER": "PHONE",
    "PERSON": "PERSON",
}
# Offsets (in F1 units) only for the coincident structural series.
OFFSET = {"EMAIL_ADDRESS": 0.032, "IBAN_CODE": 0.024, "CREDIT_CARD": 0.016, "US_SSN": 0.008}
MARKER = {
    "EMAIL_ADDRESS": "o",
    "IBAN_CODE": "s",
    "CREDIT_CARD": "^",
    "US_SSN": "D",
    "PHONE_NUMBER": "v",
    "PERSON": "P",
}


def main() -> None:
    rows = [json.loads(line) for line in (RESULTS / "sweep_results_v3.jsonl").open()]
    rows = [r for r in rows if r["mode"] == "nlp" and sorted(r["entities"]) == SIX]
    rows.sort(key=lambda r: r["min_score"])
    xs = [r["min_score"] for r in rows]

    fig, ax = plt.subplots(figsize=(7.0, 3.6))
    for ent in ["EMAIL_ADDRESS", "IBAN_CODE", "CREDIT_CARD", "US_SSN", "PHONE_NUMBER", "PERSON"]:
        ys = []
        for r in rows:
            pe = {e["entity_type"]: e for e in r["per_entity"]}
            ys.append(pe[ent]["f1"] + OFFSET.get(ent, 0.0))
        ax.plot(xs, ys, marker=MARKER[ent], markersize=4, linewidth=1, label=LABEL[ent])
    ax.plot(xs, [r["micro_f1"] for r in rows], "k--", linewidth=1.4, label="micro-F1")
    ax.text(
        0.3,
        0.80,
        "EMAIL, IBAN, CC and SSN all have F1 = 1.0 at every threshold;\n"
        "their lines are offset upwards by 0.008 to 0.032 so each is visible.",
        fontsize=7,
    )
    ax.set_xlabel("min_score")
    ax.set_ylabel("F1")
    ax.set_ylim(0.6, 1.05)
    ax.set_xticks(xs)
    ax.legend(fontsize=7, loc="center left", bbox_to_anchor=(1.01, 0.5))
    ax.grid(alpha=0.3)
    fig.tight_layout()
    out = RESULTS / "fig_minscore_sweep.pdf"
    fig.savefig(out)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
