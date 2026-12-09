"""Type-agnostic span-level scoring.

The main evaluation (``experiments/evaluate.py``) counts a prediction as a true positive
only if it overlaps a gold span *and* carries the same entity type. That penalises a
detector twice for a label-vocabulary mismatch -- Piiranha tagging an email address as
USERNAME is both a missed EMAIL_ADDRESS and a false positive -- even though the PII was
found and would be redacted. Type-agnostic scoring asks only whether PII was located:

- a gold span is *recalled* if any prediction in the same field overlaps it;
- a prediction is *precise* if it overlaps any gold span in the same field.

Precision = precise predictions / predictions, recall = recalled gold spans / gold
spans. Unlike the typed scorer this is not a one-to-one matching: two predictions on one
gold span are both precise, and one prediction never recalls more than the spans it
overlaps (in the corpus a field carries at most one gold span).
"""

from __future__ import annotations

import collections
from dataclasses import dataclass, field

# (field, start, end, label)
Span = tuple[str, int, int, str]


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and a_end > b_start


@dataclass
class TypeAgnosticCounts:
    n_gold: int = 0
    gold_recalled: int = 0
    n_pred: int = 0
    pred_precise: int = 0
    # gold entity type -> [recalled, total]
    recall_by_gold_type: dict[str, list[int]] = field(
        default_factory=lambda: collections.defaultdict(lambda: [0, 0])
    )
    # predicted label -> [precise, total]
    precision_by_pred_label: dict[str, list[int]] = field(
        default_factory=lambda: collections.defaultdict(lambda: [0, 0])
    )

    def add(self, gold: list[Span], preds: list[Span]) -> None:
        """Score one sample's gold spans against its predictions."""
        for gf, gs, ge, gt in gold:
            hit = any(pf == gf and _overlaps(ps, pe, gs, ge) for pf, ps, pe, _ in preds)
            self.n_gold += 1
            self.gold_recalled += hit
            self.recall_by_gold_type[gt][0] += hit
            self.recall_by_gold_type[gt][1] += 1
        for pf, ps, pe, pl in preds:
            hit = any(gf == pf and _overlaps(ps, pe, gs, ge) for gf, gs, ge, _ in gold)
            self.n_pred += 1
            self.pred_precise += hit
            self.precision_by_pred_label[pl][0] += hit
            self.precision_by_pred_label[pl][1] += 1

    @property
    def precision(self) -> float:
        return self.pred_precise / self.n_pred if self.n_pred else 0.0

    @property
    def recall(self) -> float:
        return self.gold_recalled / self.n_gold if self.n_gold else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    def to_dict(self) -> dict:
        return {
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "n_gold": self.n_gold,
            "gold_recalled": self.gold_recalled,
            "n_pred": self.n_pred,
            "pred_precise": self.pred_precise,
            "recall_by_gold_type": {
                k: {"recalled": v[0], "total": v[1], "recall": round(v[0] / v[1], 4)}
                for k, v in sorted(self.recall_by_gold_type.items())
            },
            "precision_by_pred_label": {
                k: {"precise": v[0], "total": v[1], "precision": round(v[0] / v[1], 4)}
                for k, v in sorted(self.precision_by_pred_label.items())
            },
        }


def gold_spans(sample) -> list[Span]:
    return [(g.field, g.start, g.end, g.entity_type) for g in sample.labels]


def bounds_from_typed_counts(tp: int, fp: int, fn: int) -> dict:
    """Bound type-agnostic P/R/F1 from typed aggregate counts alone.

    Valid when each field carries at most one gold span (true of the corpus) and the
    prediction set is the one the typed counts were computed on. Typed TPs stay
    precise and recalled; each typed FP may or may not overlap a gold span, and each
    may recall at most one typed FN.
    """
    n_gold = tp + fn
    n_pred = tp + fp
    p_lo, p_hi = (tp / n_pred if n_pred else 0.0), 1.0
    r_lo, r_hi = tp / n_gold, (tp + min(fp, fn)) / n_gold

    def f1(p: float, r: float) -> float:
        return 2 * p * r / (p + r) if (p + r) else 0.0

    return {
        "typed": {"tp": tp, "fp": fp, "fn": fn},
        "precision": [round(p_lo, 4), round(p_hi, 4)],
        "recall": [round(r_lo, 4), round(r_hi, 4)],
        "f1": [round(f1(p_lo, r_lo), 4), round(f1(p_hi, r_hi), 4)],
    }
